package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/koltyakov/expose/internal/streamflow"
	"github.com/koltyakov/expose/internal/timerpool"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

var (
	bufferPool = sync.Pool{
		New: func() any {
			return new(bytes.Buffer)
		},
	}
	// requestSmallChunkPool serves the common case: bodies that fit well
	// under streamingThreshold. Handing every request with a body a
	// streamingThreshold-sized buffer meant a form post of a few hundred
	// bytes checked out 256 KiB, so peak memory scaled with in-flight
	// requests rather than with actual body sizes.
	requestSmallChunkPool = sync.Pool{
		New: func() any {
			b := make([]byte, smallBodyBufferSize)
			return &b
		},
	}
	requestFirstChunkPool = sync.Pool{
		New: func() any {
			b := make([]byte, streamingThreshold+1)
			return &b
		},
	}
	requestStreamChunkPool = sync.Pool{
		New: func() any {
			b := make([]byte, streamingChunkSize)
			return &b
		},
	}
)

// smallBodyBufferSize sizes the pool for known-small request bodies. Bodies at
// or below it never touch the larger upload pools.
const smallBodyBufferSize = 16 * 1024

// maxPooledBufferBytes caps the capacity of a bytes.Buffer returned to
// bufferPool, so one large request cannot pin an oversized buffer forever.
const maxPooledBufferBytes = 1 << 20

func getPooledBuf(pool *sync.Pool, size int) (*[]byte, []byte) {
	ref := pool.Get().(*[]byte)
	buf := *ref
	if cap(buf) < size {
		buf = make([]byte, size)
	} else {
		buf = buf[:size]
	}
	*ref = buf
	return ref, buf
}

// bodyFlow is the flow control of one request on a shared tunnel. The zero
// value uses none.
type bodyFlow struct {
	responseWindow int64 // offered to the client for a streamed response
	uploadAcks     bool  // the client acknowledges what the application took of a streamed upload
}

// sendRequestHead writes the request envelope. Known-small bodies travel
// inline and are fully consumed. streamed reports that the envelope announced
// a streamed body: the caller then owns sending it with streamRequestBody,
// which closes r.Body. The body is also closed when sending the envelope fails.
// When reading it fails, a multiplexed one is left for the server to reset, as
// in streamRequestBody.
// flow announces flow control for the bodies in both directions.
func (s *Server) sendRequestHead(reqID string, r *http.Request, headers map[string][]string, flow bodyFlow, writeMsg func(tunnelproto.Message) error) (streamed bool, err error) {
	requestTimeoutMs := s.requestTimeoutMillis()
	if !hasRequestBody(r) {
		return false, writeMsg(tunnelproto.Message{
			Kind: tunnelproto.KindRequest,
			Request: &tunnelproto.HTTPRequest{
				ID:        reqID,
				Method:    r.Method,
				Path:      r.URL.Path,
				RawPath:   r.URL.RawPath,
				Query:     r.URL.RawQuery,
				Headers:   headers,
				TimeoutMs: requestTimeoutMs,

				ResponseWindow: flow.responseWindow,
			},
		})
	}
	if r.ContentLength > 0 && r.ContentLength <= streamingThreshold {
		pool, size := &requestSmallChunkPool, smallBodyBufferSize
		if r.ContentLength > int64(size) {
			pool, size = &requestFirstChunkPool, streamingThreshold+1
		}
		ref, buf := getPooledBuf(pool, size)
		defer pool.Put(ref)
		n, err := io.ReadFull(r.Body, buf[:int(r.ContentLength)])
		if err == nil || r.ProtoMajor == 1 {
			_ = r.Body.Close()
		}
		if err != nil {
			return false, err
		}
		return false, writeMsg(tunnelproto.Message{
			Kind: tunnelproto.KindRequest,
			Request: &tunnelproto.HTTPRequest{
				ID:        reqID,
				Method:    r.Method,
				Path:      r.URL.Path,
				RawPath:   r.URL.RawPath,
				Query:     r.URL.RawQuery,
				Headers:   headers,
				Body:      buf[:n],
				TimeoutMs: requestTimeoutMs,

				ResponseWindow: flow.responseWindow,
			},
		})
	}
	if err := writeMsg(tunnelproto.Message{
		Kind: tunnelproto.KindRequest,
		Request: &tunnelproto.HTTPRequest{
			ID:        reqID,
			Method:    r.Method,
			Path:      r.URL.Path,
			RawPath:   r.URL.RawPath,
			Query:     r.URL.RawQuery,
			Headers:   headers,
			Streamed:  true,
			TimeoutMs: requestTimeoutMs,

			ResponseWindow: flow.responseWindow,
			FlowControl:    flow.uploadAcks,
		},
	}); err != nil {
		_ = r.Body.Close()
		return true, err
	}
	return true, nil
}

// streamRequestBody copies r.Body after a streamed envelope and ends it with
// KindReqBodyEnd. Tunnel write failures are wrapped in uploadTunnelError.
// Once the upload is stopped, read bytes are discarded and the copy ends with
// errUploadStopped, after draining the rest if finish asked for it. An HTTP/1
// body is then closed, so the visitor's connection can be reused. A
// multiplexed body is left for the server to reset after the handler: closing
// an HTTP/3 body early sends STOP_SENDING ahead of the response's end.
//
// A body read to EOF is closed at once, before its last frames are written.
// From there on (the upload's tail) the request is not used again, which lets
// requestUpload.handOff leave those writes running past the handler.
func (u *requestUpload) streamRequestBody(reqID string, writeMsg func(tunnelproto.Message) error, writeChunk func([]byte) error) (err error) {
	body, contentLength, http1 := u.r.Body, u.r.ContentLength, u.r.ProtoMajor == 1
	bodyClosed := false
	defer func() {
		if !bodyClosed && (!errors.Is(err, errUploadStopped) || http1) {
			_ = body.Close()
		}
	}()
	chunkBufRef, chunkBuf := getPooledBuf(&requestStreamChunkPool, streamingChunkSize)
	defer requestStreamChunkPool.Put(chunkBufRef)
	var sent int64
	for {
		cn, readErr := body.Read(chunkBuf)
		eof := errors.Is(readErr, io.EOF)
		if eof {
			u.bodyEOF.Store(true)
		}
		if u.stopped.Load() {
			u.discardRest(body, chunkBuf, readErr)
			return errUploadStopped
		}
		if eof {
			// The whole body is in; a body at EOF has nothing left to reset.
			_ = body.Close()
			bodyClosed = true
			u.enterTail()
		}
		if cn > 0 {
			sent += int64(cn)
			if wErr := writeChunk(chunkBuf[:cn]); wErr != nil {
				// Stopped while it waited for the client, or interrupted so
				// that the visitor can drain.
				if errors.Is(wErr, errUploadStopped) || (!eof && u.draining.Load()) {
					u.discardRest(body, chunkBuf, readErr)
					return errUploadStopped
				}
				return &uploadTunnelError{err: wErr}
			}
		}
		if readErr != nil {
			if eof {
				if contentLength > 0 && sent != contentLength {
					return io.ErrUnexpectedEOF
				}
				break
			}
			return readErr
		}
	}

	// Signal end of request body.
	if err := writeMsg(tunnelproto.Message{
		Kind:      tunnelproto.KindReqBodyEnd,
		BodyChunk: &tunnelproto.BodyChunk{ID: reqID},
	}); err != nil {
		return &uploadTunnelError{err: err}
	}
	return nil
}

func (s *Server) requestTimeoutMillis() int {
	timeout := s.cfg.RequestTimeout
	if timeout <= 0 {
		return 0
	}
	return int(timeout / time.Millisecond)
}

// maxUnflushedStreamBytes bounds how much already-queued response data is
// written before a flush. Chunks that are queued together are flushed together
// (one TLS record and syscall instead of one per chunk), while a producer that
// stays ahead of the public client still reaches it in bounded batches.
const maxUnflushedStreamBytes = 64 << 10

// writeStreamedResponseBody reads body chunks from the pending queue and
// writes them to the HTTP response writer, flushing whenever the queue drains.
// It returns nil when the upstream stream completed normally. After any error
// the caller must tear the public connection down rather than end the
// truncated response as if it were complete. An idleLimit above zero bounds
// each wait for another chunk, unless the request body still makes progress.
func (s *Server) writeStreamedResponseBody(w http.ResponseWriter, r *http.Request, pending *pendingRequest, idleLimit time.Duration) error {
	bodyReady, doneCh := pending.bodyStream()
	flusher, canFlush := w.(http.Flusher)
	var timer *time.Timer
	var idle <-chan time.Time
	if idleLimit > 0 {
		timer = timerpool.Acquire(idleLimit)
		defer timerpool.Release(timer)
		idle = timer.C
	}
	unflushed := 0
	var consumed int64
	consumedChunks := 0

	for {
		select {
		case <-r.Context().Done():
			return context.Cause(r.Context()) // visitor gone or time limit
		default:
		}
		chunk, done := pending.nextBodyChunk()
		if chunk != nil {
			n, wErr := w.Write(chunk)
			consumed += responseChunkReservation(chunk)
			consumedChunks++
			pending.releaseBodyChunk(chunk)
			if wErr != nil {
				return wErr
			}
			unflushed += n
			if canFlush && (unflushed >= maxUnflushedStreamBytes || !pending.hasQueuedBody()) {
				flusher.Flush()
				unflushed = 0
			}
			if consumed >= streamflow.AckBytes {
				pending.acknowledge(consumedChunks, consumed)
				consumed, consumedChunks = 0, 0
			}
			continue
		}
		if done {
			if pending.wasAborted() {
				return errResponseAborted // the caller cancels the request instead
			}
			pending.acknowledge(consumedChunks, consumed)
			return nil
		}
		// Time out only while waiting for another upstream chunk. A slow
		// public Write/Flush must not expire an already buffered clean end.
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(idleLimit)
		}
		since := time.Now()
		for waiting := true; waiting; {
			select {
			case <-bodyReady:
				waiting = false
			case <-doneCh:
				waiting = false
			case <-idle:
				left := pending.upload.left(since, idleLimit)
				if left <= 0 {
					return streamIdleLimit(idleLimit)
				}
				timer.Reset(left)
			case <-r.Context().Done():
				return context.Cause(r.Context())
			}
		}
	}
}

// flushResponse sends buffered headers and body bytes to the public client.
func flushResponse(w http.ResponseWriter) {
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func readLimitedBody(w http.ResponseWriter, r *http.Request, maxBytes int64) (*bytes.Buffer, func(), error) {
	reader := http.MaxBytesReader(w, r.Body, maxBytes)
	defer func() { _ = reader.Close() }()
	buf := bufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	_, err := buf.ReadFrom(reader)
	if err != nil {
		releasePooledBuffer(buf)
		return nil, nil, err
	}
	return buf, func() { releasePooledBuffer(buf) }, nil
}

// releasePooledBuffer returns buf to the pool unless it grew past
// maxPooledBufferBytes, in which case it is dropped so a single large request
// does not keep an oversized buffer alive for the process lifetime.
func releasePooledBuffer(buf *bytes.Buffer) {
	if buf == nil || buf.Cap() > maxPooledBufferBytes {
		return
	}
	bufferPool.Put(buf)
}

func isBodyTooLargeError(err error) bool {
	var tooLarge *http.MaxBytesError
	return errors.As(err, &tooLarge)
}
