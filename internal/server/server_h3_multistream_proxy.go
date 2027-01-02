package server

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go/http3"

	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/netutil"
	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

func (s *Server) proxyPublicHTTPH3MultiStream(w http.ResponseWriter, r *http.Request, route domain.TunnelRoute, sess *session) {
	reqID := s.nextRequestID()
	if !sess.tryAcquirePending(maxPendingPerSessionFor(s.cfg)) {
		s.writePublicRejection(w, r, http.StatusServiceUnavailable, "tunnel overloaded", rejectionConcurrency)
		return
	}
	defer sess.releasePending()

	stream, err := sess.acquireH3Worker(r.Context(), s.cfg.RequestTimeout)
	if err != nil {
		if limit := limitHit(r); limit != nil {
			s.rejectByLimit(w, r, limit)
			return
		}
		http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
		return
	}
	requeue := true
	var upload *requestUpload
	// Reset only this worker when the public caller leaves. Besides unblocking
	// local stream I/O, STOP_SENDING cancels the client's upstream request.
	// Only cancel here: Close shares unsynchronized frame state with Write, so
	// it runs below once no goroutine can still write the stream.
	cancelDone := make(chan struct{})
	stopCancel := context.AfterFunc(r.Context(), func() {
		cancelH3StreamIO(stream)
		close(cancelDone)
	})
	defer func() {
		if !stopCancel() {
			<-cancelDone // Do not return a worker while its reset is in flight.
		}
		// The response is complete. If only the upload's final tunnel frames
		// remain, the peer may already have read them: let them finish and
		// requeue the worker from the upload goroutine, instead of
		// interrupting a successful upload. Nothing waits for these writes any
		// more, so they get a deadline: a stuck one fails and the worker is
		// closed.
		if upload != nil {
			_ = stream.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		}
		if requeue && r.Context().Err() == nil && upload.handOff(func(completed bool) {
			_ = stream.SetWriteDeadline(time.Time{})
			if !completed || !sess.addH3Worker(stream) {
				closeH3Stream(stream)
			}
		}) {
			return
		}
		upload.finish(false)
		if requeue && upload.completed() && r.Context().Err() == nil {
			_ = stream.SetWriteDeadline(time.Time{})
			if !sess.addH3Worker(stream) {
				closeH3Stream(stream)
			}
			return
		}
		closeH3Stream(stream)
	}()

	requestHeaders := tunnelproto.ShallowCloneHeaders(r.Header)
	netutil.RemoveHopByHopHeadersPreserveUpgrade(requestHeaders)
	preparePublicAccessHeaders(requestHeaders, r, route)
	injectForwardedProxyHeaders(requestHeaders, r)
	injectForwardedFor(requestHeaders, s.clientIP(r))

	useV2 := sess.usesH3StreamV2()
	writeMsg := func(msg tunnelproto.Message) error { return writeH3StreamJSON(stream, msg, useV2) }
	// The worker stream has QUIC flow control of its own. Acknowledgements only
	// tell that the application still takes the upload.
	streamed, err := s.sendRequestHead(reqID, r, requestHeaders, bodyFlow{uploadAcks: true}, writeMsg)
	if err != nil {
		requeue = false
		s.writeUploadFailure(w, r, err)
		return
	}

	frames := &h3FrameWait{stream: stream}
	if !streamed {
		frames.timeout = s.cfg.RequestTimeout
	} else {
		// Upload in the background, so a response sent before the origin
		// reads the whole body reaches the visitor at once. The response
		// header timeout starts when the upload ends.
		// These writes wait for the local application without a deadline. A
		// reset of the worker ends them.
		upload = s.startRequestUpload(w, r, reqID, func(msg tunnelproto.Message) error {
			return writeH3StreamMessage(stream, msg, useV2)
		}, func(payload []byte) error {
			if err := writeH3StreamReqBody(stream, reqID, payload, useV2); err != nil {
				return err
			}
			frames.restart()
			return nil
		}, func() {
			// Abandon a blocked write. The worker is not reused after an
			// interrupted upload.
			requeue = false
			stream.CancelWrite(0)
		}, func(err error) {
			switch {
			case err == nil:
				frames.uploadEnded(s.cfg.RequestTimeout)
			case errors.Is(err, errUploadStopped):
			case isUploadTunnelError(err):
				// A partly written frame cannot be continued. The peer may
				// still have answered, as an older client does when the
				// origin responds early and it resets the worker.
				stream.CancelWrite(0)
				frames.uploadEnded(s.cfg.RequestTimeout)
			default:
				// The visitor's body failed: abandon the request.
				cancelH3StreamIO(stream)
			}
		})
	}

	msg, err := frames.next(stream, useV2)
	for err == nil && msg.Kind == tunnelproto.KindReqAck {
		msg, err = frames.next(stream, useV2)
	}
	if err != nil || msg.Kind != tunnelproto.KindResponse || msg.Response == nil || msg.Response.ID != reqID {
		requeue = false
		uploadErr := upload.failure()
		if limit := limitHit(r, uploadErr); limit != nil {
			s.rejectByLimit(w, r, limit)
			finishUploadAfterResponse(w, r, limit.status, upload)
			return
		}
		if uploadErr != nil {
			s.writeUploadFailure(w, r, uploadErr)
			return
		}
		writeH3HeaderFailure(w, err)
		return
	}
	resp := msg.Response
	if s.handleDelegatedAccessResponse(w, r, route, resp.Status, resp.Headers) {
		if resp.Streamed {
			requeue = false // Unread probe/challenge body frames must not be reused.
		}
		return
	}
	if shouldServeFallbackFavicon(r, resp.Status) {
		if resp.Streamed {
			// Streamed 404 responses may still have unread body frames.
			// Close this worker stream instead of reusing it.
			requeue = false
		}
		writeFallbackFavicon(w, r)
		s.queueDomainTouch(route.Domain.ID)
		return
	}
	if limit := s.responseOverLimit(r, resp); limit != nil {
		if resp.Streamed {
			requeue = false
		}
		s.rejectByLimit(w, r, limit)
		finishUploadAfterResponse(w, r, limit.status, upload)
		return
	}
	respHeaders := resp.Headers
	netutil.RemoveHopByHopHeadersPreserveUpgrade(respHeaders)
	stripUpstreamAltSvc(respHeaders)
	for k, vals := range respHeaders {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	setInlineContentLength(w, r, resp, upload)
	w.WriteHeader(normalizeUpstreamStatus(resp.Status))

	if resp.Streamed {
		flushResponse(w)
		frames.startBody(s.cfg.StreamIdleTimeout)
		reusable, err := writeH3StreamedResponseBody(s.limitResponseBody(w), r, frames, useV2)
		if !reusable {
			requeue = false
		}
		if err != nil {
			s.abortCutResponse(r, err, upload.failure())
			return
		}
	} else {
		b, err := resp.Payload()
		if err == nil && len(b) > 0 {
			_, _ = w.Write(b)
		}
	}
	if status := normalizeUpstreamStatus(resp.Status); drainUploadOnFinish(w, r, status) {
		// HTTP/1: let the visitor finish sending within the drain bound.
		finishUploadAfterResponse(w, r, status, upload)
	} else if upload != nil {
		// The deferred cleanup stops the upload or hands off its tail.
		flushResponse(w)
	}
	s.queueDomainTouch(route.Domain.ID)
}

// writeH3HeaderFailure answers a request that got no usable response header from
// its worker stream. err is nil if the peer sent something else instead. Only a
// missed read deadline means that the application was too slow. Checking for a
// net.Error timeout would not do: a lost connection reports one as well.
func writeH3HeaderFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		http.Error(w, "upstream timeout", http.StatusGatewayTimeout)
		return
	}
	http.Error(w, "tunnel closed", http.StatusBadGateway)
}

// h3FrameWait reads response frames from a worker stream and bounds the wait for
// each of them. While the request body still uploads there is no limit for the
// response header; RequestTimeout starts once the upload ends. Between body
// frames the operator's idle limit applies. Progress of the upload starts either
// one over, because a slow application may still be busy with what was sent. The
// upload goroutine changes the deadline while the handler reads, so both sides
// use mu to keep a deadline from outliving the read.
type h3FrameWait struct {
	stream h3FrameReader

	mu      sync.Mutex
	timeout time.Duration // zero waits forever
	reading bool
	body    bool // the response header has arrived
}

// uploadEnded starts the timeout for the response header, if that is still due.
func (f *h3FrameWait) uploadEnded(timeout time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.body {
		f.timeout = timeout
		f.restartLocked()
	}
}

// startBody sets the idle limit for the body frames that follow.
func (f *h3FrameWait) startBody(idleLimit time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.body, f.timeout = true, idleLimit
}

func (f *h3FrameWait) restart() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restartLocked()
}

func (f *h3FrameWait) restartLocked() {
	if f.reading && f.timeout > 0 {
		_ = f.stream.SetReadDeadline(time.Now().Add(f.timeout))
	}
}

// next reads one frame from src, which reads from the stream, possibly through
// a buffer. The frame may be an acknowledgement of the upload. That needs no
// handling: reading on starts the wait over.
func (f *h3FrameWait) next(src io.Reader, useV2 bool) (tunnelproto.Message, error) {
	f.mu.Lock()
	f.reading = true
	f.restartLocked()
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.reading = false
		if f.timeout > 0 {
			_ = f.stream.SetReadDeadline(time.Time{})
		}
	}()
	return readH3StreamMessageFrom(f.stream, src, 0, useV2)
}

func (s *Server) handlePublicWebSocketH3MultiStream(w http.ResponseWriter, r *http.Request, route domain.TunnelRoute, sess *session) {
	if publicAccessProtected(route) && !publicWebSocketOriginAllowed(r) {
		http.Error(w, "websocket origin not allowed", http.StatusForbidden)
		return
	}
	if !sess.tryAcquireWebSocket(maxPendingPerSessionFor(s.cfg)) {
		s.writePublicRejection(w, r, http.StatusServiceUnavailable, "tunnel overloaded", rejectionConcurrency)
		return
	}
	defer sess.releaseWebSocket()

	streamID := s.nextWSStreamID()
	stream, err := sess.acquireH3Worker(r.Context(), s.cfg.RequestTimeout)
	if err != nil {
		if limit := limitHit(r); limit != nil {
			s.rejectByLimit(w, r, limit)
			return
		}
		http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
		return
	}
	// The relay goroutines below are joined before this runs: Close must not
	// race a Write. A clean close keeps the final close notice instead of
	// resetting it away.
	resetWrite := true
	defer func() {
		stream.CancelRead(0)
		if resetWrite {
			stream.CancelWrite(0)
		}
		_ = stream.Close()
	}()

	headers := tunnelproto.ShallowCloneHeaders(r.Header)
	netutil.RemoveHopByHopHeadersPreserveUpgrade(headers)
	preparePublicAccessHeaders(headers, r, route)
	injectForwardedProxyHeaders(headers, r)
	injectForwardedFor(headers, s.clientIP(r))
	openMsg := tunnelproto.Message{
		Kind: tunnelproto.KindWSOpen,
		WSOpen: &tunnelproto.WSOpen{
			ID:      streamID,
			Method:  r.Method,
			Path:    r.URL.Path,
			RawPath: r.URL.RawPath,
			Query:   r.URL.RawQuery,
			Headers: headers,
		},
	}
	if err := writeH3StreamJSON(stream, openMsg, sess.usesH3StreamV2()); err != nil {
		http.Error(w, "tunnel write failed", http.StatusBadGateway)
		return
	}

	stopOpen := context.AfterFunc(r.Context(), func() { stream.CancelRead(0) })
	msg, err := readH3StreamMessage(stream, s.cfg.RequestTimeout, sess.usesH3StreamV2())
	if !stopOpen() {
		if limit := limitHit(r); limit != nil {
			s.rejectByLimit(w, r, limit)
		}
		return
	}
	if err != nil || msg.Kind != tunnelproto.KindWSOpenAck || msg.WSOpenAck == nil {
		writeH3HeaderFailure(w, err)
		return
	}
	ack := msg.WSOpenAck
	if !ack.OK {
		status, message := publicWSOpenFailure(ack)
		if s.handleDelegatedAccessResponse(w, r, route, status, nil) {
			return
		}
		http.Error(w, message, status)
		return
	}

	checkOrigin := func(*http.Request) bool { return true }
	if publicAccessProtected(route) {
		checkOrigin = publicWebSocketOriginAllowed
	}
	upgrader := websocket.Upgrader{CheckOrigin: checkOrigin}
	if p := ack.Subprotocol; p != "" {
		upgrader.Subprotocols = []string{p}
	}
	publicConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		if writeH3StreamJSON(stream, tunnelproto.Message{
			Kind:    tunnelproto.KindWSClose,
			WSClose: &tunnelproto.WSClose{ID: streamID, Code: websocket.CloseGoingAway, Text: "public upgrade failed"},
		}, sess.usesH3StreamV2()) == nil {
			resetWrite = false
		}
		return
	}
	publicConn.SetReadLimit(webSocketReadLimitFor(s.cfg))
	defer func() { _ = publicConn.Close() }()
	s.queueDomainTouch(route.Domain.ID)

	var writeMu sync.Mutex
	writeStreamJSON := func(msg tunnelproto.Message) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeH3StreamJSON(stream, msg, sess.usesH3StreamV2())
	}
	writeWSData := func(payload []byte, msgType int) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return writeH3StreamWSData(stream, streamID, msgType, payload, sess.usesH3StreamV2())
	}

	readDone := make(chan struct{})
	writeDone := make(chan struct{})

	readRelay := func() {
		defer close(readDone)
		for {
			msgType, payload, err := publicConn.ReadMessage()
			if err != nil {
				_ = writeStreamJSON(tunnelproto.Message{
					Kind:    tunnelproto.KindWSClose,
					WSClose: tunneltransport.WSReadClose(streamID, err),
				})
				return
			}
			if err := writeWSData(payload, msgType); err != nil {
				return
			}
		}
	}
	writeRelay := func() {
		defer close(writeDone)
		for {
			msg, err := readH3StreamMessage(stream, 0, sess.usesH3StreamV2())
			if err != nil {
				return
			}
			switch msg.Kind {
			case tunnelproto.KindWSData:
				if msg.WSData == nil {
					continue
				}
				b, err := msg.WSData.Payload()
				if err != nil {
					continue
				}
				_ = publicConn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
				if err := publicConn.WriteMessage(msg.WSData.MessageType, b); err != nil {
					return
				}
			case tunnelproto.KindWSClose:
				if msg.WSClose == nil {
					return
				}
				_ = publicConn.WriteControl(
					websocket.CloseMessage,
					websocket.FormatCloseMessage(msg.WSClose.Code, msg.WSClose.Text),
					time.Now().Add(5*time.Second),
				)
				return
			}
		}
	}
	if !s.hub.startRelays(readRelay, writeRelay) {
		reason := wsShutdownClose(publicConn, streamID)
		if writeStreamJSON(tunnelproto.Message{Kind: tunnelproto.KindWSClose, WSClose: reason}) == nil {
			resetWrite = false
		}
		return
	}

	select {
	case <-r.Context().Done():
		if limit := limitHit(r); limit != nil {
			s.recordCutByLimit(r, limit)
			reason := limit.wsClose(streamID)
			if writeStreamJSON(tunnelproto.Message{Kind: tunnelproto.KindWSClose, WSClose: reason}) == nil {
				resetWrite = false
			}
			closeWSByLimit(publicConn, reason, readDone)
		}
	case <-readDone:
		// The visitor side ended and its close notice was written; no
		// goroutine writes the stream any more.
		resetWrite = false
	case <-writeDone:
	}
	// Stop both relays and wait for them before the deferred Close.
	// CancelWrite and CancelRead are safe alongside Read and Write, and
	// closing the public connection ends its blocked read or write.
	if resetWrite {
		stream.CancelWrite(0)
	}
	stream.CancelRead(0)
	_ = publicConn.Close()
	<-readDone
	<-writeDone
}

func readH3StreamMessage(stream *http3.Stream, timeout time.Duration, useV2 bool) (tunnelproto.Message, error) {
	if stream == nil {
		return tunnelproto.Message{}, io.EOF
	}
	return readH3StreamMessageFrom(stream, stream, timeout, useV2)
}

// readH3StreamMessageFrom decodes one frame from src, which reads from
// stream (possibly through a buffer); the deadline applies to stream.
func readH3StreamMessageFrom(stream readDeadliner, src io.Reader, timeout time.Duration, useV2 bool) (tunnelproto.Message, error) {
	var msg tunnelproto.Message
	if timeout > 0 {
		_ = stream.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = stream.SetReadDeadline(time.Time{}) }()
	}
	var err error
	if useV2 {
		err = tunnelproto.ReadStreamMessageV2(src, minWSReadLimit*2, &msg)
	} else {
		err = tunnelproto.ReadStreamMessage(src, minWSReadLimit*2, &msg)
	}
	if err != nil {
		return tunnelproto.Message{}, err
	}
	return msg, nil
}

func writeH3StreamJSON(stream *http3.Stream, msg tunnelproto.Message, useV2 bool) error {
	if stream == nil {
		return io.EOF
	}
	_ = stream.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	defer func() { _ = stream.SetWriteDeadline(time.Time{}) }()
	return writeH3StreamMessage(stream, msg, useV2)
}

// writeH3StreamMessage waits as long as the stream's flow control demands.
func writeH3StreamMessage(stream *http3.Stream, msg tunnelproto.Message, useV2 bool) error {
	if useV2 {
		return tunnelproto.WriteStreamJSONV2(stream, msg)
	}
	return tunnelproto.WriteStreamJSON(stream, msg)
}

func writeH3StreamWSData(stream *http3.Stream, streamID string, messageType int, payload []byte, useV2 bool) error {
	if stream == nil {
		return io.EOF
	}
	_ = stream.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	defer func() { _ = stream.SetWriteDeadline(time.Time{}) }()
	if useV2 {
		return tunnelproto.WriteStreamBinaryFrameV2(stream, tunnelproto.BinaryFrameWSData, streamID, messageType, payload)
	}
	return tunnelproto.WriteStreamBinaryFrame(stream, tunnelproto.BinaryFrameWSData, streamID, messageType, payload)
}

// writeH3StreamReqBody waits as long as the local application needs to take
// earlier chunks, which is what holds up the stream's flow control.
func writeH3StreamReqBody(stream *http3.Stream, reqID string, payload []byte, useV2 bool) error {
	if useV2 {
		return tunnelproto.WriteStreamBinaryFrameV2(stream, tunnelproto.BinaryFrameReqBody, reqID, 0, payload)
	}
	return tunnelproto.WriteStreamBinaryFrame(stream, tunnelproto.BinaryFrameReqBody, reqID, 0, payload)
}

// writeH3StreamedResponseBody copies body frames from a worker stream to
// the public response. Like the WS path, it flushes when no further frame
// bytes are waiting (or every maxUnflushedStreamBytes), so chunks that arrive
// together leave in one flush. An idle limit set on frames bounds each wait
// for another one. reusable reports whether the worker stream ended exactly at
// the end frame and may serve another request.
func writeH3StreamedResponseBody(
	w http.ResponseWriter,
	r *http.Request,
	frames *h3FrameWait,
	useV2 bool,
) (reusable bool, err error) {
	flusher, canFlush := w.(http.Flusher)
	src := bufio.NewReaderSize(frames.stream, h3ResponseReadBuffer)
	unflushed := 0
	for {
		msg, err := frames.next(src, useV2)
		if err != nil {
			if frames.timeout > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
				err = streamIdleLimit(frames.timeout)
			}
			return false, err
		}
		switch msg.Kind {
		case tunnelproto.KindRespBody:
			if msg.BodyChunk == nil {
				continue
			}
			b, err := msg.BodyChunk.Payload()
			if err == nil && len(b) > 0 {
				n, wErr := w.Write(b)
				tunnelproto.ReleaseBodyChunk(b)
				if wErr != nil {
					return false, wErr
				}
				unflushed += n
			} else {
				tunnelproto.ReleaseBodyChunk(b)
			}
		case tunnelproto.KindRespBodyEnd:
			if canFlush && unflushed > 0 {
				flusher.Flush()
			}
			if msg.BodyChunk != nil && msg.BodyChunk.Error != "" {
				return false, errResponseAborted
			}
			// Bytes read past the end frame belong to nobody; such a stream
			// must not be reused.
			return src.Buffered() == 0, nil
		}
		// Also after an acknowledgement, which may have been buffered behind
		// the last chunk.
		if canFlush && unflushed > 0 && (unflushed >= maxUnflushedStreamBytes || src.Buffered() == 0) {
			flusher.Flush()
			unflushed = 0
		}
		select {
		case <-r.Context().Done():
			return false, context.Cause(r.Context())
		default:
		}
	}
}

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

// h3FrameReader is the part of a worker stream the response copy uses.
type h3FrameReader interface {
	io.Reader
	readDeadliner
}

// h3ResponseReadBuffer sizes the read-ahead that shows whether further body
// frames are already waiting on a worker stream.
const h3ResponseReadBuffer = 32 << 10
