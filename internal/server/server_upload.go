package server

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

// A streamed request body is copied to the tunnel by a background goroutine,
// so the handler can relay the origin's response while the visitor is still
// sending. That covers an early final response (413, 401, a redirect) and a
// full-duplex 200 that streams while it reads. Response headers never cut the
// upload short. Only after the final response has been relayed in full does
// the handler stop forwarding, allow a bounded drain, and interrupt the read.
// The request body is never used after the handler ends. finish joins the
// goroutine before the handler returns. Once the whole body has been read and
// closed, only tunnel writes remain: a handler that owns its tunnel exclusively
// may instead handOff those writes, so a peer that answered as soon as it read
// the end marker does not cost a reusable tunnel.

const (
	// uploadDrainTimeout is how long an HTTP/1 visitor may send nothing after
	// the response is complete before the drain ends. What does arrive is
	// discarded: closing a connection with unread input resets it, and the
	// visitor then loses whatever part of the response it has not read yet.
	// A drained connection can also serve another request. HTTP/2 and HTTP/3
	// end the stream cleanly with no drain.
	uploadDrainTimeout = 500 * time.Millisecond
	// uploadDrainLimit bounds the whole drain for a visitor that keeps sending.
	uploadDrainLimit = 5 * time.Second
	// uploadInterruptRetry re-applies the read interrupt. Each body Read can
	// install its own idle deadline and overwrite the previous one.
	uploadInterruptRetry = 20 * time.Millisecond
)

var errUploadStopped = errors.New("request upload stopped after the response completed")

// uploadTunnelError marks an upload that failed writing to the tunnel rather
// than reading from the visitor.
type uploadTunnelError struct{ err error }

func (e *uploadTunnelError) Error() string { return e.err.Error() }
func (e *uploadTunnelError) Unwrap() error { return e.err }

func isUploadTunnelError(err error) bool {
	var tunnelErr *uploadTunnelError
	return errors.As(err, &tunnelErr)
}

// uploadProgress records when a streamed request body last moved: a chunk went
// into the tunnel, or the client reported that the application took some. What
// the client still queues can keep a slow application busy long after the last
// chunk was sent, so timeouts count from here. The zero value has no progress.
type uploadProgress struct {
	at atomic.Int64 // since uploadProgressEpoch
}

// uploadProgressEpoch makes the stored times monotonic.
var uploadProgressEpoch = time.Now()

func (p *uploadProgress) touch() { p.at.Store(int64(time.Since(uploadProgressEpoch))) }

// left returns what remains of timeout, which started at since and starts over
// with every progress.
func (p *uploadProgress) left(since time.Time, timeout time.Duration) time.Duration {
	if last := uploadProgressEpoch.Add(time.Duration(p.at.Load())); last.After(since) {
		since = last
	}
	return timeout - time.Since(since)
}

type requestUpload struct {
	r       *http.Request
	rc      *http.ResponseController
	stopped atomic.Bool
	bodyEOF atomic.Bool
	// draining lets a stopped upload read on and discard; drained counts
	// those reads.
	draining atomic.Bool
	drained  atomic.Int64
	done     chan struct{}

	// interruptTunnel, when set, unblocks a pending tunnel write. It must be
	// safe to call concurrently with that write.
	interruptTunnel func()

	// onStop, when set, ends a wait for the client's permission to send more.
	// Unlike interruptTunnel it leaves the tunnel usable, so finish calls it
	// before letting the visitor drain. Only the handler uses it.
	onStop func()

	// stopDrain, when closed, ends a drain early: the server is shutting down.
	stopDrain <-chan struct{}

	mu  sync.Mutex
	err error
	// tail is set once the body was read to EOF and closed: from then on
	// the goroutine only writes the tunnel and never touches the request.
	tail bool
	// ended is set after onEnd ran; settle, registered by handOff before
	// that, then runs on the upload goroutine.
	ended  bool
	settle func(completed bool)
}

// startRequestUpload streams the rest of r.Body after the streamed request
// envelope has been sent. onEnd runs on the upload goroutine once copying
// stops: err is nil after a complete upload, errUploadStopped after stop, or
// the failure. The failure is readable through failure before onEnd runs.
func (s *Server) startRequestUpload(
	w http.ResponseWriter,
	r *http.Request,
	reqID string,
	writeMsg func(tunnelproto.Message) error,
	writeChunk func([]byte) error,
	interruptTunnel func(),
	onEnd func(error),
) *requestUpload {
	rc := http.NewResponseController(w)
	// HTTP/1 net/http otherwise consumes the unread request body before the
	// first response write, which would race the upload goroutine.
	_ = rc.EnableFullDuplex()
	u := &requestUpload{r: r, rc: rc, done: make(chan struct{}), interruptTunnel: interruptTunnel, stopDrain: s.stopUploadDrains}
	go func() {
		err := u.streamRequestBody(reqID, writeMsg, writeChunk)
		u.mu.Lock()
		u.err = err
		u.mu.Unlock()
		if onEnd != nil {
			onEnd(err)
		}
		u.mu.Lock()
		u.ended = true
		settle := u.settle
		u.mu.Unlock()
		close(u.done)
		if settle != nil {
			settle(err == nil)
		}
	}()
	return u
}

// enterTail records that the body was read in full and closed, so the
// remaining tunnel writes may be handed off.
func (u *requestUpload) enterTail() {
	u.mu.Lock()
	u.tail = true
	u.mu.Unlock()
}

// handOff lets an upload that is past the visitor's body finish its tunnel
// writes after the handler returns, instead of interrupting them. It succeeds
// only in that state: the request body is already closed and nothing but the
// tunnel is still in use. settle then runs on the upload goroutine once the
// writes end, with whether the end marker was sent, and becomes the tunnel's
// only remaining user. The caller must not touch the tunnel after a true
// return. Each tunnel write must carry its own deadline, which bounds a write
// that never completes.
//
// It returns false, changing nothing, while the visitor's body is still being
// read or once the upload has ended; the caller then uses finish as usual.
func (u *requestUpload) handOff(settle func(completed bool)) bool {
	if u == nil || settle == nil {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.tail || u.ended {
		return false
	}
	u.settle = settle
	return true
}

// failure reports why the upload failed before it was stopped. It returns nil
// while the upload runs, after it completes, or after stop.
func (u *requestUpload) failure() error {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if errors.Is(u.err, errUploadStopped) {
		return nil
	}
	return u.err
}

// completed reports whether the entire body and its end marker were sent.
func (u *requestUpload) completed() bool {
	if u == nil {
		return true
	}
	select {
	case <-u.done:
	default:
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.err == nil
}

func (u *requestUpload) doneCh() <-chan struct{} {
	if u == nil {
		return nil
	}
	return u.done
}

// finish stops forwarding and joins the upload goroutine. Call it only once
// the final response is complete (or abandoned); a finished upload returns at
// once. drain lets an HTTP/1 visitor finish sending within the bounds.
func (u *requestUpload) finish(drain bool) {
	if u == nil {
		return
	}
	select {
	case <-u.done:
		return
	default:
	}
	u.draining.Store(drain)
	u.stopped.Store(true)
	if u.onStop != nil {
		u.onStop()
	}
	if drain && u.awaitDrain() {
		return
	}
	u.draining.Store(false)
	if u.interruptTunnel != nil {
		u.interruptTunnel()
	}
	ticker := time.NewTicker(uploadInterruptRetry)
	defer ticker.Stop()
	for {
		if u.bodyEOF.Load() {
			// net/http may already be reading the next HTTP/1 request. Only
			// the tunnel write or upload cleanup is still in progress.
			<-u.done
			return
		}
		if err := u.rc.SetReadDeadline(time.Now()); err != nil {
			// Writers without deadline support (tests, wrappers) fall back to
			// closing the body, which unblocks HTTP/2, HTTP/3 and pipe readers.
			_ = u.r.Body.Close()
		}
		select {
		case <-u.done:
			return
		case <-ticker.C:
		}
	}
}

// awaitDrain waits for the visitor to finish sending and reports whether the
// upload ended. It gives up on a visitor that went quiet or reached
// uploadDrainLimit, and once the server shuts down. A pending tunnel write
// would keep the visitor's body from being read, so it is interrupted once it
// has had its time.
func (u *requestUpload) awaitDrain() bool {
	limit := time.NewTimer(uploadDrainLimit)
	defer limit.Stop()
	ticker := time.NewTicker(uploadDrainTimeout)
	defer ticker.Stop()
	interrupt := u.interruptTunnel
	for seen := u.drained.Load(); ; {
		select {
		case <-u.done:
			return true
		case <-limit.C:
			return false
		case <-u.stopDrain:
			return false
		case <-ticker.C:
		}
		drained := u.drained.Load()
		if drained == seen {
			if interrupt == nil {
				return false
			}
			interrupt()
			interrupt = nil
		}
		seen = drained
	}
}

// discardRest reads the rest of a stopped upload for as long as finish lets it
// drain. readErr is the result of the last read.
func (u *requestUpload) discardRest(body io.Reader, buf []byte, readErr error) {
	for readErr == nil && u.draining.Load() {
		u.drained.Add(1)
		_, readErr = body.Read(buf)
		if errors.Is(readErr, io.EOF) {
			u.bodyEOF.Store(true)
		}
	}
}

// drainUploadOnFinish reports whether finish should let the visitor finish
// sending. Only HTTP/1 benefits: draining keeps the connection reusable, and
// multiplexed protocols end the stream cleanly without it. The drain runs only
// once the visitor can already tell the response is complete. A chunked
// HTTP/1 body ends when the handler returns, so it must not wait on a drain;
// net/http still half-closes and lingers before closing that connection.
func drainUploadOnFinish(w http.ResponseWriter, r *http.Request, status int) bool {
	if r == nil || r.ProtoMajor != 1 {
		return false
	}
	if r.Method == http.MethodHead || status == http.StatusNoContent || status == http.StatusNotModified {
		return true
	}
	return w.Header().Get("Content-Length") != ""
}

// writeUploadFailure answers a request whose upload failed before any
// response header was written.
func (s *Server) writeUploadFailure(w http.ResponseWriter, r *http.Request, err error) {
	if limit := limitHit(r, err); limit != nil {
		s.rejectByLimit(w, r, limit)
		return
	}
	switch {
	case errors.Is(err, tunneltransport.ErrWritePumpBackpressure):
		s.writePublicRejection(w, r, http.StatusServiceUnavailable, "tunnel overloaded", rejectionBackpressure)
	default:
		http.Error(w, "tunnel write failed", http.StatusBadGateway)
	}
}

// setInlineContentLength declares the length of an inline response while the
// upload still runs. The handler returns only after the upload is stopped, so
// without it an HTTP/1 visitor would wait out the drain for the body's end.
func setInlineContentLength(w http.ResponseWriter, r *http.Request, resp *tunnelproto.HTTPResponse, upload *requestUpload) {
	if upload == nil || resp == nil || resp.Streamed || r.Method == http.MethodHead {
		return
	}
	select {
	case <-upload.done:
		return
	default:
	}
	status := normalizeUpstreamStatus(resp.Status)
	if status == http.StatusNoContent || status == http.StatusNotModified {
		return
	}
	header := w.Header()
	if header.Get("Content-Length") != "" || header.Get("Transfer-Encoding") != "" {
		return
	}
	body, err := resp.Payload()
	if err != nil {
		return
	}
	header.Set("Content-Length", strconv.Itoa(len(body)))
}
