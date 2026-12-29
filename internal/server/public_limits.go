package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/koltyakov/expose/internal/serviceapi"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

// Tunneled transfers have no size or duration limit of their own. An operator
// who serves other people can set limits, all off by default:
//
//	MaxRequestBytes    one request body
//	MaxResponseBytes   one response body
//	MaxStreamDuration  one request with its response, or one WebSocket
//	StreamIdleTimeout  a pause in both directions once the response body started
//
// A limit hit before the response starts gets a status and a reason in
// X-Expose-Error. Once the status line is out, the transfer is aborted, so the
// visitor never mistakes a cut body for a complete one. WebSockets are closed
// with code 1008. Every hit is counted, and logged like other rejections.

const (
	rejectionRequestSize    = "request-size-limit"
	rejectionResponseSize   = "response-size-limit"
	rejectionStreamDuration = "stream-duration-limit"
	rejectionStreamIdle     = "stream-idle-limit"
)

// wsLimitCloseWait is how long a visitor has to answer the close frame of a
// limit before its connection is dropped.
const wsLimitCloseWait = time.Second

// limitError reports that a transfer hit a limit the operator configured.
type limitError struct {
	reason  string
	status  int // before the response has started
	message string
}

func (e *limitError) Error() string { return e.message }

func (e *limitError) wsClose(streamID string) *tunnelproto.WSClose {
	return &tunnelproto.WSClose{ID: streamID, Code: websocket.ClosePolicyViolation, Text: e.message}
}

func requestSizeLimit(limit int64) *limitError {
	return &limitError{rejectionRequestSize, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body exceeds the limit of %d bytes", limit)}
}

func responseSizeLimit(limit int64) *limitError {
	return &limitError{rejectionResponseSize, http.StatusBadGateway, fmt.Sprintf("response body exceeds the limit of %d bytes", limit)}
}

func streamDurationLimit(limit time.Duration) *limitError {
	return &limitError{rejectionStreamDuration, http.StatusGatewayTimeout, fmt.Sprintf("request exceeds the time limit of %s", limit)}
}

func streamIdleLimit(limit time.Duration) *limitError {
	return &limitError{rejectionStreamIdle, http.StatusGatewayTimeout, fmt.Sprintf("transfer paused longer than the limit of %s", limit)}
}

// limitReasons are the reasons that limitCounters counts.
var limitReasons = []string{
	rejectionRequestSize, rejectionResponseSize, rejectionStreamDuration, rejectionStreamIdle,
	rejectionPublishSize, rejectionPublishFiles, rejectionStorageFull,
}

// limitCounters counts limit hits by reason for the metrics endpoint.
type limitCounters struct {
	requestSize, responseSize, duration, idle atomic.Int64
	publishSize, publishFiles, storageFull    atomic.Int64
}

func (c *limitCounters) forReason(reason string) *atomic.Int64 {
	switch reason {
	case rejectionRequestSize:
		return &c.requestSize
	case rejectionResponseSize:
		return &c.responseSize
	case rejectionStreamDuration:
		return &c.duration
	case rejectionPublishSize:
		return &c.publishSize
	case rejectionPublishFiles:
		return &c.publishFiles
	case rejectionStorageFull:
		return &c.storageFull
	default:
		return &c.idle
	}
}

// durationLimit is the running time limit of one tunneled request. Its context
// carries it under durationLimitKey.
type durationLimit struct {
	until   time.Time
	reached *limitError
}

type durationLimitKey struct{}

func durationLimitOf(r *http.Request) *durationLimit {
	limit, _ := r.Context().Value(durationLimitKey{}).(*durationLimit)
	return limit
}

// over is false for nil, which is no limit.
func (l *durationLimit) over() bool { return l != nil && !time.Now().Before(l.until) }

// startDurationLimit starts the time limit of one tunneled request, including
// what is left to read of its body.
func startDurationLimit(r *http.Request, limit time.Duration) (*http.Request, context.CancelFunc) {
	running := &durationLimit{until: time.Now().Add(limit), reached: streamDurationLimit(limit)}
	if body, ok := r.Body.(*publicDeadlineBody); ok {
		body.limit = running
	}
	ctx := context.WithValue(r.Context(), durationLimitKey{}, running)
	ctx, cancel := context.WithDeadlineCause(ctx, running.until, running.reached)
	return r.WithContext(ctx), cancel
}

// durationLimitMiddleware starts the time limit of requests with a body before
// anything reads that. The WAF inspects the body first, and a visitor could
// otherwise take any time to send it. The limit of requests without a body
// starts in limitPublicRequest. Local services and published sites have none.
func (s *Server) durationLimitMiddleware(next http.Handler) http.Handler {
	limit := s.cfg.MaxStreamDuration
	if limit <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasRequestBody(r) && s.mayTunnel(r) {
			limited, done := startDurationLimit(r, limit)
			defer done()
			r = limited
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) mayTunnel(r *http.Request) bool {
	if serviceapi.IsServicePath(r.URL.Path) {
		return false
	}
	host := normalizeHost(r.Host)
	if _, ok := s.bypasses[host]; ok {
		return false
	}
	_, ok := s.siteHosts.Load(host)
	return !ok
}

// rejectSlowBody answers a request that used up its time limit while the WAF
// read the body. It reports whether it did.
func (s *Server) rejectSlowBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Context().Err() == nil {
		return false
	}
	limit := limitHit(r)
	if limit == nil {
		return false
	}
	if r.ProtoMajor == 1 {
		// Otherwise net/http waits for the rest of the body before it replies.
		_ = r.Body.Close()
	}
	s.rejectByLimit(w, r, limit)
	return true
}

// limitPublicRequest applies the request size and duration limits to a tunneled
// request. It answers the request itself and returns false if the declared size
// is already too large, before the tunnel client hears of it. Otherwise the
// caller goes on with the returned request and calls done at the end.
func (s *Server) limitPublicRequest(w http.ResponseWriter, r *http.Request) (limited *http.Request, done context.CancelFunc, ok bool) {
	if limit := s.cfg.MaxRequestBytes; limit > 0 && hasRequestBody(r) {
		if r.ContentLength > limit {
			s.rejectByLimit(w, r, requestSizeLimit(limit))
			return nil, nil, false
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
	}
	if limit := s.cfg.MaxStreamDuration; limit > 0 && durationLimitOf(r) == nil {
		limited, done := startDurationLimit(r, limit)
		return limited, done, true
	}
	return r, func() {}, true
}

// limitHit finds the limit that ended an exchange, or nil if none did. errs are
// the failures of its request and response body.
func limitHit(r *http.Request, errs ...error) *limitError {
	for _, err := range append(errs, context.Cause(r.Context())) {
		if limit, ok := errors.AsType[*limitError](err); ok {
			return limit
		}
		if tooLarge, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return requestSizeLimit(tooLarge.Limit)
		}
	}
	// net/http cancels an HTTP/1 request after any failed read, also after one
	// that the time limit ended, and may do so before the limit's own timer.
	if limit := durationLimitOf(r); limit.over() && r.Context().Err() != nil {
		return limit.reached
	}
	return nil
}

// rejectByLimit answers a request whose response has not started.
func (s *Server) rejectByLimit(w http.ResponseWriter, r *http.Request, limit *limitError) {
	s.limitHits.forReason(limit.reason).Add(1)
	s.writePublicRejection(w, r, limit.status, limit.message, limit.reason)
}

// recordCutByLimit notes a limit that ended a response or WebSocket in progress.
func (s *Server) recordCutByLimit(r *http.Request, limit *limitError) {
	s.limitHits.forReason(limit.reason).Add(1)
	s.logPublicRejection(r, "public stream stopped by limit", limit.reason, 0)
}

// abortCutResponse ends a response that failed after its status line went out.
// It aborts the connection so the visitor sees a failed transfer instead of a
// silently incomplete response, unless the visitor is already gone. errs are
// the failures of the request and response body.
func (s *Server) abortCutResponse(r *http.Request, errs ...error) {
	if limit := limitHit(r, errs...); limit != nil {
		s.recordCutByLimit(r, limit)
	} else if r.Context().Err() != nil {
		return
	}
	panic(http.ErrAbortHandler)
}

// responseOverLimit checks the size a response declares before any of it is
// sent. A streamed response without Content-Length is counted by
// limitResponseBody instead.
func (s *Server) responseOverLimit(r *http.Request, resp *tunnelproto.HTTPResponse) *limitError {
	limit := s.cfg.MaxResponseBytes
	if limit <= 0 || r.Method == http.MethodHead {
		return nil
	}
	size := int64(0)
	if resp.Streamed {
		size, _ = strconv.ParseInt(strings.TrimSpace(http.Header(resp.Headers).Get("Content-Length")), 10, 64)
	} else if body, err := resp.Payload(); err == nil {
		size = int64(len(body))
	}
	if size <= limit {
		return nil
	}
	return responseSizeLimit(limit)
}

// limitResponseBody returns a writer that fails with a limitError once the
// body passes the response size limit. Everything up to the limit is sent.
func (s *Server) limitResponseBody(w http.ResponseWriter) http.ResponseWriter {
	if s.cfg.MaxResponseBytes <= 0 {
		return w
	}
	return &limitedResponseWriter{ResponseWriter: w, limit: s.cfg.MaxResponseBytes, left: s.cfg.MaxResponseBytes}
}

type limitedResponseWriter struct {
	http.ResponseWriter
	limit, left int64
}

func (w *limitedResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *limitedResponseWriter) Write(p []byte) (int, error) {
	over := int64(len(p)) > w.left
	if over {
		p = p[:w.left]
	}
	n, err := w.ResponseWriter.Write(p)
	w.left -= int64(n)
	if err == nil && over {
		err = responseSizeLimit(w.limit)
	}
	return n, err
}

func (w *limitedResponseWriter) Flush() { flushResponse(w.ResponseWriter) }

// closeWSByLimit tells the visitor why its WebSocket ends and gives it a moment
// to answer. Dropping the connection at once could discard the close frame.
func closeWSByLimit[T any](conn *websocket.Conn, reason *tunnelproto.WSClose, readDone <-chan T) {
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(reason.Code, reason.Text), time.Now().Add(wsLimitCloseWait))
	timer := time.NewTimer(wsLimitCloseWait)
	defer timer.Stop()
	select {
	case <-readDone:
	case <-timer.C:
	}
}
