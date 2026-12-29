package server

import (
	"sync"
	"time"

	"github.com/koltyakov/expose/internal/tunnelproto"
)

const (
	// baseResponseWindow is what every tunnel may have unacknowledged. A
	// larger window is borrowed from Server.responseLoans, and only by
	// visitors fast enough to need it. Queue budgets that cannot fit this
	// window keep the plain bounded queue.
	baseResponseWindow = 2 << 20

	// A window has to cover one round trip to the client. It doubles while
	// visitors empty it within windowGrowTime, and halves when they need
	// longer than windowReviewInterval, which no round trip takes.
	windowGrowTime       = time.Second
	windowReviewInterval = 2 * time.Second
)

// responseWindow sizes the flow control window of one tunnel. Slow visitors
// gain nothing from a large window, it only parks more of their download in
// the server's queue, which all tunnels share.
type responseWindow struct {
	mu     sync.Mutex
	extra  int64 // window beyond baseResponseWindow
	lent   int64 // held from the loan pool, at least extra
	closed bool

	round      int64 // consumed since roundStart
	roundStart time.Time
	keptUp     bool // a visitor emptied its queue during this round

	recent int64 // consumed since the last review
	review *time.Timer
}

// acknowledgeResponse tells a client that uses flow control that the visitor
// received the oldest chunks of a response, and how large the tunnel's window
// is now. It never blocks.
func (s *session) acknowledgeResponse(id string, chunks int, window int64) {
	if s.writer != nil {
		s.acks.Add(id, chunks, window, s.sendResponseAck)
	}
}

// announceResponseWindow sends a new window without acknowledging anything.
func (s *session) announceResponseWindow(window int64) {
	s.acknowledgeResponse("", 0, window)
}

func (s *session) sendResponseAck(id string, chunks int, window int64) error {
	return s.writer.WriteJSONWait(tunnelproto.Message{Kind: tunnelproto.KindRespAck, RespAck: &tunnelproto.ResponseAck{ID: id, Chunks: chunks, Window: window}})
}

// responseWindowLimit is the largest window for sess, or zero when its queue
// budget is missing or too small for flow control. The other half of the
// budget is left for the minimum share that clients grant every response.
func (s *Server) responseWindowLimit(sess *session) int64 {
	limit := sess.queuedResponses.limit
	if global := s.queuedResponses.limit; global > 0 {
		limit = min(limit, global)
	}
	if limit/2 < baseResponseWindow {
		return 0
	}
	return limit / 2
}

// responseWindow is the flow control offer for responses on sess.
func (s *Server) responseWindow(sess *session) int64 {
	if s.responseWindowLimit(sess) == 0 {
		return 0
	}
	w := &sess.window
	w.mu.Lock()
	defer w.mu.Unlock()
	return baseResponseWindow + w.extra
}

// responseConsumed records that a visitor received n bytes of queue capacity,
// grows the window if it holds the visitor back, and returns its size. keptUp
// reports that nothing was left in the queue of that response.
func (s *Server) responseConsumed(sess *session, n int64, keptUp bool) int64 {
	limit := s.responseWindowLimit(sess)
	w := &sess.window
	w.mu.Lock()
	defer w.mu.Unlock()
	size := baseResponseWindow + w.extra
	if w.closed || limit == 0 {
		return size
	}
	w.recent += n
	now := time.Now()
	if now.Sub(w.roundStart) > windowGrowTime {
		w.round, w.roundStart, w.keptUp = 0, now, false
	}
	w.round += n
	w.keptUp = w.keptUp || keptUp
	if w.round < size {
		return size
	}
	grow := w.keptUp
	w.round, w.roundStart, w.keptUp = 0, now, false
	extra := min(2*size, limit) - baseResponseWindow
	if !grow || extra <= w.extra {
		return size
	}
	if extra > w.lent {
		if !s.responseLoans.acquire(extra - w.lent) {
			return size
		}
		w.lent = extra
	}
	w.extra = extra
	if w.review == nil {
		w.recent = 0
		w.review = time.AfterFunc(windowReviewInterval, func() { s.reviewResponseWindow(sess) })
	}
	return baseResponseWindow + extra
}

// reviewResponseWindow shrinks a window that visitors no longer use up and
// returns what it borrowed.
func (s *Server) reviewResponseWindow(sess *session) {
	w := &sess.window
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	before := w.extra
	if size := baseResponseWindow + w.extra; w.recent < size {
		w.extra = max(size/2, baseResponseWindow) - baseResponseWindow
	}
	w.recent = 0
	// The client may still fill the window it had until now, and a stalled
	// visitor keeps its queue. Return only what neither can occupy.
	if keep := max(before, sess.queuedResponses.used.Load()-baseResponseWindow); keep < w.lent {
		s.responseLoans.release(w.lent - keep)
		w.lent = keep
	}
	if w.extra != before {
		sess.announceResponseWindow(baseResponseWindow + w.extra)
	}
	if w.lent == 0 {
		w.review = nil
		return
	}
	w.review.Reset(windowReviewInterval)
}

// closeResponseWindow returns everything a finished session borrowed.
func (s *Server) closeResponseWindow(sess *session) {
	w := &sess.window
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.review != nil {
		w.review.Stop()
	}
	s.responseLoans.release(w.lent)
	w.extra, w.lent = 0, 0
}
