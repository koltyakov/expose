package client

import (
	"context"
	"sync"
	"time"

	"github.com/koltyakov/expose/internal/tunnelproto"
)

func (c *Client) upstreamIdleTimeout(req *tunnelproto.HTTPRequest) time.Duration {
	if req != nil && req.TimeoutMs > 0 {
		return time.Duration(req.TimeoutMs) * time.Millisecond
	}
	if c.cfg.Timeout > 0 {
		return c.cfg.Timeout
	}
	return 2 * time.Minute
}

// requestActivity bounds an upstream header wait while allowing an active
// upload to outlive that timeout. A timer callback rechecks the deadline under
// the lock so a concurrent touch cannot be canceled by an expired callback.
type requestActivity struct {
	mu       sync.Mutex
	timer    *time.Timer
	deadline time.Time
	timeout  time.Duration
	cancel   context.CancelFunc
	stopped  bool
	expired  bool // the timeout cancelled the request
}

func newRequestActivity(timeout time.Duration, cancel context.CancelFunc) *requestActivity {
	a := &requestActivity{timeout: timeout, cancel: cancel}
	if timeout > 0 {
		a.mu.Lock()
		a.deadline = time.Now().Add(timeout)
		a.timer = time.AfterFunc(timeout, a.expire)
		a.mu.Unlock()
	}
	return a
}

// touch only moves the deadline. The callback rechecks it, so busy uploads
// need not modify the runtime timer heap on every chunk.
func (a *requestActivity) touch() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.deadline = time.Now().Add(a.timeout)
}

func (a *requestActivity) expire() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped {
		return
	}
	if remaining := time.Until(a.deadline); remaining > 0 {
		a.timer.Reset(remaining)
		return
	}
	a.stopped = true
	a.expired = true
	a.cancel()
}

// timedOut reports whether the inactivity timeout cancelled the request.
func (a *requestActivity) timedOut() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.expired
}

// stop ends the wait, once headers arrived or the request failed.
func (a *requestActivity) stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopped = true
	if a.timer != nil {
		a.timer.Stop()
	}
}
