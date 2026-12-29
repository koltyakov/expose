// Package streamflow paces streamed HTTP bodies that share one tunnel
// connection. The receiver cannot stop reading the tunnel for one slow
// consumer, so without pacing it has to queue what that consumer has not taken
// yet and give up on the body once the queue is full. With pacing the sender
// counts what is in flight, charged as the receiver charges its queue, and
// waits for acknowledgements before sending more. The window limits data in
// transit, never the size or the duration of a body.
//
// The client paces responses this way and the server paces uploads.
package streamflow

import (
	"context"
	"sync"
)

// MinShare is what every body may have in flight even while others hold the
// whole window. It must exceed one full body chunk plus the consumption the
// receiver may leave unacknowledged, or a body could wait for an
// acknowledgement that is not coming.
const MinShare = 1 << 20

// AckBytes is how much a consumer takes between acknowledgements, so small
// chunks do not each cost a frame. A receiver may leave up to this much
// unacknowledged when a body pauses. Such a body, an event stream for example,
// may stay like that for hours with nothing really in flight. It must not take
// a share of the window from others.
const AckBytes = 64 << 10

// Sender paces all bodies sent over one tunnel. The zero value is ready.
type Sender struct {
	mu       sync.Mutex
	byID     map[string]*Flow
	window   int64         // what all flows may have in flight together
	inFlight int64         // over the active flows
	active   int64         // flows with at least AckBytes in flight
	changed  chan struct{} // closed when a waiting sender should look again
}

// Flow is one streamed body. It outlives its sending goroutine until the
// receiver has acknowledged everything or the request was cancelled.
type Flow struct {
	sender   *Sender
	id       string
	charges  []int64 // one for each unacknowledged chunk, oldest first
	inFlight int64
	sent     bool // the sending goroutine has ended
	closed   bool
	unpaced  bool
}

// Open starts tracking a body. It returns nil, which paces nothing, when the
// receiver did not offer a window.
func (s *Sender) Open(id string, window int64) *Flow {
	if window <= 0 {
		return nil
	}
	flow := &Flow{sender: s, id: id}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resizeLocked(window)
	if prev := s.byID[id]; prev != nil {
		s.removeLocked(prev)
	}
	if s.byID == nil {
		s.byID = make(map[string]*Flow)
	}
	s.byID[id] = flow
	return flow
}

// Resize applies a window that the receiver sent with an acknowledgement.
func (s *Sender) Resize(window int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resizeLocked(window)
}

func (s *Sender) resizeLocked(window int64) {
	if window <= 0 || window == s.window {
		return
	}
	s.window = window
	s.wakeLocked()
}

// Acknowledge records that the consumer has taken the oldest chunks.
func (s *Sender) Acknowledge(id string, chunks int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	flow := s.byID[id]
	if flow == nil || chunks <= 0 {
		return
	}
	chunks = min(chunks, len(flow.charges))
	var n int64
	for _, charge := range flow.charges[:chunks] {
		n += charge
	}
	flow.charges = flow.charges[chunks:]
	s.chargeLocked(flow, -n)
	s.wakeLocked()
	if flow.sent && flow.inFlight == 0 {
		s.removeLocked(flow)
	}
}

// Cancel forgets a body whose request has ended.
func (s *Sender) Cancel(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if flow := s.byID[id]; flow != nil {
		s.removeLocked(flow)
	}
}

// Unpace stops waiting for acknowledgements of a body that the receiver only
// discards from now on, because it has finished the request. The sender may
// still have to send the rest, for example so that a visitor who reads the
// response only after its upload gets there.
func (s *Sender) Unpace(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if flow := s.byID[id]; flow != nil {
		flow.unpaced = true
		s.removeLocked(flow)
	}
}

func (s *Sender) removeLocked(flow *Flow) {
	flow.closed = true
	flow.charges = nil
	delete(s.byID, flow.id)
	s.chargeLocked(flow, -flow.inFlight)
	s.wakeLocked()
}

// chargeLocked changes what flow has in flight by n.
func (s *Sender) chargeLocked(flow *Flow, n int64) {
	if flow.inFlight >= AckBytes {
		s.inFlight -= flow.inFlight
		s.active--
	}
	flow.inFlight += n
	if flow.inFlight >= AckBytes {
		s.inFlight += flow.inFlight
		s.active++
	}
}

func (s *Sender) wakeLocked() {
	if s.changed != nil {
		close(s.changed)
		s.changed = nil
	}
}

// Reserve waits until a chunk that occupies charge bytes at the receiver may
// be sent.
func (flow *Flow) Reserve(ctx context.Context, charge int64) error {
	if flow == nil || charge <= 0 {
		return nil
	}
	s := flow.sender
	for {
		s.mu.Lock()
		if flow.unpaced {
			s.mu.Unlock()
			return nil
		}
		if flow.closed {
			s.mu.Unlock()
			return context.Canceled
		}
		if flow.admitsLocked(charge) {
			flow.charges = append(flow.charges, charge)
			s.chargeLocked(flow, charge)
			s.mu.Unlock()
			return nil
		}
		if s.changed == nil {
			s.changed = make(chan struct{})
		}
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

// admitsLocked splits the window evenly between active bodies. A single one
// may use all of it, because the window divided by the round trip to the
// receiver is also the fastest it can go.
func (flow *Flow) admitsLocked(charge int64) bool {
	s := flow.sender
	next := flow.inFlight + charge
	if next <= MinShare {
		return true
	}
	active, inFlight := s.active, s.inFlight+charge
	if flow.inFlight < AckBytes {
		active++
		inFlight += flow.inFlight
	}
	return next <= s.window/active && inFlight <= s.window
}

// Finish ends sending. Chunks still in flight stay counted until the receiver
// acknowledges them, because they still occupy its queue.
func (flow *Flow) Finish() {
	if flow == nil {
		return
	}
	s := flow.sender
	s.mu.Lock()
	defer s.mu.Unlock()
	flow.sent = true
	if !flow.closed && flow.inFlight == 0 {
		s.removeLocked(flow)
	}
}
