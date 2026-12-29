package client

import (
	"context"
	"sync"

	"github.com/koltyakov/expose/internal/tunnelproto"
)

// minResponseShare is what every streamed response may have in flight even
// while others hold the whole window. It must exceed one full body chunk plus
// the consumption the server may leave unacknowledged, or a stream could wait
// for an acknowledgement that is not coming.
const minResponseShare = 1 << 20

// idleResponseBytes is what the server may leave unacknowledged when a
// response pauses (responseAckBytes there). Such a response, an event stream
// for example, may stay like that for hours with nothing really in flight. It
// must not take a share of the window from downloads.
const idleResponseBytes = 64 << 10

// responseFlows paces streamed response bodies on a shared tunnel. The server
// cannot stop reading the tunnel for one slow visitor, so without pacing it
// has to queue what the visitor has not read yet and drop the response once
// that queue is full. Here the client counts what is in flight, charged as the
// server charges its queue, and waits for acknowledgements before sending more.
type responseFlows struct {
	mu       sync.Mutex
	byID     map[string]*responseFlow
	window   int64         // what all flows may have in flight together
	inFlight int64         // over the active flows
	active   int64         // flows with at least idleResponseBytes in flight
	changed  chan struct{} // closed when a waiting sender should look again
}

// responseFlow is one streamed response. It outlives the forwarding goroutine
// until the server has acknowledged everything or cancelled the request.
type responseFlow struct {
	flows    *responseFlows
	id       string
	charges  []int64 // one for each unacknowledged chunk, oldest first
	inFlight int64
	sent     bool // the forwarding goroutine has ended
	closed   bool
}

// open starts tracking a response. It returns nil, which paces nothing, when
// the server did not offer flow control.
func (f *responseFlows) open(id string, window int64) *responseFlow {
	if window <= 0 {
		return nil
	}
	flow := &responseFlow{flows: f, id: id}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resizeLocked(window)
	if prev := f.byID[id]; prev != nil {
		f.removeLocked(prev)
	}
	if f.byID == nil {
		f.byID = make(map[string]*responseFlow)
	}
	f.byID[id] = flow
	return flow
}

// resize applies a window that the server sent with an acknowledgement.
func (f *responseFlows) resize(window int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resizeLocked(window)
}

func (f *responseFlows) resizeLocked(window int64) {
	if window <= 0 || window == f.window {
		return
	}
	f.window = window
	f.wakeLocked()
}

// acknowledge records that the visitor has received the oldest chunks.
func (f *responseFlows) acknowledge(id string, chunks int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	flow := f.byID[id]
	if flow == nil || chunks <= 0 {
		return
	}
	chunks = min(chunks, len(flow.charges))
	var n int64
	for _, charge := range flow.charges[:chunks] {
		n += charge
	}
	flow.charges = flow.charges[chunks:]
	f.chargeLocked(flow, -n)
	f.wakeLocked()
	if flow.sent && flow.inFlight == 0 {
		f.removeLocked(flow)
	}
}

// cancel forgets a response the server has given up on.
func (f *responseFlows) cancel(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if flow := f.byID[id]; flow != nil {
		f.removeLocked(flow)
	}
}

func (f *responseFlows) removeLocked(flow *responseFlow) {
	flow.closed = true
	flow.charges = nil
	delete(f.byID, flow.id)
	f.chargeLocked(flow, -flow.inFlight)
	f.wakeLocked()
}

// chargeLocked changes what flow has in flight by n.
func (f *responseFlows) chargeLocked(flow *responseFlow, n int64) {
	if flow.inFlight >= idleResponseBytes {
		f.inFlight -= flow.inFlight
		f.active--
	}
	flow.inFlight += n
	if flow.inFlight >= idleResponseBytes {
		f.inFlight += flow.inFlight
		f.active++
	}
}

func (f *responseFlows) wakeLocked() {
	if f.changed != nil {
		close(f.changed)
		f.changed = nil
	}
}

// reserve waits until a chunk of size bytes may be sent.
func (flow *responseFlow) reserve(ctx context.Context, size int) error {
	if flow == nil || size <= 0 {
		return nil
	}
	f := flow.flows
	charge := tunnelproto.BodyChunkCapacity(size)
	for {
		f.mu.Lock()
		if flow.closed {
			f.mu.Unlock()
			return context.Canceled
		}
		if flow.admitsLocked(charge) {
			flow.charges = append(flow.charges, charge)
			f.chargeLocked(flow, charge)
			f.mu.Unlock()
			return nil
		}
		if f.changed == nil {
			f.changed = make(chan struct{})
		}
		changed := f.changed
		f.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// admitsLocked splits the window evenly between active responses. A single
// response may use all of it, because the window divided by the round trip to
// the server is also the fastest it can go.
func (flow *responseFlow) admitsLocked(charge int64) bool {
	f := flow.flows
	next := flow.inFlight + charge
	if next <= minResponseShare {
		return true
	}
	active, inFlight := f.active, f.inFlight+charge
	if flow.inFlight < idleResponseBytes {
		active++
		inFlight += flow.inFlight
	}
	return next <= f.window/active && inFlight <= f.window
}

// finish ends sending. Chunks still in flight stay counted until the server
// acknowledges them, because they still occupy its queue.
func (flow *responseFlow) finish() {
	if flow == nil {
		return
	}
	f := flow.flows
	f.mu.Lock()
	defer f.mu.Unlock()
	flow.sent = true
	if !flow.closed && flow.inFlight == 0 {
		f.removeLocked(flow)
	}
}
