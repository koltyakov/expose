package streamflow

import "sync"

// Acks collects acknowledgements until the tunnel can take them. One goroutine
// sends them one at a time, so while the tunnel is stalled they add up here and
// occupy a single place in the control queue. Filling that queue would make the
// next control message time out, which closes the tunnel. The zero value is
// ready.
type Acks struct {
	mu      sync.Mutex
	chunks  map[string]int // by request ID, not sent yet
	window  int64          // latest window, sent along
	sending bool
}

// SendAck writes one acknowledgement, waiting for room in the control queue.
// It fails only when the tunnel is gone.
type SendAck func(id string, chunks int, window int64) error

// Add acknowledges the oldest chunks of a body and announces the receiver's
// current window, if it sizes one. It never blocks. No count is lost while the
// tunnel lives, because that would shrink the sender's window for good.
func (a *Acks) Add(id string, chunks int, window int64, send SendAck) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.chunks == nil {
		a.chunks = make(map[string]int)
	}
	a.chunks[id] += chunks
	a.window = window
	if !a.sending {
		a.sending = true
		go a.run(send)
	}
}

func (a *Acks) run(send SendAck) {
	for {
		id, chunks, window, ok := a.next()
		if !ok {
			return
		}
		if err := send(id, chunks, window); err != nil {
			// The tunnel is gone, and every body on it.
			a.mu.Lock()
			clear(a.chunks)
			a.sending = false
			a.mu.Unlock()
			return
		}
	}
}

func (a *Acks) next() (id string, chunks int, window int64, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, chunks := range a.chunks {
		delete(a.chunks, id)
		return id, chunks, a.window, true
	}
	a.sending = false
	return "", 0, 0, false
}
