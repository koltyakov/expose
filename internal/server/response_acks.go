package server

import (
	"sync"

	"github.com/koltyakov/expose/internal/tunnelproto"
)

// responseAcks collects acknowledgements until the tunnel can take them. One
// goroutine sends them one at a time, so while the tunnel is stalled they add
// up here and occupy a single place in the control queue. Filling that queue
// would make the next control message time out, which closes the tunnel.
type responseAcks struct {
	mu      sync.Mutex
	chunks  map[string]int // by request ID, not sent yet
	window  int64          // latest window, sent along
	sending bool
}

// acknowledgeResponse tells a client that uses flow control that the visitor
// received the oldest chunks of a response, and how large the tunnel's window
// is now. It never blocks. No count is lost while the tunnel lives, because
// that would shrink the client's window for good.
func (s *session) acknowledgeResponse(id string, chunks int, window int64) {
	if s.writer == nil {
		return
	}
	a := &s.acks
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.chunks == nil {
		a.chunks = make(map[string]int)
	}
	a.chunks[id] += chunks
	a.window = window
	if !a.sending {
		a.sending = true
		go s.sendResponseAcks()
	}
}

// announceResponseWindow sends a new window without acknowledging anything.
func (s *session) announceResponseWindow(window int64) {
	s.acknowledgeResponse("", 0, window)
}

func (s *session) sendResponseAcks() {
	a := &s.acks
	for {
		ack, ok := a.next()
		if !ok {
			return
		}
		if err := s.writer.WriteJSONWait(tunnelproto.Message{Kind: tunnelproto.KindRespAck, RespAck: ack}); err != nil {
			// The tunnel is gone, and every response on it.
			a.mu.Lock()
			clear(a.chunks)
			a.sending = false
			a.mu.Unlock()
			return
		}
	}
}

func (a *responseAcks) next() (*tunnelproto.ResponseAck, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, chunks := range a.chunks {
		delete(a.chunks, id)
		return &tunnelproto.ResponseAck{ID: id, Chunks: chunks, Window: a.window}, true
	}
	a.sending = false
	return nil, false
}
