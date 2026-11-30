package tunneltransport

import (
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/koltyakov/expose/internal/bytebudget"
	"github.com/koltyakov/expose/internal/timerpool"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

const (
	wsStreamBytes  = 8 << 20
	wsTunnelBytes  = 16 << 20
	wsProcessBytes = 128 << 20

	wsEntryBytes = 64
	// SharedWSMessageLimit leaves room for one queue entry on an empty socket.
	SharedWSMessageLimit = wsStreamBytes - wsEntryBytes

	// Keep part of each hard aggregate limit available to lightly loaded
	// sockets. A stalled socket cannot fill this headroom with small writes:
	// eligibility depends on all its queued and in-flight bytes.
	wsTunnelHeadroom  = 64 << 10
	wsProcessHeadroom = 512 << 10
)

type WSQueueResult uint8

const (
	WSEnqueued WSQueueResult = iota
	WSStreamFull
	WSTunnelFull
	WSProcessFull
	WSMessageTooBig
)

func (result WSQueueResult) CloseMessage(id string) *tunnelproto.WSClose {
	closeMsg := &tunnelproto.WSClose{ID: id}
	switch result {
	case WSStreamFull:
		closeMsg.Code, closeMsg.Text = websocket.ClosePolicyViolation, "stream consumer too slow"
	case WSTunnelFull:
		closeMsg.Code, closeMsg.Text = websocket.CloseTryAgainLater, "tunnel websocket queue budget exhausted"
	case WSProcessFull:
		closeMsg.Code, closeMsg.Text = websocket.CloseTryAgainLater, "process websocket queue budget exhausted"
	case WSMessageTooBig:
		closeMsg.Code, closeMsg.Text = websocket.CloseMessageTooBig, "websocket message too large"
	}
	return closeMsg
}

// Gorilla sends 1009 to the sender on a local read-limit violation but
// returns ErrReadLimit, not a CloseError. Relay the same code to the peer.
func WSReadClose(id string, err error) *tunnelproto.WSClose {
	if errors.Is(err, websocket.ErrReadLimit) {
		return WSMessageTooBig.CloseMessage(id)
	}
	if ce, ok := errors.AsType[*websocket.CloseError](err); ok {
		return &tunnelproto.WSClose{ID: id, Code: ce.Code, Text: ce.Text}
	}
	return &tunnelproto.WSClose{ID: id, Code: websocket.CloseNormalClosure}
}

// WSQueue carries writes from a shared tunnel reader to one socket.
// Receiving a write transfers its reservation to the writer.
type WSQueue struct {
	messages        chan WSWrite
	done            chan struct{}
	abortReason     *tunnelproto.WSClose // immutable after done closes
	sealed          chan struct{}
	sealOnce        sync.Once
	orderedFrame    []byte // published by closing messages, after the last accepted write
	once            sync.Once
	senders         sync.RWMutex
	held            bytebudget.Counter
	tunnel, process *bytebudget.Counter
}

func NewWSQueue(slots int, tunnel, process *bytebudget.Counter) *WSQueue {
	return &WSQueue{messages: make(chan WSWrite, slots), done: make(chan struct{}), sealed: make(chan struct{}), tunnel: tunnel, process: process}
}

func (q *WSQueue) Messages() <-chan WSWrite { return q.messages }
func (q *WSQueue) Done() <-chan struct{}    { return q.done }

// WSWrite holds only the active payload, including for legacy JSON messages.
type WSWrite struct {
	Kind        string
	Ack         *tunnelproto.WSOpenAck
	MessageType int
	Data        []byte
	charge      int64
}

func queuedWSWrite(msg tunnelproto.Message) (WSWrite, bool) {
	w := WSWrite{Kind: msg.Kind, charge: wsEntryBytes}
	switch msg.Kind {
	case tunnelproto.KindWSData:
		if d := msg.WSData; d != nil {
			payload, err := d.Payload()
			if err != nil {
				return WSWrite{}, false
			}
			w.Data, w.MessageType = payload, d.MessageType
			// Binary decoders can share the allocation with the frame ID.
			w.charge += int64(cap(payload)) + int64(len(d.ID))
			if w.charge > wsStreamBytes && len(payload) <= SharedWSMessageLimit {
				// Keep a legal payload admissible regardless of decoder capacity
				// or ID length. The new allocation retains neither the ID nor slack.
				w.Data = make([]byte, len(payload))
				copy(w.Data, payload)
				w.charge = int64(len(w.Data)) + wsEntryBytes
			}
		}
	case tunnelproto.KindWSOpenAck:
		if a := msg.WSOpenAck; a != nil {
			w.Ack = a
			w.charge += int64(len(a.ID) + len(a.Subprotocol) + len(a.Error))
		}
	}
	return w, true
}

func (q *WSQueue) reserve(n int64) WSQueueResult {
	if !q.held.Reserve(n, wsStreamBytes) {
		return WSStreamFull
	}
	tunnelLimit, processLimit := int64(wsTunnelBytes), int64(wsProcessBytes)
	// A queue can use the reserve while its entire balance fits in one
	// tunnel's headroom. This also bounds its share of the process reserve.
	if q.held.Load() > wsTunnelHeadroom {
		tunnelLimit -= wsTunnelHeadroom
		processLimit -= wsProcessHeadroom
	}
	if !q.tunnel.Reserve(n, tunnelLimit) {
		q.held.Add(-n)
		return WSTunnelFull
	}
	if !q.process.Reserve(n, processLimit) {
		q.tunnel.Add(-n)
		q.held.Add(-n)
		return WSProcessFull
	}
	return WSEnqueued
}

// Release discards a received write. WriteSocket releases its argument itself.
func (q *WSQueue) Release(w WSWrite) {
	q.held.Add(-w.charge)
	q.tunnel.Add(-w.charge)
	q.process.Add(-w.charge)
}

// Send identifies the limit that rejected a write. Closed streams and
// malformed legacy data are discarded.
func (q *WSQueue) Send(msg tunnelproto.Message, wait time.Duration) WSQueueResult {
	if msg.Kind == tunnelproto.KindWSClose {
		if reason := msg.WSClose; reason != nil {
			q.sealOnce.Do(func() {
				// Wake any waiting sender, then publish the reserved close slot
				// as EOF. Channel receivers see EOF only after all buffered data.
				close(q.sealed)
				q.senders.Lock()
				defer q.senders.Unlock()
				q.orderedFrame = websocket.FormatCloseMessage(reason.Code, closeText(reason))
				close(q.messages)
			})
		}
		return WSEnqueued
	}
	q.senders.RLock()
	defer q.senders.RUnlock()
	select {
	case <-q.done:
		return WSEnqueued
	case <-q.sealed:
		return WSEnqueued
	default:
	}
	w, ok := queuedWSWrite(msg)
	if !ok {
		return WSEnqueued
	}
	if len(w.Data) > SharedWSMessageLimit {
		return WSMessageTooBig
	}
	if result := q.reserve(w.charge); result != WSEnqueued {
		return result
	}
	select {
	case q.messages <- w:
		return WSEnqueued
	default:
	}
	if wait > 0 {
		timer := timerpool.Acquire(wait)
		defer timerpool.Release(timer)
		select {
		case q.messages <- w:
			return WSEnqueued
		case <-q.done:
			q.Release(w)
			return WSEnqueued
		case <-q.sealed:
			q.Release(w)
			return WSEnqueued
		case <-timer.C:
		}
	}
	q.Release(w)
	return WSStreamFull
}

// Close wakes waiting senders before taking the lock. Once all sends have
// settled, no new write can race past the drain. In-flight writes stay charged.
func (q *WSQueue) Close() {
	q.CloseWithReason(nil)
}

// CloseWithReason saves at most one control frame for the socket owner. It
// publishes the reason before waking the owner, even if the queue is full.
func (q *WSQueue) CloseWithReason(reason *tunnelproto.WSClose) {
	q.once.Do(func() {
		if reason != nil {
			q.abortReason = &tunnelproto.WSClose{Code: reason.Code, Text: strings.Clone(closeText(reason))}
		}
		close(q.done)
		q.senders.Lock()
		defer q.senders.Unlock()
		for {
			select {
			case w, ok := <-q.messages:
				if !ok {
					return
				}
				q.Release(w)
			default:
				return
			}
		}
	})
}

// A control frame has at most 125 bytes, including the close code.
func closeText(reason *tunnelproto.WSClose) string {
	if len(reason.Text) > 123 {
		return ""
	}
	return reason.Text
}

// Rejection reports the reason published by CloseWithReason, if any.
func (q *WSQueue) Rejection(id string) *tunnelproto.WSClose {
	select {
	case <-q.done:
		if reason := q.abortReason; reason != nil {
			return &tunnelproto.WSClose{ID: id, Code: reason.Code, Text: reason.Text}
		}
	default:
	}
	return nil
}

// WriteOrderedClose is called by the socket writer after it receives EOF on Messages.
func (q *WSQueue) WriteOrderedClose(conn wsSocketWriter) {
	_ = conn.WriteControl(websocket.CloseMessage, q.orderedFrame, time.Now().Add(5*time.Second))
}

// WriteTerminalClose runs on socket teardown, outside the shared tunnel
// reader. WriteControl can run alongside an in-flight socket write.
func (q *WSQueue) WriteTerminalClose(conn *websocket.Conn) {
	if reason := q.Rejection(""); reason != nil {
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(reason.Code, reason.Text), time.Now().Add(time.Second))
	}
}

type wsSocketWriter interface {
	SetWriteDeadline(time.Time) error
	WriteMessage(int, []byte) error
	WriteControl(int, []byte, time.Time) error
}

func (q *WSQueue) WriteSocket(conn wsSocketWriter, w WSWrite, timeout time.Duration) error {
	defer q.Release(w)
	if w.Kind == tunnelproto.KindWSData {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		return conn.WriteMessage(w.MessageType, w.Data)
	}
	return nil
}
