package tunneltransport

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/koltyakov/expose/internal/bytebudget"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

type pausedSocket struct {
	entered chan struct{}
	resume  chan struct{}
	err     error
}

func (*pausedSocket) SetWriteDeadline(time.Time) error          { return nil }
func (*pausedSocket) WriteControl(int, []byte, time.Time) error { panic("unexpected control") }
func (s *pausedSocket) WriteMessage(int, []byte) error {
	close(s.entered)
	<-s.resume
	return s.err
}

func queueData(payload []byte) tunnelproto.Message {
	return tunnelproto.Message{Kind: tunnelproto.KindWSData, WSData: &tunnelproto.WSData{Data: payload, MessageType: websocket.BinaryMessage}}
}

func TestWSQueuePausedWriteKeepsReservation(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
	}{
		{"success", nil}, {"write failure", errors.New("connection closed")},
	} {
		t.Run(test.name, func(t *testing.T) {
			var tunnel, process bytebudget.Counter
			q := NewWSQueue(4, &tunnel, &process)
			defer q.Close()
			// Charge backing capacity even when the on-wire payload is tiny.
			first := queueData(make([]byte, 1, wsStreamBytes/2))
			if q.Send(first, 0) != WSEnqueued {
				t.Fatal("first write rejected")
			}
			gate := &pausedSocket{entered: make(chan struct{}), resume: make(chan struct{}), err: test.err}
			result := make(chan error, 1)
			go func() { result <- q.WriteSocket(gate, <-q.Messages(), time.Second) }()
			t.Cleanup(func() {
				close(gate.resume)
				if got := <-result; got != test.err {
					t.Errorf("write error = %v", got)
				}
				if tunnel.Load() != 0 || process.Load() != 0 {
					t.Error("completed write retained bytes")
				}
			})
			<-gate.entered
			const charge = wsStreamBytes/2 + 64
			if q.Send(first, 0) != WSStreamFull || tunnel.Load() != charge {
				t.Fatal("in-flight bytes did not count toward the socket limit")
			}
			other := NewWSQueue(1, &tunnel, &process)
			if other.Send(queueData([]byte("ok")), 0) != WSEnqueued {
				t.Fatal("unrelated socket could not make progress")
			}
			other.Release(<-other.Messages())
			other.Close()
			if q.Send(queueData([]byte("queued")), 0) != WSEnqueued {
				t.Fatal("small write rejected")
			}
			q.Close()
			q.Close()
			if tunnel.Load() != charge || process.Load() != charge || len(q.Messages()) != 0 {
				t.Fatal("discard did not release exactly the queued writes")
			}
		})
	}
}

func TestWSQueueAggregateAndCountLimits(t *testing.T) {
	var tunnel, process bytebudget.Counter
	q := NewWSQueue(1, &tunnel, &process)
	defer q.Close()
	data := queueData([]byte("x"))
	tunnel.Store(wsTunnelBytes)
	if q.Send(data, 0) != WSTunnelFull || q.held.Load() != 0 || process.Load() != 0 {
		t.Fatal("tunnel rejection leaked capacity")
	}
	tunnel.Store(0)
	process.Store(wsProcessBytes)
	if q.Send(data, 0) != WSProcessFull || q.held.Load() != 0 || tunnel.Load() != 0 {
		t.Fatal("process rejection leaked capacity")
	}
	process.Store(0)
	legacy := tunnelproto.Message{Kind: tunnelproto.KindWSData, WSData: &tunnelproto.WSData{DataB64: "eA==", MessageType: websocket.TextMessage}}
	if q.Send(legacy, 0) != WSEnqueued || q.Send(data, 0) != WSStreamFull || q.Send(data, time.Millisecond) != WSStreamFull {
		t.Fatal("message limit not enforced")
	}
	w := <-q.Messages()
	if string(w.Data) != "x" || w.MessageType != websocket.TextMessage || process.Load() != w.charge {
		t.Fatal("legacy frame or reservation lost")
	}
	q.Release(w)
	if q.held.Load() != 0 || tunnel.Load() != 0 || process.Load() != 0 {
		t.Fatal("count rejection leaked capacity")
	}
}

func TestWSQueueStalledSocketsLeaveRoomForHealthySocket(t *testing.T) {
	var tunnel, process bytebudget.Counter
	var stalledSockets [2]*WSQueue
	for i := range stalledSockets {
		stalled := NewWSQueue(4, &tunnel, &process)
		stalledSockets[i] = stalled
		t.Cleanup(stalled.Close)
		// Leave each socket below its individual limit while using every
		// byte of ordinary tunnel capacity. Neither writer drains its queue.
		size := (wsTunnelBytes-wsTunnelHeadroom)/2 - wsEntryBytes
		if got := stalled.Send(queueData(make([]byte, size)), 0); got != WSEnqueued {
			t.Fatalf("stalled socket: %v", got)
		}
	}
	// Without headroom, these two writes exactly fill both 8 MiB sockets
	// and the 16 MiB tunnel, leaving the third socket no room at all.
	for _, stalled := range stalledSockets {
		topUp := queueData(make([]byte, wsTunnelHeadroom/2-wsEntryBytes))
		if got := stalled.Send(topUp, 0); got != WSTunnelFull {
			t.Fatalf("stalled socket used the reserve or reported a socket overflow: %v", got)
		}
	}
	healthy := NewWSQueue(1, &tunnel, &process)
	defer healthy.Close()
	payload := bytes.Repeat([]byte("h"), 5<<10)
	for range 3 {
		if got := healthy.Send(queueData(payload), 0); got != WSEnqueued {
			t.Fatalf("healthy socket rejected: %v", got)
		}
		w := <-healthy.Messages()
		if !bytes.Equal(w.Data, payload) {
			t.Fatalf("lost healthy socket data: %d bytes", len(w.Data))
		}
		healthy.Release(w)
	}
	// A larger write cannot use the reserve. Its rejection must describe
	// tunnel pressure, even though the third socket's queue is empty.
	if got := healthy.Send(queueData(make([]byte, wsTunnelHeadroom)), 0); got != WSTunnelFull || got.CloseMessage("third").Code != websocket.CloseTryAgainLater {
		t.Fatalf("shared limit reported as %v", got)
	}
	if got := tunnel.Load(); got != wsTunnelBytes-wsTunnelHeadroom || process.Load() != got {
		t.Fatalf("incorrect aggregate charge: tunnel %d, process %d", got, process.Load())
	}
}

func TestWSQueueProcessReserveAcrossTunnels(t *testing.T) {
	var process bytebudget.Counter
	// Model bytes already retained by other tunnels. Each actual send below
	// uses a distinct tunnel counter and shares this process counter.
	process.Store(wsProcessBytes - wsProcessHeadroom)
	var holders []*WSQueue
	data := queueData(make([]byte, wsTunnelHeadroom-wsEntryBytes))
	for range wsProcessHeadroom / wsTunnelHeadroom {
		q := NewWSQueue(2, new(bytebudget.Counter), &process)
		holders = append(holders, q)
		if got := q.Send(queueData(make([]byte, wsTunnelHeadroom)), 0); got != WSProcessFull {
			t.Fatalf("bulk write borrowed process headroom: %v", got)
		}
		if got := q.Send(data, 0); got != WSEnqueued {
			t.Fatalf("fresh tunnel could not use process headroom: %v", got)
		}
		if got := q.Send(queueData([]byte("extra")), 0); got != WSProcessFull {
			t.Fatalf("holder grew past its share of process headroom: %v", got)
		}
	}
	other := NewWSQueue(1, new(bytebudget.Counter), &process)
	defer other.Close()
	if got := other.Send(queueData([]byte("x")), 0); got != WSProcessFull || process.Load() != wsProcessBytes || other.tunnel.Load() != 0 {
		t.Fatalf("hard process limit: result %v, bytes %d", got, process.Load())
	}
	for _, q := range holders {
		q.Close()
	}
	if process.Load() != wsProcessBytes-wsProcessHeadroom || other.Send(data, 0) != WSEnqueued {
		t.Fatal("released process headroom could not be reused by another tunnel")
	}
}

func TestWSQueueMessageLimitIncludesEntryOverhead(t *testing.T) {
	var tunnel, process bytebudget.Counter
	q := NewWSQueue(1, &tunnel, &process)
	defer q.Close()
	payload := make([]byte, SharedWSMessageLimit+1, wsStreamBytes+512)
	for _, size := range []int{SharedWSMessageLimit - 1, SharedWSMessageLimit, SharedWSMessageLimit + 1} {
		msg := queueData(payload[:size])
		msg.WSData.ID = "ws_boundary"
		got := q.Send(msg, 0)
		if size > SharedWSMessageLimit {
			if got != WSMessageTooBig || got.CloseMessage(msg.WSData.ID).Code != websocket.CloseMessageTooBig || process.Load() != 0 {
				t.Fatalf("oversize: result %v, charge %d", got, process.Load())
			}
			continue
		}
		if got != WSEnqueued {
			t.Fatalf("%d-byte message rejected: %v", size, got)
		}
		w := <-q.Messages()
		if len(w.Data) != size || cap(w.Data) != size || process.Load() != int64(size)+wsEntryBytes {
			t.Fatalf("size %d: capacity %d, charge %d", size, cap(w.Data), process.Load())
		}
		q.Release(w)
	}
}
