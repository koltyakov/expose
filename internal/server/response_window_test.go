package server

import (
	"io"
	"log/slog"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

const testAckSize = 256 << 10

func newWindowTestServer() *Server {
	return New(config.ServerConfig{}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
}

func newWindowTestSession() *session {
	return &session{writer: &testSessionWriter{}, queuedResponses: byteBudget{limit: config.DefaultMaxQueuedResponseBytesPerTunnel}}
}

// consume lets a visitor receive size bytes at rate bytes per second.
func consume(s *Server, sess *session, size, rate int64, keptUp bool) {
	for range size / testAckSize {
		time.Sleep(time.Duration(testAckSize * int64(time.Second) / rate))
		s.responseConsumed(sess, testAckSize, keptUp)
	}
}

func TestResponseWindowFollowsVisitor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newWindowTestServer()
		limit := int64(config.DefaultMaxQueuedResponseBytesPerTunnel / 2)
		for _, tc := range []struct {
			name   string
			rate   int64
			keptUp bool
			want   int64
		}{
			{"fast visitor", 100 << 20, true, limit},
			{"slow visitor", 1 << 20, true, baseResponseWindow},
			{"behind the tunnel", 100 << 20, false, baseResponseWindow},
		} {
			sess := newWindowTestSession()
			consume(srv, sess, 64<<20, tc.rate, tc.keptUp)
			if got := srv.responseWindow(sess); got != tc.want {
				t.Errorf("%s: window %d, want %d", tc.name, got, tc.want)
			}
			srv.closeResponseWindow(sess)
		}

		// What a download borrowed goes back when it ends, even though the
		// tunnel stays, and the client learns the smaller window.
		sess := newWindowTestSession()
		consume(srv, sess, 64<<20, 100<<20, true)
		time.Sleep(time.Minute)
		synctest.Wait()
		if got := srv.responseWindow(sess); got != baseResponseWindow {
			t.Errorf("idle tunnel keeps a window of %d", got)
		}
		if got := srv.responseLoans.used.Load(); got != 0 {
			t.Errorf("idle tunnel keeps %d bytes", got)
		}
		msgs := sess.writer.(*testSessionWriter).msgs
		if len(msgs) == 0 || msgs[len(msgs)-1].RespAck.Window != baseResponseWindow {
			t.Errorf("client was not told about the smaller window: %+v", msgs)
		}
	})
}

// However many tunnels download at once, windows leave half of the global
// budget alone, and closing a tunnel returns its part.
func TestResponseWindowsStayWithinGlobalBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newWindowTestServer()
		var sessions []*session
		for range 20 {
			sess := newWindowTestSession()
			sessions = append(sessions, sess)
			consume(srv, sess, 64<<20, 1<<30, true)
			sess.queuedResponses.used.Store(srv.responseWindow(sess)) // the visitor stalls
		}
		time.Sleep(time.Minute)
		var extra int64
		for _, sess := range sessions {
			extra += sess.queuedResponses.used.Load() - baseResponseWindow
		}
		lent := srv.responseLoans.used.Load()
		if lent < extra || lent > srv.queuedResponses.limit/2 {
			t.Errorf("lent %d for %d queued beyond the base, limit %d", lent, extra, srv.queuedResponses.limit/2)
		}
		if extra == 0 {
			t.Error("no tunnel got a larger window")
		}
		for _, sess := range sessions {
			srv.closeResponseWindow(sess)
			srv.responseConsumed(sess, 64<<20, true) // a handler that has not noticed yet
		}
		if got := srv.responseLoans.used.Load(); got != 0 {
			t.Errorf("closed tunnels keep %d bytes", got)
		}
	})
}

// While the tunnel takes no data, acknowledgements must neither fill the
// control queue, which closes the tunnel, nor get lost.
func TestResponseAcksSurviveStalledTunnel(t *testing.T) {
	near, far := net.Pipe()
	sess := &session{tunnelID: "stalled"}
	pump := tunneltransport.NewStreamWritePump(near, 10*time.Second, 4, 4, func() { _ = near.Close() })
	sess.writer = pump
	defer pump.Close()
	defer func() { _ = far.Close() }()

	const chunks = 500 // for each of two responses
	for range chunks {
		sess.acknowledgeResponse("a", 1, 4<<20)
		sess.acknowledgeResponse("b", 1, 8<<20)
	}
	time.Sleep(50 * time.Millisecond) // let the first one reach the blocked writer
	for range 3 {                     // room for others remains
		if err := sess.writeJSONAsync(tunnelproto.Message{Kind: tunnelproto.KindPong}); err != nil {
			t.Fatalf("acknowledgements fill the control queue: %v", err)
		}
	}

	_ = far.SetReadDeadline(time.Now().Add(10 * time.Second))
	peer := tunneltransport.NewStreamTransport("test", far, far.Close)
	got := map[string]int{}
	for frames := 0; got["a"] < chunks || got["b"] < chunks; frames++ {
		var msg tunnelproto.Message
		if err := peer.ReadMessage(&msg); err != nil {
			t.Fatalf("after %v: %v", got, err)
		}
		if msg.Kind == tunnelproto.KindRespAck {
			got[msg.RespAck.ID] += msg.RespAck.Chunks
		}
		if frames > 20 {
			t.Fatalf("acknowledgements were not merged: %v after %d frames", got, frames)
		}
	}
	if got["a"] != chunks || got["b"] != chunks {
		t.Fatalf("acknowledged %v, want %d each", got, chunks)
	}
}
