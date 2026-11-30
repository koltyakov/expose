package client

import (
	"bytes"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

type blockedControlTestStream struct {
	started   chan struct{}
	release   chan struct{}
	once      sync.Once
	closeOnce sync.Once
	written   bytes.Buffer // read only after the pump has stopped
}

func (s *blockedControlTestStream) Read([]byte) (int, error) { return 0, io.EOF }
func (s *blockedControlTestStream) Write(p []byte) (int, error) {
	s.once.Do(func() { close(s.started) })
	<-s.release
	return s.written.Write(p)
}
func (s *blockedControlTestStream) Close() error {
	s.closeOnce.Do(func() { close(s.release) })
	return nil
}

func TestSessionControlsDoNotWaitForBlockedWriter(t *testing.T) {
	for _, control := range []string{"pong", "h3-pong", "overflow-close"} {
		t.Run(control, func(t *testing.T) {
			stream := &blockedControlTestStream{started: make(chan struct{}), release: make(chan struct{})}
			writer := tunneltransport.NewStreamWritePump(stream, time.Second, 1, 1, func() { _ = stream.Close() })
			defer writer.Close()
			defer func() { _ = stream.Close() }()
			firstDone := make(chan error, 1)
			go func() { firstDone <- writer.WriteJSON(tunnelproto.Message{Kind: tunnelproto.KindPing}) }()
			<-stream.started
			rt := &clientSessionRuntime{client: &Client{}, ctx: t.Context(), writer: writer}
			if control == "overflow-close" {
				if err := writer.WriteJSONAsync(tunnelproto.Message{Kind: tunnelproto.KindPong}); err != nil {
					t.Fatal(err)
				}
				conn, _, closeLocal := dialTestWebSocketPair(t)
				defer closeLocal()
				local := rt.newLocalWebSocket(conn, 1)
				local.queue.Send(tunnelproto.Message{Kind: tunnelproto.KindWSData, WSData: &tunnelproto.WSData{MessageType: websocket.TextMessage, Data: []byte("queued")}}, 0)
				rt.wsConns = map[string]*localWebSocket{"stalled": local}
			}
			handled := make(chan error, 1)
			go func() {
				switch control {
				case "h3-pong":
					h3 := &clientH3MultiStreamRuntime{client: rt.client, ctx: rt.ctx, writer: writer}
					handled <- h3.handleControlMessage(tunnelproto.Message{Kind: tunnelproto.KindPing})
				case "overflow-close":
					handled <- rt.handleMessage(tunnelproto.Message{Kind: tunnelproto.KindWSData, WSData: &tunnelproto.WSData{ID: "stalled", MessageType: websocket.TextMessage, Data: []byte("overflow")}})
				default:
					handled <- rt.handleMessage(tunnelproto.Message{Kind: tunnelproto.KindPing})
				}
			}()
			select {
			case err := <-handled:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(200 * time.Millisecond):
				t.Fatal("control handling blocked behind a tunnel write")
			}
			// Saturation is bounded and drops a self-contained pong rather than
			// blocking the dispatcher or tearing down unrelated requests.
			if control == "pong" {
				if err := rt.handleMessage(tunnelproto.Message{Kind: tunnelproto.KindPing}); err != nil {
					t.Fatal(err)
				}
			}
			_ = stream.Close()
			if err := <-firstDone; err != nil {
				t.Fatal(err)
			}
			if control == "overflow-close" {
				rt.requestWG.Wait()
				writer.Close()
				for _, kind := range []string{tunnelproto.KindPing, tunnelproto.KindPong, tunnelproto.KindWSClose} {
					var msg tunnelproto.Message
					if err := tunnelproto.ReadStreamMessage(&stream.written, 1<<20, &msg); err != nil || msg.Kind != kind {
						t.Fatalf("expected %s after writer resumed, got %s: %v", kind, msg.Kind, err)
					}
					if kind == tunnelproto.KindWSClose && (msg.WSClose.ID != "stalled" || msg.WSClose.Code != websocket.ClosePolicyViolation) {
						t.Fatalf("wrong terminal close: %+v", msg.WSClose)
					}
				}
			}
		})
	}
}
