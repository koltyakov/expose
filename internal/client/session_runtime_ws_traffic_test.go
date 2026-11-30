package client

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

func TestClientSessionRuntimeTracksWebSocketTraffic(t *testing.T) {
	t.Parallel()

	recorder := &testTrafficRecorder{}

	localClientConn, localServerConn, closeLocal := dialTestWebSocketPair(t)
	defer closeLocal()

	rt := &clientSessionRuntime{
		client: &Client{trafficSink: recorder},
	}
	stream := rt.setWSConn("ws_traffic", localClientConn)
	if stream == nil {
		t.Fatal("register local websocket")
	}

	rt.handleWSData(&tunnelproto.WSData{
		ID:          "ws_traffic",
		MessageType: websocket.TextMessage,
		Data:        []byte("ping"),
	})

	msgType, payload, err := localServerConn.ReadMessage()
	if err != nil {
		t.Fatalf("read local websocket message: %v", err)
	}
	if msgType != websocket.TextMessage || string(payload) != "ping" {
		t.Fatalf("unexpected local websocket payload: type=%d payload=%q", msgType, string(payload))
	}
	// The writer records traffic just after the local write completes.
	for deadline := time.Now().Add(2 * time.Second); recorder.inbound.Load() != int64(len("ping")) && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if got := recorder.inbound.Load(); got != int64(len("ping")) {
		t.Fatalf("expected inbound bytes %d, got %d", len("ping"), got)
	}
	if got := rt.queuedWebSockets.Load(); got != 0 {
		t.Fatalf("successful local socket write retained %d bytes", got)
	}

	tunnelClientConn, tunnelServerConn, closeTunnel := dialTestWebSocketPair(t)
	defer closeTunnel()

	rt.writer = tunneltransport.NewWebSocketWritePump(tunnelClientConn, time.Second, 8, 8)
	defer rt.writer.Close()
	rt.startLocalWSReader("ws_traffic", stream)

	if err := localServerConn.WriteMessage(websocket.TextMessage, []byte("pong")); err != nil {
		t.Fatalf("write local websocket response: %v", err)
	}
	if _, _, err := tunnelServerConn.ReadMessage(); err != nil {
		t.Fatalf("read tunneled websocket frame: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if recorder.outbound.Load() == int64(len("pong")) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := recorder.outbound.Load(); got != int64(len("pong")) {
		t.Fatalf("expected outbound bytes %d, got %d", len("pong"), got)
	}

	_ = localClientConn.Close()
	rt.requestWG.Wait()
}

func dialTestWebSocketPair(t *testing.T) (*websocket.Conn, *websocket.Conn, func()) {
	t.Helper()

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	connCh := make(chan *websocket.Conn, 1)
	errCh := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			recordAsyncTestError(errCh, "upgrade test websocket: %v", err)
			return
		}
		connCh <- conn
	}))

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	clientConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		srv.Close()
		t.Fatalf("dial test websocket: %v", err)
	}

	var serverConn *websocket.Conn
	select {
	case serverConn = <-connCh:
	case err := <-errCh:
		_ = clientConn.Close()
		srv.Close()
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		_ = clientConn.Close()
		srv.Close()
		t.Fatal("timed out waiting for websocket upgrade")
	}

	cleanup := func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
		srv.Close()
	}
	return clientConn, serverConn, cleanup
}

func TestSlowLocalWebSocketHandshakeDoesNotBlockTunnelMessages(t *testing.T) {
	t.Parallel()

	releaseHandshake := make(chan struct{})
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-releaseHandshake
		conn, err := upgrader.Upgrade(w, r, nil)
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer local.Close()
	defer close(releaseHandshake)
	base, err := url.Parse(local.URL)
	if err != nil {
		t.Fatal(err)
	}

	tunnelClientConn, _, closeTunnel := dialTestWebSocketPair(t)
	defer closeTunnel()
	localClientConn, localServerConn, closeLocal := dialTestWebSocketPair(t)
	defer closeLocal()

	ctx, cancel := context.WithCancel(context.Background())
	rt := &clientSessionRuntime{client: &Client{}, ctx: ctx, cancel: cancel, localBase: base}
	rt.writer = tunneltransport.NewWebSocketWritePump(tunnelClientConn, time.Second, 8, 8)
	defer func() {
		cancel()
		rt.writer.Close()
		rt.closeWSConns()
	}()
	if rt.setWSConn("ws_existing", localClientConn) == nil {
		t.Fatal("register local websocket")
	}

	handled := make(chan error, 1)
	go func() {
		if err := rt.handleMessage(tunnelproto.Message{Kind: tunnelproto.KindWSOpen, WSOpen: &tunnelproto.WSOpen{ID: "ws_slow", Method: http.MethodGet, Path: "/slow"}}); err != nil {
			handled <- err
			return
		}
		handled <- rt.handleMessage(tunnelproto.Message{Kind: tunnelproto.KindWSData, WSData: &tunnelproto.WSData{ID: "ws_existing", MessageType: websocket.TextMessage, Data: []byte("still flowing")}})
	}()
	select {
	case err := <-handled:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("message loop blocked behind a local websocket handshake")
	}
	_ = localServerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, payload, err := localServerConn.ReadMessage(); err != nil || string(payload) != "still flowing" {
		t.Fatalf("existing stream did not receive data during the slow handshake: %q, %v", payload, err)
	}
}

func TestOverflowingLocalWebSocketIsClosedWithoutBlocking(t *testing.T) {
	t.Parallel()

	t.Run("message count", func(t *testing.T) { testLocalWSOverflow(t, 2, []byte("x"), 3) })
	t.Run("retained bytes", func(t *testing.T) { testLocalWSOverflow(t, 256, make([]byte, 1, 4<<20), 2) })
}

func TestLocalWSQueueRejectionClosesAppAndTunnelPeer(t *testing.T) {
	control, peer, closeTunnel := dialTestWebSocketPair(t)
	defer closeTunnel()
	conn, app, closeApp := dialTestWebSocketPair(t)
	defer closeApp()
	rt := &clientSessionRuntime{client: &Client{}, writer: tunneltransport.NewWebSocketWritePump(control, time.Second, 8, 8)}
	defer rt.writer.Close()
	const id = "ws_busy"
	stream := rt.setWSConn(id, conn)
	if stream == nil {
		t.Fatal("failed to register local socket")
	}
	rt.startLocalWSReader(id, stream)
	defer func() { rt.closeWSConns(); rt.requestWG.Wait() }()
	rt.queuedWebSockets.Store(16 << 20)
	rt.handleWSData(&tunnelproto.WSData{ID: id, MessageType: websocket.TextMessage, Data: []byte("rejected")})
	deadline := time.Now().Add(3 * time.Second)
	_ = app.SetReadDeadline(deadline)
	if _, _, err := app.ReadMessage(); !websocket.IsCloseError(err, websocket.CloseTryAgainLater) {
		t.Fatalf("local app expected close 1013, got %v", err)
	}
	_ = peer.SetReadDeadline(deadline)
	var msg tunnelproto.Message
	if err := tunnelproto.ReadWSMessage(peer, &msg); err != nil || msg.WSClose == nil || msg.WSClose.Code != websocket.CloseTryAgainLater || msg.WSClose.ID != id {
		t.Fatalf("tunnel peer close: %+v, error %v", msg.WSClose, err)
	}
}

func TestLocalWSNormalCloseFollowsAcceptedFinalMessage(t *testing.T) {
	conn, app, cleanup := dialTestWebSocketPair(t)
	defer cleanup()
	rt := &clientSessionRuntime{client: &Client{}}
	const id = "ws_final"
	// Hold the writer until both tunnel messages have arrived. The last
	// payload occupies every data slot and every byte of the socket budget.
	stream := rt.newLocalWebSocket(conn, 1)
	rt.wsConns = map[string]*localWebSocket{id: stream}
	defer func() { rt.closeWSConns(); rt.requestWG.Wait() }()
	payload := bytes.Repeat([]byte("a"), tunneltransport.SharedWSMessageLimit)
	rt.handleWSData(&tunnelproto.WSData{ID: id, MessageType: websocket.BinaryMessage, Data: payload})
	rt.handleWSClose(&tunnelproto.WSClose{ID: id, Code: websocket.CloseNormalClosure, Text: "finished"})
	rt.handleWSClose(&tunnelproto.WSClose{ID: id, Code: websocket.CloseGoingAway})
	rt.handleWSData(&tunnelproto.WSData{ID: id, MessageType: websocket.TextMessage, Data: []byte("late")})
	rt.requestWG.Go(func() { rt.runLocalWSWriter(id, stream) })
	_ = app.SetReadDeadline(time.Now().Add(5 * time.Second))
	if kind, b, err := app.ReadMessage(); err != nil || kind != websocket.BinaryMessage || !bytes.Equal(b, payload) {
		t.Fatalf("final data: type %d, %d bytes, error %v", kind, len(b), err)
	}
	_, _, err := app.ReadMessage()
	if closeErr, ok := err.(*websocket.CloseError); !ok || closeErr.Code != websocket.CloseNormalClosure || closeErr.Text != "finished" {
		t.Fatalf("expected original ordered close, got %v", err)
	}
	rt.requestWG.Wait()
	if held := rt.queuedWebSockets.Load(); held != 0 {
		t.Fatalf("terminal close retained %d bytes", held)
	}
}

func testLocalWSOverflow(t *testing.T, slots int, payload []byte, count int) {
	t.Helper()
	tunnelClientConn, tunnelServerConn, closeTunnel := dialTestWebSocketPair(t)
	defer closeTunnel()
	localClientConn, _, closeLocal := dialTestWebSocketPair(t)
	defer closeLocal()

	rt := &clientSessionRuntime{client: &Client{}}
	rt.writer = tunneltransport.NewWebSocketWritePump(tunnelClientConn, time.Second, 8, 8)
	defer rt.writer.Close()
	// No writer goroutine drains this stream, as if its local consumer stalled.
	stream := rt.newLocalWebSocket(localClientConn, slots)
	rt.wsConns = map[string]*localWebSocket{"ws_stalled": stream}

	started := time.Now()
	for range count {
		rt.handleWSData(&tunnelproto.WSData{ID: "ws_stalled", MessageType: websocket.BinaryMessage, Data: payload})
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("a stalled local consumer blocked the message loop for %v", elapsed)
	}
	if _, ok := rt.getWSConn("ws_stalled"); ok {
		t.Fatal("overflowing stream was not closed")
	}
	if got := rt.queuedWebSockets.Load(); got != 0 {
		t.Fatalf("discard retained %d bytes", got)
	}
	_ = tunnelServerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var msg tunnelproto.Message
	if err := tunnelproto.ReadWSMessage(tunnelServerConn, &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Kind != tunnelproto.KindWSClose || msg.WSClose == nil || msg.WSClose.ID != "ws_stalled" || msg.WSClose.Code != websocket.ClosePolicyViolation {
		t.Fatalf("expected a policy-violation close for the stalled stream, got %#v", msg)
	}
}
