package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/serviceapi"
	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

// shutdownConnectStore accepts every tunnel, with its ID as the token. It holds
// the one named by hold after its upgrade, until release is closed.
type shutdownConnectStore struct {
	stubServerStore
	hold             atomic.Value // string
	entered, release chan struct{}
	mu               sync.Mutex
	connected        map[string]bool
}

func newShutdownConnectStore() *shutdownConnectStore {
	s := &shutdownConnectStore{entered: make(chan struct{}), release: make(chan struct{}), connected: map[string]bool{}}
	s.setTunnelDisconnectedFn = func(ctx context.Context, id string) error { return s.disconnect(ctx, id) }
	s.setTunnelsDisconnectedFn = func(ctx context.Context, ids []string) error { return s.disconnect(ctx, ids...) }
	return s
}

func (s *shutdownConnectStore) disconnect(ctx context.Context, ids ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		delete(s.connected, id)
	}
	return nil
}

func (s *shutdownConnectStore) ConsumeConnectToken(_ context.Context, token string) (string, error) {
	return token, nil
}

func (s *shutdownConnectStore) TrySetTunnelConnected(_ context.Context, id string) error {
	s.mu.Lock()
	s.connected[id] = true
	s.mu.Unlock()
	if s.hold.Load() == id {
		s.entered <- struct{}{}
		<-s.release
	}
	return nil
}

func (*shutdownConnectStore) GetAPIKeyTunnelLimit(context.Context, string) (int, error) {
	return -1, nil
}

func (*shutdownConnectStore) FindRouteByTunnelID(_ context.Context, id string) (domain.TunnelRoute, error) {
	return domain.TunnelRoute{
		Domain: domain.Domain{ID: "domain-" + id, APIKeyID: "key", Hostname: id + ".localhost"},
		Tunnel: domain.Tunnel{ID: id, APIKeyID: "key"},
	}, nil
}

func runShutdownConnectServer(t *testing.T, store serverStore) (srv *Server, addr string, stop func(), done <-chan error) {
	t.Helper()
	certFile, keyFile := writeTLSKeyPairFiles(t, selfSignedCertForLoopback(t))
	return runShutdownConnectServerWithCert(t, store, certFile, keyFile)
}

func runShutdownConnectServerWithCert(t *testing.T, store serverStore, certFile, keyFile string) (srv *Server, addr string, stop func(), done <-chan error) {
	t.Helper()
	for range 10 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = listener.Addr().String()
		_ = listener.Close()
		srv := New(config.ServerConfig{
			BaseDomain: "localhost", ListenHTTPS: addr, ListenHTTP: "127.0.0.1:0",
			TLSMode: "auto", TLSCertFile: certFile, TLSKeyFile: keyFile, CertCacheDir: t.TempDir(),
			RequestTimeout: 5 * time.Second, ConnectTokenTTL: time.Minute, ClientPingTimeout: time.Minute,
			HeartbeatCheckInterval: time.Minute, CleanupInterval: time.Hour, TunnelRetention: time.Hour,
			ShutdownDrainTime: 4 * time.Second, ShutdownWaitTime: 4 * time.Second,
		}, nil, slog.New(slog.DiscardHandler), "test")
		srv.store = store
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		ended := make(chan error, 1)
		go func() { ended <- srv.Run(ctx) }()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if conn, err := net.Dial("tcp", addr); err == nil {
				_ = conn.Close()
				return srv, addr, cancel, ended
			}
			if len(ended) > 0 {
				break // another process took the port
			}
		}
		cancel()
	}
	t.Fatal("server did not start")
	return nil, "", nil, nil
}

// dialShutdownTunnel connects like a client that leaves when told to. The
// channel gets what ended the connection.
func dialShutdownTunnel(t *testing.T, transport, addr, id string) <-chan string {
	t.Helper()
	ended := make(chan string, 1)
	if transport == "ws" {
		dialer := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}, HandshakeTimeout: 5 * time.Second}
		conn, _, err := dialer.Dial("wss://"+addr+serviceapi.Connect, http.Header{"Authorization": {"Bearer " + id}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		go func() {
			defer func() { _ = conn.Close() }()
			if _, _, err := conn.ReadMessage(); err != nil {
				ended <- "closed"
				return
			}
			ended <- "signal"
		}()
		return ended
	}
	client, closeClient := newLoopbackHTTP3Client(t, addr)
	var once sync.Once
	leave := func() { once.Do(closeClient) }
	t.Cleanup(leave)
	stream, err := client.OpenRequestStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, "https://"+addr+serviceapi.ConnectH3, nil)
	req.Header.Set("Authorization", "Bearer "+id)
	req.Header.Set("X-Expose-H3-Mode", "multistream-v2")
	if err := stream.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer leave()
		if _, err := stream.ReadResponse(); err != nil {
			ended <- "closed"
			return
		}
		if n, _ := stream.Read(make([]byte, 64)); n > 0 {
			ended <- "signal"
			return
		}
		ended <- "closed"
	}()
	return ended
}

// A tunnel that is still connecting when shutdown starts would never get the
// close signal. It must not connect: shutdown would otherwise wait for it, or
// end without it.
func TestShutdownRefusesConnectingTunnel(t *testing.T) {
	for _, transport := range []string{"ws", "quic"} {
		for _, other := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/other tunnel=%t", transport, other), func(t *testing.T) {
				store := newShutdownConnectStore()
				srv, addr, stop, done := runShutdownConnectServer(t, store)
				hasSession := func(id string) bool {
					srv.hub.mu.RLock()
					defer srv.hub.mu.RUnlock()
					return srv.hub.sessions[id] != nil
				}
				var first <-chan string
				if other {
					first = dialShutdownTunnel(t, transport, addr, "first")
					for deadline := time.Now().Add(5 * time.Second); !hasSession("first"); time.Sleep(time.Millisecond) {
						if time.Now().After(deadline) {
							t.Fatal("first tunnel did not connect")
						}
					}
				}
				store.hold.Store("late")
				late := dialShutdownTunnel(t, transport, addr, "late")
				select {
				case <-store.entered:
				case <-time.After(5 * time.Second):
					t.Fatal("late tunnel did not reach the store")
				}
				start := time.Now()
				stop()
				if other {
					select {
					case how := <-first:
						if how != "signal" {
							t.Errorf("first tunnel: %s, want a signal", how)
						}
					case <-time.After(2 * time.Second):
						t.Error("first tunnel got no signal")
					}
				} else {
					time.Sleep(100 * time.Millisecond)
				}
				close(store.release)
				select {
				case how := <-late:
					if how != "closed" {
						t.Errorf("late tunnel: %s, want closed", how)
					}
				case <-time.After(2 * time.Second):
					t.Error("late tunnel stayed connected")
				}
				if err := <-done; err != nil {
					t.Errorf("Run: %v", err)
				}
				if took := time.Since(start); took > 2*time.Second {
					t.Errorf("shutdown took %s", took)
				}
				srv.routeLifecycleMu.Lock() // the handler of late is done
				defer srv.routeLifecycleMu.Unlock()
				if hasSession("late") || srv.activeTunnels.isConnected("late") {
					t.Error("late tunnel is still recorded as active")
				}
				if snap, ok := srv.liveRoutes.lookupTunnel("late"); ok {
					t.Errorf("late tunnel kept its route: %+v", snap.route.Domain)
				}
				store.mu.Lock()
				defer store.mu.Unlock()
				if store.connected["late"] {
					t.Error("late tunnel is still connected in the store")
				}
			})
		}
	}
}

// shutdownPeer is a tunnel's stream and transport. The client behind it leaves
// with the first thing the server writes, which is the close signal.
type shutdownPeer struct {
	gone chan struct{}
	once sync.Once
}

func (p *shutdownPeer) ReadMessage(*tunnelproto.Message) error { <-p.gone; return io.EOF }
func (*shutdownPeer) SetReadLimit(int64)                       {}
func (p *shutdownPeer) Close() error                           { p.once.Do(func() { close(p.gone) }); return nil }
func (p *shutdownPeer) Read([]byte) (int, error)               { <-p.gone; return 0, io.EOF }
func (p *shutdownPeer) Write(b []byte) (int, error)            { _ = p.Close(); return len(b), nil }
func (*shutdownPeer) SetWriteDeadline(time.Time) error         { return nil }

func activateShutdownPeer(srv *Server, id string) *shutdownPeer {
	p := &shutdownPeer{gone: make(chan struct{})}
	srv.routeLifecycleMu.Lock()
	defer srv.routeLifecycleMu.Unlock()
	pump := tunneltransport.NewStreamWritePump(p, time.Second, 8, 8, func() { _ = p.Close() })
	srv.activateSession(id, nil, p, pump, sessionActivateOptions{transportName: "quic"})
	return p
}

// An Add that meets the end of a Wait panics ("WaitGroup is reused before
// previous Wait has returned"). One tunnel leaves while another connects.
func TestShutdownWaitGroupSurvivesConnects(t *testing.T) {
	for range 2000 {
		srv := New(config.ServerConfig{ShutdownDrainTime: time.Second, ShutdownWaitTime: time.Second}, nil, slog.New(slog.DiscardHandler), "test")
		srv.store = newShutdownConnectStore()
		activateShutdownPeer(srv, "first")
		var wg sync.WaitGroup
		wg.Go(func() {
			for until := time.Now().Add(time.Duration(rand.IntN(100)) * time.Microsecond); time.Now().Before(until); {
			}
			late := activateShutdownPeer(srv, "late")
			time.Sleep(20 * time.Microsecond)
			_ = late.Close()
		})
		start := time.Now()
		_ = srv.gracefulShutdown(nil, nil, nil)
		if took := time.Since(start); took > 500*time.Millisecond {
			t.Fatalf("shutdown took %s", took)
		}
		srv.hub.mu.RLock()
		left := len(srv.hub.sessions)
		srv.hub.mu.RUnlock()
		wg.Wait()
		if left != 0 {
			t.Fatalf("%d tunnels left after shutdown", left)
		}
	}
}

// Visitor WebSockets share the wait. One whose application accepts it only
// after the shutdown must not outlive that.
func TestShutdownRefusesOpeningVisitorWebSocket(t *testing.T) {
	for _, transport := range []string{"ws", "quic"} {
		t.Run(transport, func(t *testing.T) {
			srv := New(config.ServerConfig{RequestTimeout: 5 * time.Second, ShutdownDrainTime: time.Second, ShutdownWaitTime: time.Second}, nil, slog.New(slog.DiscardHandler), "test")
			var (
				sess  *session
				read  func() (tunnelproto.Message, error)
				write func(tunnelproto.Message) error
			)
			handle := srv.handlePublicWebSocketH3MultiStream
			if transport == "ws" {
				handle = srv.handlePublicWebSocket
				control, peer := newServerWebSocketPair(t)
				sess = &session{
					transport: tunneltransport.NewWebSocketTransport(control),
					writer:    tunneltransport.NewWebSocketWritePump(control, time.Second, 8, 8),
					wsPending: make(map[string]*wsStream),
				}
				readDone := make(chan struct{})
				go func() { defer close(readDone); srv.readLoop(sess) }()
				t.Cleanup(func() { closeServerWebSocketPair(control, peer); <-readDone })
				_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
				read = func() (msg tunnelproto.Message, err error) { err = tunnelproto.ReadWSMessage(peer, &msg); return }
				write = func(msg tunnelproto.Message) error { return peer.WriteJSON(msg) }
			} else {
				sess, read, write = newStreamingLimitTestPeer(t, "h3-multistream-v2")
			}
			handled := make(chan struct{})
			front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(handled)
				handle(w, r, domain.TunnelRoute{}, sess)
			}))
			defer front.Close()

			ended := make(chan error, 1)
			go func() {
				dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
				conn, _, err := dialer.Dial("ws"+strings.TrimPrefix(front.URL, "http"), nil)
				if err != nil {
					ended <- err
					return
				}
				defer func() { _ = conn.Close() }()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _, err = conn.ReadMessage()
				ended <- err
			}()
			open, err := read()
			if err != nil || open.WSOpen == nil {
				t.Fatalf("open: %s, %v", open.Kind, err)
			}
			_ = srv.gracefulShutdown(nil, nil, nil)
			if err := write(tunnelproto.Message{Kind: tunnelproto.KindWSOpenAck, WSOpenAck: &tunnelproto.WSOpenAck{ID: open.WSOpen.ID, OK: true}}); err != nil {
				t.Fatal(err)
			}
			if err := <-ended; !websocket.IsCloseError(err, websocket.CloseGoingAway) {
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() {
					t.Fatal("visitor stayed connected")
				}
				t.Fatalf("visitor: %v, want close 1001", err)
			}
			if msg, err := read(); err != nil || msg.WSClose == nil || msg.WSClose.Code != websocket.CloseGoingAway || msg.WSClose.ID != open.WSOpen.ID {
				t.Fatalf("application's side: %+v, %v", msg.WSClose, err)
			}
			<-handled
		})
	}
}
