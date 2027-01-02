package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
)

type pumpLifecycleStore struct {
	stubServerStore
	reject bool
}

func (*pumpLifecycleStore) ConsumeConnectToken(context.Context, string) (string, error) {
	return "pump-tunnel", nil
}

func (*pumpLifecycleStore) FindRouteByTunnelID(context.Context, string) (domain.TunnelRoute, error) {
	return domain.TunnelRoute{
		Domain: domain.Domain{ID: "pump-domain", APIKeyID: "pump-key", Hostname: "pump.example.com"},
		Tunnel: domain.Tunnel{ID: "pump-tunnel", APIKeyID: "pump-key"},
	}, nil
}

func (s *pumpLifecycleStore) GetAPIKeyTunnelLimit(context.Context, string) (int, error) {
	if s.reject {
		return 0, errors.New("admission unavailable")
	}
	return -1, nil
}

func serverIdleWritePumpCount() int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return bytes.Count(buf[:n], []byte("tunneltransport.(*WritePump).next"))
}

func assertNoIdlePumpGrowth(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for serverIdleWritePumpCount() > before && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	if after := serverIdleWritePumpCount(); after > before {
		t.Fatalf("idle write pumps before=%d after=%d", before, after)
	}
}

// newLoopbackHTTP3Client binds its socket to 127.0.0.1. quic.DialAddr binds the
// wildcard address, which macOS may give the port of a server on 127.0.0.1. The
// handshake's replies then go to that server, and the dial times out.
func newLoopbackHTTP3Client(t *testing.T, addr string) (*http3.ClientConn, func()) {
	t.Helper()
	serverAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tlsConf := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{http3.NextProtoH3},
		ServerName:         "localhost",
		InsecureSkipVerify: true,
	}
	conn, err := quic.Dial(t.Context(), socket, serverAddr, tlsConf, nil)
	if err != nil {
		_ = socket.Close()
		t.Fatalf("dial quic: %v", err)
	}
	transport := &http3.Transport{TLSClientConfig: tlsConf}
	return transport.NewClientConn(conn), func() {
		_ = transport.Close()
		_ = conn.CloseWithError(0, "")
		_ = socket.Close()
	}
}

func TestQUICV2ServerConnectionsReleaseAllWritePumps(t *testing.T) {
	// Keep process-wide goroutine assertions outside parallel tests.
	srv := New(config.ServerConfig{}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	srv.store = &pumpLifecycleStore{}
	connected := make(chan struct{}, 3)
	// Each round reuses the session WaitGroup after waiting for the last one.
	// Only UDP packets link the two, and the race detector cannot follow those.
	// Taking this lock on both sides shows it the order.
	var rounds sync.Mutex
	addr, shutdown := startHTTP3IntegrationServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rounds.Lock()
		rounds.Unlock() //nolint:staticcheck // orders the rounds, guards nothing
		srv.handleConnectH3(w, r)
		connected <- struct{}{}
	}))
	defer shutdown()
	before := serverIdleWritePumpCount()
	for range 3 {
		rounds.Lock()
		rounds.Unlock() //nolint:staticcheck // see above
		client, closeClient := newLoopbackHTTP3Client(t, addr)
		stream, err := client.OpenRequestStream(t.Context())
		if err != nil {
			closeClient()
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+addr+"/connect", nil)
		req.Header.Set("Authorization", "Bearer test-token")
		req.Header.Set("X-Expose-H3-Mode", "multistream-v2")
		if err := stream.SendRequestHeader(req); err != nil {
			closeClient()
			t.Fatal(err)
		}
		resp, err := stream.ReadResponse()
		if err != nil {
			closeClient()
			t.Fatal(err)
		}
		select {
		case <-connected:
		case <-time.After(time.Second):
			closeClient()
			t.Fatal("session activation did not finish")
		}
		closeClient()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("connect status=%d", resp.StatusCode)
		}
		if !waitGroupWait(&srv.hub.wg, time.Second) {
			t.Fatal("session failed to close")
		}
	}
	assertNoIdlePumpGrowth(t, before)
}

func TestRejectedWebSocketConnectDoesNotStartWritePump(t *testing.T) {
	srv := New(config.ServerConfig{}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	srv.store = &pumpLifecycleStore{reject: true}
	done := make(chan struct{})
	public := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		srv.handleConnect(w, r)
	}))
	defer public.Close()
	before := serverIdleWritePumpCount()
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(public.URL, "http")+"?token=test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("connect handler did not return")
	}
	assertNoIdlePumpGrowth(t, before)
}
