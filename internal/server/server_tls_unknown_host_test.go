package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func newUnknownSNITestServer(t *testing.T, lookups *atomic.Int64) *Server {
	t.Helper()
	store := &stubServerStore{findRouteByHostFn: func(_ context.Context, host string) (domain.TunnelRoute, error) {
		lookups.Add(1)
		route := domain.TunnelRoute{
			Domain: domain.Domain{ID: "d-" + host, Hostname: host, Status: domain.DomainStatusActive},
			Tunnel: domain.Tunnel{ID: "t-" + host, State: domain.TunnelStateDisconnected},
		}
		switch host {
		case "named.example.com":
			return route, nil
		case "temp.example.com":
			route.Tunnel.IsTemporary = true
			return route, nil
		case "broken.example.com":
			return domain.TunnelRoute{}, errors.New("store unavailable")
		}
		return domain.TunnelRoute{}, sql.ErrNoRows
	}}
	srv := New(config.ServerConfig{
		BaseDomain:     "example.com",
		RequestTimeout: time.Second,
		TURN:           config.TURNConfig{Enabled: true, Host: "turn.example.com"},
	}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
	srv.store = store
	srv.bypasses = map[string]*serverBypass{"local.example.com": {}}

	live := domain.TunnelRoute{
		Domain: domain.Domain{ID: "d-live", Hostname: "live.example.com", Status: domain.DomainStatusActive},
		Tunnel: domain.Tunnel{ID: "t-live", IsTemporary: true, State: domain.TunnelStateConnected},
	}
	srv.liveRoutes.upsert(live)
	srv.liveRoutes.attachSession(live.Tunnel.ID, &session{tunnelID: live.Tunnel.ID})
	return srv
}

func isUnrecognizedName(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unrecognized name")
}

// startUnknownHostFronts serves handler over TCP and QUIC with the server's own
// wildcard certificate selection.
func startUnknownHostFronts(t *testing.T, srv *Server, handler http.Handler) (tcpAddr, udpAddr string) {
	t.Helper()
	static := &staticCertificate{cert: selfSignedCertForLoopback(t)}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: srv.selectCertificate(nil, static, tlsModeWildcard)}

	front := &http.Server{Handler: handler, TLSConfig: tlsConf, ErrorLog: log.New(io.Discard, "", 0)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = front.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = front.Close() })

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h3 := &http3.Server{Handler: handler, TLSConfig: http3.ConfigureTLSConfig(tlsConf.Clone())}
	go func() { _ = h3.Serve(pc) }()
	t.Cleanup(func() { _ = h3.Close(); _ = pc.Close() })
	return ln.Addr().String(), pc.LocalAddr().String()
}

func TestUnknownSubdomainRejectedDuringTLSHandshake(t *testing.T) {
	t.Parallel()

	var lookups atomic.Int64
	srv := newUnknownSNITestServer(t, &lookups)
	tcpAddr, udpAddr := startUnknownHostFronts(t, srv, http.NotFoundHandler())

	dialTCP := func(version uint16) func(string) error {
		return func(host string) error {
			conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", tcpAddr,
				&tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: version, MaxVersion: version})
			if err == nil {
				_ = conn.Close()
			}
			return err
		}
	}
	dialQUIC := func(host string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(ctx, udpAddr,
			&tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}, nil)
		if err == nil {
			_ = conn.CloseWithError(0, "")
		}
		return err
	}

	for name, dial := range map[string]func(string) error{
		"tls12": dialTCP(tls.VersionTLS12), "tls13": dialTCP(tls.VersionTLS13), "quic": dialQUIC,
	} {
		for _, host := range []string{"missing.example.com", "temp.example.com"} {
			if err := dial(host); !isUnrecognizedName(err) {
				t.Errorf("%s %s: error = %v, want unrecognized name", name, host, err)
			}
		}
		for _, host := range []string{
			"example.com",        // base domain
			"live.example.com",   // connected tunnel
			"named.example.com",  // offline named tunnel keeps its 503
			"local.example.com",  // server-local bypass
			"turn.example.com",   // TURN relay
			"broken.example.com", // store errors fail open
			"",                   // no SNI
		} {
			if err := dial(host); err != nil {
				t.Errorf("%s %q: unexpected handshake error: %v", name, host, err)
			}
		}
	}
}

type remoteAddrConn struct {
	net.Conn
	addr net.Addr
}

func (c remoteAddrConn) RemoteAddr() net.Addr { return c.addr }

func TestUnknownSNIRejectionBoundsLookups(t *testing.T) {
	t.Parallel()

	var lookups atomic.Int64
	srv := newUnknownSNITestServer(t, &lookups)
	srv.trustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	hello := func(ip string) *tls.ClientHelloInfo {
		return &tls.ClientHelloInfo{Conn: remoteAddrConn{addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 1234}}}
	}

	if srv.rejectUnknownSNI(hello("10.0.0.1"), "missing.example.com") {
		t.Fatal("trusted proxy handshake was rejected")
	}
	if got := lookups.Load(); got != 0 {
		t.Fatalf("trusted proxy caused %d lookups", got)
	}

	for range 3 {
		if !srv.rejectUnknownSNI(hello("192.0.2.1"), "missing.example.com") {
			t.Fatal("unknown host was accepted")
		}
	}
	if got := lookups.Load(); got != 1 {
		t.Fatalf("repeated handshakes caused %d lookups, want 1", got)
	}

	srv.lookupLimiter = newConfiguredRateLimiter(0.001, 1, time.Hour)
	if !srv.rejectUnknownSNI(hello("192.0.2.1"), "first.example.com") {
		t.Fatal("first lookup should be admitted and rejected as unknown")
	}
	before := lookups.Load()
	if srv.rejectUnknownSNI(hello("192.0.2.1"), "second.example.com") {
		t.Fatal("rate-limited lookup must fall through to the HTTP response")
	}
	if got := lookups.Load(); got != before {
		t.Fatal("rate-limited handshake reached the store")
	}
}

// sharedConnClients returns HTTP/2 and HTTP/3 clients that keep using one
// connection, opened with SNI named.example.com, whatever the Host header says.
func sharedConnClients(t *testing.T, tcpAddr, udpAddr string) map[string]*http.Client {
	t.Helper()
	h2 := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, tcpAddr)
		},
	}
	// http3.Transport drops a connection from its pool after any request
	// error, so use one connection directly.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, udpAddr, &tls.Config{
		ServerName: "named.example.com", InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h3 := (&http3.Transport{}).NewClientConn(conn)
	t.Cleanup(func() { h2.CloseIdleConnections(); _ = conn.CloseWithError(0, "") })
	return map[string]*http.Client{
		"h2": {Transport: h2, Timeout: 10 * time.Second},
		"h3": {Transport: h3, Timeout: 10 * time.Second},
	}
}

// getOverSharedConn sends a request for host on the connection opened for
// named.example.com.
func getOverSharedConn(t *testing.T, client *http.Client, host string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "https://named.example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	return client.Do(req)
}

func isStreamReset(err error) bool {
	var h3Err *http3.Error
	if errors.As(err, &h3Err) {
		return h3Err.Remote && h3Err.ErrorCode == http3.ErrCodeInternalError
	}
	return err != nil && strings.Contains(err.Error(), "stream error") && strings.Contains(err.Error(), "INTERNAL_ERROR")
}

func TestUnknownHostOnSharedConnectionResetsOnlyItsStream(t *testing.T) {
	t.Parallel()

	for _, proto := range []string{"h2", "h3"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()

			var lookups atomic.Int64
			srv := newUnknownSNITestServer(t, &lookups)
			public := srv.httpHandler()
			release := make(chan struct{})
			var releaseOnce sync.Once
			finish := func() { releaseOnce.Do(func() { close(release) }) }
			var peers sync.Map
			tcpAddr, udpAddr := startUnknownHostFronts(t, srv, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				peers.Store(r.RemoteAddr, r.Proto)
				if r.Host != "streaming.example.com" {
					public.ServeHTTP(w, r)
					return
				}
				_, _ = io.WriteString(w, "begin ")
				_ = http.NewResponseController(w).Flush()
				<-release
				_, _ = io.WriteString(w, "end")
			}))
			t.Cleanup(finish) // runs before the servers close
			client := sharedConnClients(t, tcpAddr, udpAddr)[proto]

			streaming, err := getOverSharedConn(t, client, "streaming.example.com")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = streaming.Body.Close() }()
			begin := make([]byte, len("begin "))
			if _, err := io.ReadFull(streaming.Body, begin); err != nil {
				t.Fatalf("read open stream: %v", err)
			}

			for _, host := range []string{"missing.example.com", "temp.example.com"} {
				resp, err := getOverSharedConn(t, client, host)
				if err == nil {
					_ = resp.Body.Close()
					t.Fatalf("%s: got status %d, want a stream reset", host, resp.StatusCode)
				}
				if !isStreamReset(err) {
					t.Fatalf("%s: error = %v, want a stream reset", host, err)
				}
			}

			// A new stream still works, and other errors keep their response.
			resp, err := getOverSharedConn(t, client, "named.example.com")
			if err != nil {
				t.Fatalf("new stream after resets: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("offline named tunnel = %d, want 503", resp.StatusCode)
			}

			// The stream opened before the resets completes.
			finish()
			rest, err := io.ReadAll(streaming.Body)
			if err != nil || string(rest) != "end" {
				t.Fatalf("open stream after resets = %q, %v", rest, err)
			}

			connections := 0
			peers.Range(func(_, _ any) bool { connections++; return true })
			if connections != 1 {
				t.Fatalf("requests used %d connections, want 1", connections)
			}
		})
	}
}

func TestUnknownHostFromTrustedProxyKeeps404(t *testing.T) {
	t.Parallel()

	var lookups atomic.Int64
	srv := newUnknownSNITestServer(t, &lookups)
	srv.trustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	tcpAddr, udpAddr := startUnknownHostFronts(t, srv, srv.httpHandler())
	for proto, client := range sharedConnClients(t, tcpAddr, udpAddr) {
		for _, host := range []string{"missing.example.com", "temp.example.com"} {
			resp, err := getOverSharedConn(t, client, host)
			if err != nil {
				t.Fatalf("%s %s: %v", proto, host, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound || strings.TrimSpace(string(body)) != "unknown host" {
				t.Errorf("%s %s = %d %q, want 404 unknown host", proto, host, resp.StatusCode, body)
			}
		}
	}
}

// Only a mismatched SNI on a multiplexed connection cancels the request.
func TestUnknownHostKeepsHTTPResponse(t *testing.T) {
	t.Parallel()

	var lookups atomic.Int64
	handler := newUnknownSNITestServer(t, &lookups).httpHandler()
	for _, tt := range []struct {
		name, host, sni string
		major, want     int
	}{
		{"http/1.1 has no stream to reset", "missing.example.com", "live.example.com", 1, http.StatusNotFound},
		{"same SNI, e.g. a resumed session", "missing.example.com", "missing.example.com", 2, http.StatusNotFound},
		{"SNI differs only in case", "missing.example.com", "MISSING.example.com", 2, http.StatusNotFound},
		{"no SNI", "missing.example.com", "", 2, http.StatusNotFound},
		{"base domain", "example.com", "live.example.com", 2, http.StatusNotFound},
		{"TURN host", "turn.example.com", "live.example.com", 2, http.StatusNotFound},
		{"foreign host", "example.net", "live.example.com", 2, http.StatusNotFound},
		{"offline named tunnel", "named.example.com", "live.example.com", 2, http.StatusServiceUnavailable},
		{"lookup failure", "broken.example.com", "live.example.com", 2, http.StatusInternalServerError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://"+tt.host+"/", nil)
			r.ProtoMajor = tt.major
			r.TLS = &tls.ConnectionState{ServerName: tt.sni}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Errorf("status = %d, want %d", w.Code, tt.want)
			}
		})
	}
}
