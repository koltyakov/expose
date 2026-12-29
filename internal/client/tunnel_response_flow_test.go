package client

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// addTunnel connects another WebSocket tunnel to the server of h.
func (h *endToEndTunnel) addTunnel(t *testing.T, name string, handler http.Handler, dial dialFunc) {
	t.Helper()
	h.addTunnelWithHeader(t, name, handler, dial, sharedConnectHeader)
}

// addTunnelWithHeader lets a test connect like an older client, which sends
// only connectAuthHeader.
func (h *endToEndTunnel) addTunnelWithHeader(t *testing.T, name string, handler http.Handler, dial dialFunc, header func(token string) http.Header) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ready" {
			handler.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(upstream.Close)
	base, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(base.Port())
	c := New(config.ClientConfig{ServerURL: h.url, APIKey: "e2e-key", Name: name, LocalPort: port, Transport: "ws", Timeout: 5 * time.Second, PingInterval: 30 * time.Second}, slog.New(slog.DiscardHandler))
	public := h.client.Transport.(*http.Transport)
	c.apiClient.Transport = public
	t.Cleanup(c.fwdClient.CloseIdleConnections)
	reg, err := c.register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	dialURL, token := splitConnectToken(reg.WSURL, reg)
	tlsConfig := public.TLSClientConfig.Clone()
	tlsConfig.NextProtos = nil
	dialer := websocket.Dialer{NetDialContext: dial, TLSClientConfig: tlsConfig, HandshakeTimeout: 5 * time.Second, ReadBufferSize: tunnelWSBufferSize, WriteBufferSize: tunnelWSWriteBufferSize, WriteBufferPool: wsWriteBufferPool}
	conn, _, err := dialer.DialContext(t.Context(), dialURL, header(token))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := newClientSessionRuntimeFromConn(c, t.Context(), base, sessionTransportConn{
		transport: tunneltransport.NewWebSocketTransport(conn),
		writer:    tunneltransport.NewWebSocketWritePump(conn, clientWSWriteTimeout, wsWriteControlQueueSize, wsWriteDataQueueSize),
		name:      "ws", protocol: "ws_v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = rt.run() }()
	t.Cleanup(func() { rt.close(); <-done })
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		resp, err := h.do(t.Context(), http.MethodGet, name, "/ready", nil)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return
		}
	}
	t.Fatalf("tunnel %s did not become ready", name)
}

func (h *endToEndTunnel) do(ctx context.Context, method, name, path string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, h.url+path, body)
	if err != nil {
		return nil, err
	}
	req.Host = name + ".example.com"
	return h.client.Do(req)
}

// servePattern sends as many bytes as the query asks for.
var servePattern = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	size, _ := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	_, _ = io.Copy(w, io.LimitReader(&patternReader{}, size))
})

// All tunnels share the global response budget. With the default limits,
// eight full windows of slow downloads would use it up and cut off everybody else.
func TestTunnelEndToEndSlowTunnelsLeaveRoomForOthers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	h := newEndToEndTunnel(t, "ws", servePattern, 20*time.Second)
	h.client.Timeout = 0
	const slowTunnels = 9
	slow := make(chan error, slowTunnels)
	for i := range slowTunnels {
		name := fmt.Sprintf("slow%d", i)
		h.addTunnel(t, name, servePattern, nil)
		go func() {
			resp, err := h.do(ctx, http.MethodGet, name, "/?size=1000000000", nil)
			if err != nil {
				slow <- err
				return
			}
			defer func() { _ = resp.Body.Close() }()
			for { // about 1.2 MB/s
				if _, err := io.CopyN(io.Discard, resp.Body, 128<<10); err != nil {
					slow <- err
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
		}()
	}
	for range 6 {
		time.Sleep(500 * time.Millisecond)
		const size = 8 << 20
		resp, err := h.do(ctx, http.MethodGet, "bench", fmt.Sprintf("/?size=%d", size), nil)
		if err != nil {
			t.Fatal(err)
		}
		n, err := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil || n != size {
			t.Errorf("download next to slow tunnels stopped after %d of %d bytes: %v", n, size, err)
		}
	}
	select {
	case err := <-slow:
		t.Errorf("slow download was cut off: %v", err)
	default:
	}
}

// pausableConn stops delivering data for a while, like a link that hangs.
type pausableConn struct {
	net.Conn
	until *atomic.Int64
}

func (c pausableConn) Read(p []byte) (int, error) {
	time.Sleep(time.Until(time.Unix(0, c.until.Load())))
	return c.Conn.Read(p)
}

// An upload blocks the server's writer while the link to the client hangs. A
// download keeps going meanwhile and has more to acknowledge than the control
// queue holds, which must not close the tunnel.
func TestTunnelEndToEndStalledLinkKeepsTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	h := newEndToEndTunnel(t, "ws", servePattern, 20*time.Second)
	h.client.Timeout = 0
	var until atomic.Int64
	h.addTunnel(t, "stall", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_, _ = io.Copy(io.Discard, r.Body)
			return
		}
		for chunk := make([]byte, 32<<10); r.Context().Err() == nil; {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			_ = http.NewResponseController(w).Flush()
		}
	}), func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		return pausableConn{conn, &until}, err
	})
	go func() {
		resp, err := h.do(ctx, http.MethodPost, "stall", "/", io.LimitReader(&patternReader{}, 1<<40))
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	resp, err := h.do(ctx, http.MethodGet, "stall", "/", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var received atomic.Int64
	go func() {
		for {
			n, err := io.CopyN(io.Discard, resp.Body, 256<<10)
			received.Add(n)
			if err != nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	time.Sleep(1500 * time.Millisecond) // long enough for a large window
	until.Store(time.Now().Add(3500 * time.Millisecond).UnixNano())
	time.Sleep(4500 * time.Millisecond)
	before := received.Load()
	time.Sleep(500 * time.Millisecond)
	if received.Load() == before {
		t.Fatal("the download did not continue after the stall")
	}
}

// Without upload flow control, as with an older client or server, the client
// cancels a request whose upload the local app does not read. The visitor must
// hear about it at once, not after the request timeout.
func TestTunnelEndToEndAbandonedRequestEndsAtOnce(t *testing.T) {
	const timeout = 15 * time.Second
	for _, responding := range []bool{false, true} {
		t.Run(fmt.Sprintf("responding=%t", responding), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*timeout)
			defer cancel()
			h := newEndToEndTunnel(t, "ws", servePattern, timeout)
			h.client.Timeout = 0
			h.addTunnelWithHeader(t, "duplex", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !responding {
					<-ctx.Done() // r.Context() ignores a disconnect while the body is unread
					return
				}
				_ = http.NewResponseController(w).EnableFullDuplex()
				for chunk := make([]byte, 256<<10); r.Context().Err() == nil; {
					if _, err := w.Write(chunk); err != nil {
						return
					}
				}
			}), nil, connectAuthHeader)
			started := time.Now()
			resp, err := h.do(ctx, http.MethodPost, "duplex", "/", io.LimitReader(&patternReader{}, 1<<40))
			if err == nil {
				defer func() { _ = resp.Body.Close() }()
				if responding { // let the response wait for the visitor meanwhile
					time.Sleep(2 * time.Second)
				}
				_, err = io.Copy(io.Discard, resp.Body)
				if responding && err == nil {
					t.Error("the visitor took a truncated response for a complete one")
				}
				if !responding && resp.StatusCode != http.StatusBadGateway {
					t.Errorf("status %d", resp.StatusCode)
				}
			}
			if took := time.Since(started); took > timeout/2 {
				t.Errorf("the visitor waited %s: %v", took, err)
			}
		})
	}
}
