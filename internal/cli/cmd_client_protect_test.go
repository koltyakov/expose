package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/koltyakov/expose/internal/access"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

// runHTTPAgainst runs `expose http` with args against a fake server and
// returns its exit code and JSON log records. Only loopback connections work,
// so the release check cannot reach the internet.
func runHTTPAgainst(t *testing.T, password string, handler http.HandlerFunc, args ...string) (int, []map[string]any) {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	clearClientEnvVarsForTest(t)
	for _, key := range []string{"EXPOSE_LOG_LEVEL", "EXPOSE_LOG_FORMAT", "EXPOSE_LOG_REQUESTS", "EXPOSE_READY_TIMEOUT", "EXPOSE_TRANSPORT", "EXPOSE_AUTOUPDATE"} {
		t.Setenv(key, "")
	}

	api := httptest.NewTLSServer(handler)
	defer api.Close()
	transport := api.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !strings.HasPrefix(addr, "127.0.0.1:") {
			return nil, errors.New("network access is disabled in this test")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	defer transport.CloseIdleConnections()
	oldTransport := http.DefaultTransport
	http.DefaultTransport = transport
	defer func() { http.DefaultTransport = oldTransport }()

	// A closed prompt fails instead of waiting when tests run in a terminal.
	stdin, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = stdin
	defer func() {
		os.Stdin = oldStdin
		_ = stdin.Close()
	}()

	t.Setenv("EXPOSE_DOMAIN", api.URL)
	t.Setenv("EXPOSE_API_KEY", "test-key")
	t.Setenv("EXPOSE_PASSWORD", password)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	stdout := swapStdout(t)
	code := runHTTP(ctx, args)
	out := stdout()
	if ctx.Err() != nil {
		t.Fatalf("expose http %v did not stop on its own; output:\n%s", args, out)
	}
	var records []map[string]any
	for line := range strings.Lines(out) {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("--json was dropped: line %q is not JSON", line)
		}
		records = append(records, record)
	}
	return code, records
}

func TestRunHTTPForwardsProtectMode(t *testing.T) {
	for _, tc := range []struct {
		flag, password                   string
		wantMode, wantUser, wantPassword string
	}{
		{"--protect", "secret", access.ModeForm, "admin", "secret"},
		{"--protect=basic", "secret", access.ModeBasic, "admin", "secret"},
		// Delegated mode must neither need nor send expose credentials.
		{"--protect=upstream-basic", "", access.ModeUpstreamBasic, "", ""},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			var got atomic.Pointer[domain.RegisterRequest]
			code, records := runHTTPAgainst(t, tc.password, func(w http.ResponseWriter, r *http.Request) {
				var reg domain.RegisterRequest
				if err := json.NewDecoder(r.Body).Decode(&reg); err != nil {
					t.Error(err)
				}
				got.Store(&reg)
				w.WriteHeader(http.StatusForbidden) // Ends the client.
			}, "3000", tc.flag, "--json")
			reg := got.Load()
			if reg == nil {
				t.Fatalf("no registration, exit code %d", code)
			}
			if code != 1 || len(records) == 0 || records[len(records)-1]["msg"] != "client stopped" {
				t.Errorf("exit code %d, records %v; want a final client stopped record", code, records)
			}
			if reg.AccessMode != tc.wantMode || reg.User != tc.wantUser || reg.Password != tc.wantPassword {
				t.Errorf("registered mode=%q user=%q password=%q, want mode=%q user=%q password=%q",
					reg.AccessMode, reg.User, reg.Password, tc.wantMode, tc.wantUser, tc.wantPassword)
			}
		})
	}
}

func TestRunHTTPProtectKeepsReadyTimeout(t *testing.T) {
	code, records := runHTTPAgainst(t, "secret", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable) // Retried until the deadline.
	}, "3000", "--protect=basic", "--json", "--ready-timeout=50ms")
	if code != 1 || len(records) == 0 {
		t.Fatalf("exit code %d, records %v", code, records)
	}
	last := records[len(records)-1]
	if msg, _ := last["err"].(string); last["msg"] != "client stopped" || !strings.Contains(msg, "not ready within 50ms") {
		t.Fatalf("last record = %v, want the 50ms ready timeout", last)
	}
}

// The tunnel forwards one request, drops, and is refused on reconnect, so all
// of its log records exist by the time the client exits.
func TestRunHTTPProtectKeepsLogRequestsDisabled(t *testing.T) {
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer local.Close()
	_, port, err := net.SplitHostPort(local.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	var forwarded atomic.Bool
	tunnel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close() }()
		frame, err := conn.NextWriter(websocket.BinaryMessage)
		if err != nil {
			t.Error(err)
			return
		}
		if err := tunnelproto.WriteMessage(frame, tunnelproto.Message{
			Kind:    tunnelproto.KindRequest,
			Request: &tunnelproto.HTTPRequest{ID: "req-1", Method: http.MethodGet, Path: "/"},
		}); err != nil {
			t.Error(err)
			return
		}
		if err := frame.Close(); err != nil {
			t.Error(err)
			return
		}
		for {
			var msg tunnelproto.Message
			if err := tunnelproto.ReadWSMessage(conn, &msg); err != nil {
				t.Error(err)
				return
			}
			if msg.Kind == tunnelproto.KindResponse {
				forwarded.Store(msg.Response.Status == http.StatusNoContent)
				return
			}
		}
	}))
	defer tunnel.Close()

	var registrations atomic.Int32
	code, records := runHTTPAgainst(t, "secret", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/tunnels/register") {
			http.NotFound(w, r)
			return
		}
		if registrations.Add(1) > 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if err := json.NewEncoder(w).Encode(domain.RegisterResponse{
			TunnelID:  "t_1",
			PublicURL: "https://app.example.com",
			WSURL:     "ws" + strings.TrimPrefix(tunnel.URL, "http"),
		}); err != nil {
			t.Error(err)
		}
	}, port, "--protect=basic", "--json", "--log-requests=false")
	if code != 1 || !forwarded.Load() {
		t.Fatalf("exit code %d, request forwarded %v, records %v", code, forwarded.Load(), records)
	}
	ready := false
	for _, record := range records {
		switch record["msg"] {
		case "tunnel ready":
			ready = true
		case "forwarded request":
			t.Errorf("--log-requests=false was dropped: %v", record)
		}
	}
	if !ready {
		t.Errorf("no tunnel ready record in %v", records)
	}
}
