package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/koltyakov/expose/internal/domain"
)

func TestRunUpOnlyHostRegistersOneRouterWithAllRoutes(t *testing.T) {
	t.Chdir(t.TempDir())
	clearClientEnvVarsForTest(t)
	t.Setenv("HOME", t.TempDir())
	origin := func(name string) int {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := fmt.Fprint(w, name+r.URL.Path); err != nil {
				t.Error(err)
			}
		}))
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().(*net.TCPAddr).Port
	}
	cfg := upConfig{Tunnels: []upTunnelConfig{
		{Name: "web", Subdomain: "app", Port: origin("web")},
		{Name: "api", Subdomain: "app", PathPrefix: "/api", StripPrefix: true, Port: origin("api")},
		{Name: "docs", Subdomain: "docs", Dir: "missing-docs"},
	}}
	if err := writeUpConfigFile("expose.yml", cfg); err != nil {
		t.Fatal(err)
	}

	var registrations atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer w.WriteHeader(http.StatusForbidden) // End the client after inspecting its router.
		registrations.Add(1)
		var reg domain.RegisterRequest
		if err := json.NewDecoder(r.Body).Decode(&reg); err != nil || reg.Subdomain != "app" {
			t.Errorf("unexpected registration: host %q, err %v", reg.Subdomain, err)
			return
		}
		for path, want := range map[string]string{"/": "web/", "/api/users": "api/users"} {
			resp, err := http.Get("http://127.0.0.1:" + reg.LocalPort + path)
			if err != nil {
				t.Error(err)
				return
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || string(body) != want {
				t.Errorf("route %s: %q, %v", path, body, err)
			}
		}
	}))
	defer api.Close()
	old := http.DefaultTransport
	http.DefaultTransport = api.Client().Transport
	defer func() { http.DefaultTransport = old }()
	t.Setenv("EXPOSE_DOMAIN", api.URL)
	t.Setenv("EXPOSE_API_KEY", "test-key")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if code := runUp(ctx, []string{"--only-host", "typo"}); code != 2 {
		t.Fatalf("unknown host exit %d", code)
	}
	if code := runUp(ctx, nil); code != 1 {
		t.Fatalf("missing docs exit %d", code)
	}
	if registrations.Load() != 0 {
		t.Fatal("unexpected registration before startup succeeded")
	}
	if code := runUp(ctx, []string{"--only-host", "APP", "--only-host", "app"}); code != 1 || registrations.Load() != 1 {
		t.Fatalf("selected startup exit %d, registrations %d", code, registrations.Load())
	}
	// Even a host omitted from startup must have valid route definitions.
	if err := os.WriteFile("expose.yml", []byte("tunnels:\n  - subdomain: app\n    port: 3000\n  - subdomain: docs\n    port: 80000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if code := runUp(ctx, []string{"--only-host", "app"}); code != 2 || registrations.Load() != 1 {
		t.Fatal("invalid unselected route was ignored")
	}
}

func TestSelectUpHosts(t *testing.T) {
	routes := []upTunnelConfig{
		{Name: "frontend", Subdomain: "app", PathPrefix: "/", Port: 3000},
		{Name: "docs", Subdomain: "docs", Dir: "./missing"},
		{Name: "backend", Subdomain: "app", PathPrefix: "/api", StripPrefix: true, Port: 8080},
		{Name: "admin", Subdomain: "admin", Port: 4000},
	}
	for _, tc := range []struct {
		name  string
		hosts []string
		want  []upTunnelConfig
	}{
		{"all", nil, routes},
		{"app", []string{"app"}, []upTunnelConfig{routes[0], routes[2]}},
		{"repeated", []string{"admin", "app", "app"}, []upTunnelConfig{routes[0], routes[2], routes[3]}},
		{"unknown", []string{"app", "frontend"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectUpHosts(routes, tc.hosts)
			if (err != nil) != (tc.want == nil) || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("selected %v, error %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestResolveUpAccessPasswordUsesEnvWhenUppercaseNameExists(t *testing.T) {
	t.Setenv("UP_SHARED_PASSWORD", "from-env")

	got, err := resolveUpAccess(upAccessConfig{
		Protect:  true,
		User:     "admin",
		Password: "UP_SHARED_PASSWORD",
	})
	if err != nil {
		t.Fatalf("resolveUpAccess error: %v", err)
	}
	if got.Password != "from-env" {
		t.Fatalf("expected env value, got %q", got.Password)
	}
}

func TestResolveUpAccessPasswordFallsBackToLiteralWhenEnvMissing(t *testing.T) {
	got, err := resolveUpAccess(upAccessConfig{
		Protect:  true,
		User:     "admin",
		Password: "UP_SHARED_PASSWORD_MISSING",
	})
	if err != nil {
		t.Fatalf("resolveUpAccess error: %v", err)
	}
	if got.Password != "UP_SHARED_PASSWORD_MISSING" {
		t.Fatalf("expected literal password fallback, got %q", got.Password)
	}
}
