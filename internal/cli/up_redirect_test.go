package cli

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestParseUpYAMLRedirectRoutes(t *testing.T) {
	raw := `
version: 1
tunnels:
  - name: app
    subdomain: myapp
    port: 3000
  - name: old-docs
    subdomain: myapp
    path_prefix: /old-docs/
    redirect: /docs
    status: 301
  - name: moved
    subdomain: legacy
    redirect: 'https://new.example.com/landing'
    preserve_path: false
`
	cfg, err := parseUpYAML(raw)
	if err != nil {
		t.Fatalf("parseUpYAML: %v", err)
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		t.Fatalf("normalizeAndValidate: %v", err)
	}
	oldDocs, moved := cfg.Tunnels[1], cfg.Tunnels[2]
	if !oldDocs.IsRedirect() || oldDocs.Redirect != "/docs" || oldDocs.RedirectStatus != 301 || oldDocs.PathPrefix != "/old-docs" {
		t.Fatalf("unexpected old-docs route: %+v", oldDocs)
	}
	if oldDocs.PreservePath != nil {
		t.Fatal("expected preserve_path to stay unset")
	}
	if moved.RedirectStatus != upRedirectDefaultStatus {
		t.Fatalf("expected default status %d, got %d", upRedirectDefaultStatus, moved.RedirectStatus)
	}
	if moved.PreservePath == nil || *moved.PreservePath {
		t.Fatal("expected preserve_path: false")
	}

	rendered := renderUpYAML(cfg)
	if n := strings.Count(rendered, "strip_prefix"); n != 1 {
		t.Fatalf("expected strip_prefix only on the port route, got %d:\n%s", n, rendered)
	}
	reparsed, err := parseUpYAML(rendered)
	if err != nil {
		t.Fatalf("round-trip parse: %v\n%s", err, rendered)
	}
	if err := reparsed.normalizeAndValidate(); err != nil {
		t.Fatalf("round-trip validate: %v\n%s", err, rendered)
	}
	got := reparsed.Tunnels[2]
	if got.Redirect != moved.Redirect || got.RedirectStatus != moved.RedirectStatus || got.PreservePath == nil || *got.PreservePath {
		t.Fatalf("redirect did not survive round-trip: %+v", got)
	}
}

func TestUpConfigRedirectValidation(t *testing.T) {
	falseValue := false
	cases := []struct {
		name   string
		mode   string
		routes []upTunnelConfig
		want   string
	}{
		{name: "port and redirect", routes: []upTunnelConfig{{Subdomain: "a", Port: 3000, Redirect: "/x"}}, want: "only one of"},
		{name: "dir and redirect", routes: []upTunnelConfig{{Subdomain: "a", Dir: "./site", Redirect: "/x"}}, want: "only one of"},
		{name: "no target", routes: []upTunnelConfig{{Subdomain: "a"}}, want: "must set one of"},
		{name: "relative path", routes: []upTunnelConfig{{Subdomain: "a", Redirect: "docs"}}, want: "absolute http(s) URL"},
		{name: "protocol relative", routes: []upTunnelConfig{{Subdomain: "a", Redirect: "//evil.example"}}, want: "protocol-relative"},
		{name: "backslash", routes: []upTunnelConfig{{Subdomain: "a", Redirect: "/\\evil.example"}}, want: "backslashes"},
		{name: "javascript scheme", routes: []upTunnelConfig{{Subdomain: "a", Redirect: "javascript:alert(1)"}}, want: "absolute http(s) URL"},
		{name: "missing host", routes: []upTunnelConfig{{Subdomain: "a", Redirect: "https:///path"}}, want: "host"},
		{name: "credentials", routes: []upTunnelConfig{{Subdomain: "a", Redirect: "https://u:p@example.com"}}, want: "credentials"},
		{name: "bad status", routes: []upTunnelConfig{{Subdomain: "a", Redirect: "/x", RedirectStatus: 200}}, want: "not a redirect status"},
		{name: "strip prefix", routes: []upTunnelConfig{{Subdomain: "a", Redirect: "/x", PathPrefix: "/old", StripPrefix: true}}, want: "strip_prefix"},
		{name: "spa", routes: []upTunnelConfig{{Subdomain: "a", Redirect: "/x", PathPrefix: "/old", SPA: true}}, want: "spa requires dir"},
		{name: "status without redirect", routes: []upTunnelConfig{{Subdomain: "a", Port: 3000, RedirectStatus: 301}}, want: "status requires redirect"},
		{name: "preserve_path without redirect", routes: []upTunnelConfig{{Subdomain: "a", Port: 3000, PreservePath: &falseValue}}, want: "preserve_path requires redirect"},
		{name: "upstream-basic", mode: "upstream-basic", routes: []upTunnelConfig{{Subdomain: "a", Redirect: "https://example.com"}}, want: "not a redirect"},
		{name: "self loop", routes: []upTunnelConfig{{Subdomain: "a", Redirect: "/app"}}, want: "redirect loop"},
		{name: "self loop under prefix", routes: []upTunnelConfig{{Subdomain: "a", PathPrefix: "/old", Redirect: "/old/new"}}, want: "redirect loop"},
		{name: "chain loop", routes: []upTunnelConfig{
			{Name: "one", Subdomain: "a", PathPrefix: "/one", Redirect: "/two"},
			{Name: "two", Subdomain: "a", PathPrefix: "/two", Redirect: "/one"},
		}, want: "redirect loop"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := upConfig{Version: 1, Access: upAccessConfig{Mode: tc.mode}, Tunnels: tc.routes}
			err := cfg.normalizeAndValidate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestUpConfigRedirectAcceptsReachableTargets(t *testing.T) {
	cfg := upConfig{Version: 1, Tunnels: []upTunnelConfig{
		{Name: "root", Subdomain: "a", Redirect: "/app"},
		{Name: "app", Subdomain: "a", PathPrefix: "/app", Port: 3000},
		{Name: "hop", Subdomain: "a", PathPrefix: "/hop", Redirect: "/app/home"},
		// Same paths on another subdomain do not route here.
		{Name: "other", Subdomain: "b", PathPrefix: "/app", Redirect: "/app"},
		{Name: "other-app", Subdomain: "b", Port: 4000},
		{Name: "external", Subdomain: "c", Redirect: "HTTPS://Example.com/x"},
	}}
	cfg.Tunnels[3].PathPrefix = "/legacy"
	if err := cfg.normalizeAndValidate(); err != nil {
		t.Fatalf("normalizeAndValidate: %v", err)
	}
}

func TestUpRedirectLocation(t *testing.T) {
	cases := []struct {
		name     string
		target   string
		prefix   string
		request  string
		dropPath bool
		want     string
	}{
		{name: "host move keeps path and query", target: "https://new.example.com", prefix: "/", request: "/a/b?x=1", want: "https://new.example.com/a/b?x=1"},
		{name: "host move root", target: "https://new.example.com", prefix: "/", request: "/", want: "https://new.example.com"},
		{name: "prefix replaced", target: "/docs", prefix: "/old-docs", request: "/old-docs/intro", want: "/docs/intro"},
		{name: "prefix exact", target: "/docs", prefix: "/old-docs", request: "/old-docs", want: "/docs"},
		{name: "prefix trailing slash", target: "/docs", prefix: "/old-docs", request: "/old-docs/", want: "/docs/"},
		{name: "target trailing slash", target: "https://docs.example.com/v2/", prefix: "/docs", request: "/docs/a", want: "https://docs.example.com/v2/a"},
		{name: "query merge", target: "/search?src=old", prefix: "/find", request: "/find?q=go", want: "/search?src=old&q=go"},
		{name: "escaped suffix preserved", target: "/new", prefix: "/old", request: "/old/a%2Fb%20c", want: "/new/a%2Fb%20c"},
		{name: "fragment kept last", target: "/guide#start", prefix: "/old", request: "/old/x?y=1", want: "/guide/x?y=1#start"},
		{name: "drop path", target: "https://example.com/landing", prefix: "/", request: "/deep/page?x=1", dropPath: true, want: "https://example.com/landing"},
		{name: "no protocol-relative escape", target: "/", prefix: "/old", request: "/old//evil.example/x", want: "/evil.example/x"},
		{name: "no protocol-relative escape at root", target: "/home", prefix: "/", request: "//evil.example", want: "/home//evil.example"},
		{name: "backslash escaped", target: "/", prefix: "/old", request: "/old/%5Cevil.example", want: "/%5Cevil.example"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			target, err := parseUpRedirectTarget(tc.target)
			if err != nil {
				t.Fatalf("parse target: %v", err)
			}
			src, err := url.ParseRequestURI(tc.request)
			if err != nil {
				t.Fatalf("parse request: %v", err)
			}
			if got := upRedirectLocation(target, tc.prefix, src, !tc.dropPath); got != tc.want {
				t.Fatalf("location = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStartUpLocalRouterServesRedirects(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "app:"+r.URL.Path)
	}))
	defer upstream.Close()
	upstreamAddr := upstream.Listener.Addr().(*net.TCPAddr)

	router, port, err := startUpLocalRouter(t.Context(), []upLocalRoute{
		{Name: "app", PathPrefix: "/", LocalPort: upstreamAddr.Port},
		{Name: "old", PathPrefix: "/old", Redirect: "/new", RedirectStatus: http.StatusPermanentRedirect},
		{Name: "away", PathPrefix: "/away", Redirect: "https://example.com/landing", RedirectDropPath: true},
	}, nil)
	if err != nil {
		t.Fatalf("start router: %v", err)
	}
	defer func() { _ = router.server.Close() }()

	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	cases := []struct {
		method, path, location string
		status                 int
	}{
		{http.MethodGet, "/old/page?x=1", "/new/page?x=1", http.StatusPermanentRedirect},
		{http.MethodPost, "/old", "/new", http.StatusPermanentRedirect},
		{http.MethodGet, "/away/deep", "https://example.com/landing", http.StatusFound},
		// Segment-aware: /older belongs to the root proxy route.
		{http.MethodGet, "/older", "", http.StatusOK},
	}
	for _, tc := range cases {
		req, err := http.NewRequest(tc.method, base+tc.path, strings.NewReader("body"))
		if err != nil {
			t.Fatalf("build request: %v", err)
		}
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status || resp.Header.Get("Location") != tc.location {
			t.Fatalf("%s %s: got %d %q, want %d %q", tc.method, tc.path, resp.StatusCode, resp.Header.Get("Location"), tc.status, tc.location)
		}
	}
}

func TestStartUpLocalRouterRejectsInvalidRedirect(t *testing.T) {
	if _, _, err := startUpLocalRouter(t.Context(), []upLocalRoute{{Name: "bad", PathPrefix: "/", Redirect: "//evil.example"}}, nil); err == nil {
		t.Fatal("expected invalid redirect target error")
	}
	if _, _, err := startUpLocalRouter(t.Context(), []upLocalRoute{{Name: "bad", PathPrefix: "/", Redirect: "/x", RedirectStatus: 200}}, nil); err == nil {
		t.Fatal("expected invalid redirect status error")
	}
}

func TestUpRedirectLabelsAndRoutePreparation(t *testing.T) {
	falseValue := false
	tunnel := upTunnelConfig{Name: "moved", Subdomain: "a", PathPrefix: "/", Redirect: "https://example.com", RedirectStatus: 301, PreservePath: &falseValue}
	if got := upTunnelTargetLabel(tunnel); got != "redirect 301 https://example.com" {
		t.Fatalf("upTunnelTargetLabel = %q", got)
	}
	route, staticSrv, err := prepareUpLocalRoute(t.Context(), t.TempDir(), tunnel, true, nil)
	if err != nil || staticSrv != nil {
		t.Fatalf("prepareUpLocalRoute: route=%+v static=%v err=%v", route, staticSrv, err)
	}
	if !route.IsRedirect() || route.RedirectStatus != 301 || !route.RedirectDropPath || route.LocalPort != 0 {
		t.Fatalf("unexpected prepared route: %+v", route)
	}
	if got := upRouteLocalTarget(route); got != "redirect 301 https://example.com" {
		t.Fatalf("upRouteLocalTarget = %q", got)
	}
}
