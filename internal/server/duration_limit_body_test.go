package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/serviceapi"
)

// The WAF reads a request body before anything knows where it goes. The time
// limit starts there, but only for requests that may go to a tunnel.
func TestDurationLimitOfSlowBodyIsForTunnels(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(w, r.Body)
	}))
	defer upstream.Close()
	srv, st := newIncrementalTestServer(t)
	publishRecoveryTestSite(t, srv, "site", "content")
	srv.cfg.MaxStreamDuration = 200 * time.Millisecond
	srv.cfg.RequestTimeout = 5 * time.Second
	srv.cfg.WAFEnabled, srv.cfg.WAFBodyInspectLimit = true, 16<<10
	srv.cfg.Bypasses = []config.ServerBypass{{Subdomain: "app", Port: bypassTestPort(t, upstream)}}
	srv.initBypasses(st)
	server := httptest.NewServer(srv.httpHandler())
	defer server.Close()

	for host, want := range map[string]struct {
		status int
		body   string
		hits   int64
	}{
		"app.example.com":    {http.StatusOK, "slow", 0},
		"site.example.com":   {http.StatusMethodNotAllowed, "", 0},
		"tunnel.example.com": {http.StatusGatewayTimeout, "time limit", 1},
	} {
		body, visitor := io.Pipe()
		go func() {
			for _, b := range []string{"s", "l", "o", "w"} {
				time.Sleep(125 * time.Millisecond)
				_, _ = io.WriteString(visitor, b)
			}
			_ = visitor.Close()
		}()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Host, req.ContentLength = host, 4
		before := srv.limitHits.duration.Load()
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != want.status || !strings.Contains(string(got), want.body) {
			t.Errorf("%s: %d %q, %v", host, resp.StatusCode, got, err)
		}
		if hits := srv.limitHits.duration.Load() - before; hits != want.hits {
			t.Errorf("%s: %d hits of the time limit, want %d", host, hits, want.hits)
		}
	}
}

func TestDurationLimitOfSlowLoginForm(t *testing.T) {
	srv := &Server{}
	reached := streamDurationLimit(time.Second)
	for name, login := range map[string]func(http.ResponseWriter, *http.Request){
		"expose": func(w http.ResponseWriter, r *http.Request) {
			srv.handlePublicAccessLogin(w, r, domain.TunnelRoute{}, "admin")
		},
		"application": func(w http.ResponseWriter, r *http.Request) {
			srv.prepareDelegatedLogin(w, r, domain.TunnelRoute{}, delegatedAccessScope{})
		},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Body = &publicDeadlineBody{ReadCloser: io.NopCloser(strings.NewReader("user=a")), limit: &durationLimit{until: time.Now(), reached: reached}}
		w := httptest.NewRecorder()
		login(w, r)
		if w.Code != http.StatusGatewayTimeout || w.Header().Get(serviceapi.ErrorHeader) != rejectionStreamDuration {
			t.Errorf("%s: %d %q %s", name, w.Code, w.Header().Get(serviceapi.ErrorHeader), w.Body)
		}
	}
}

// net/http cancels an HTTP/1 request when a read fails, which is what the time
// limit makes it do. That must not pass for a visitor who left.
func TestDurationLimitOutranksCancellation(t *testing.T) {
	for limit, want := range map[time.Duration]bool{time.Hour: false, time.Nanosecond: true} {
		ctx, leave := context.WithCancel(t.Context())
		r, done := startDurationLimit(httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx), limit)
		leave()
		time.Sleep(time.Millisecond)
		if hit := limitHit(r); (hit != nil) != want {
			t.Errorf("limit %s: got %v", limit, hit)
		}
		done()
	}
}
