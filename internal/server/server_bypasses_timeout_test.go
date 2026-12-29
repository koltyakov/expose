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
)

func TestBypassHTTP3StalledBodyReleasesSlot(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	canceled := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-ctx.Done():
		}
	}))
	defer upstream.Close()
	defer cancel()
	srv, st := newIncrementalTestServer(t)
	srv.cfg.StreamIdleTimeout = 100 * time.Millisecond
	srv.cfg.MaxPendingPerTunnel = 1
	srv.cfg.Bypasses = []config.ServerBypass{{Subdomain: "app", Port: bypassTestPort(t, upstream)}}
	srv.initBypasses(st)
	addr, shutdown := startHTTP3IntegrationServer(t, srv.httpHandler())
	defer shutdown()
	_, client, closeClient := newHTTP3IntegrationClient(t, addr)
	defer closeClient()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/stall", nil)
	req.Host = "app.example.com"
	resp, err := client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func(body io.ReadCloser) { _ = body.Close() }(resp.Body)
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("body inactivity timeout did not cancel the upstream request")
	}
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("stalled response should be aborted, not reported complete")
	}
	if hits := srv.limitHits.idle.Load(); hits != 1 {
		t.Fatalf("counted %d idle limit hits, want 1", hits)
	}
	// The aborted HTTP/3 request must release its only route slot.
	deadline := time.Now().Add(time.Second)
	for srv.bypasses["app.example.com"].pending.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("stalled request retained its pending slot")
		}
		time.Sleep(time.Millisecond)
	}
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+addr+"/ok", nil)
	req.Host = "app.example.com"
	resp, err = client.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func(body io.ReadCloser) { _ = body.Close() }(resp.Body)
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("request after timeout: status=%d body=%q err=%v", resp.StatusCode, body, err)
	}
}

func TestBypassBodyTimeoutAllowsActiveStreaming(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 20 {
			_, _ = io.WriteString(w, "x")
			w.(http.Flusher).Flush()
			time.Sleep(25 * time.Millisecond)
		}
	}))
	defer upstream.Close()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: bypassTransport{transport, 300 * time.Millisecond}, Timeout: 5 * time.Second}
	resp, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer func(body io.ReadCloser) { _ = body.Close() }(resp.Body)
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != strings.Repeat("x", 20) {
		t.Fatalf("active stream interrupted: body=%q err=%v", body, err)
	}
}

// A service may send its headers early and answer only once it has read a slow
// upload. The idle limit counts from the last progress in either direction.
func TestBypassUploadIsNotIdle(t *testing.T) {
	const limit = 300 * time.Millisecond
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).EnableFullDuplex()
		w.WriteHeader(http.StatusOK)
		_ = http.NewResponseController(w).Flush()
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/quiet" {
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, "done")
	}))
	defer upstream.Close()
	srv, st := newIncrementalTestServer(t)
	srv.cfg.RequestTimeout = 5 * time.Second
	srv.cfg.StreamIdleTimeout = limit
	srv.cfg.Bypasses = []config.ServerBypass{{Subdomain: "app", Port: bypassTestPort(t, upstream)}}
	srv.initBypasses(st)
	server := httptest.NewUnstartedServer(srv.httpHandler())
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	for path, want := range map[string]struct {
		body string
		hits int64
	}{"/": {"done", 0}, "/quiet": {"", 1}} {
		body, visitor := io.Pipe()
		go func() {
			for range 10 { // more than three times the limit
				time.Sleep(limit / 3)
				_, _ = io.WriteString(visitor, "x")
			}
			_ = visitor.Close()
		}()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "app.example.com"
		before := srv.limitHits.idle.Load()
		started := time.Now()
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(got) != want.body || (err != nil) != (want.hits > 0) {
			t.Errorf("%s: %q, %v", path, got, err)
		}
		if took := time.Since(started); took < 3*limit || took > 10*limit {
			t.Errorf("%s: ended after %s", path, took)
		}
		if hits := srv.limitHits.idle.Load() - before; hits != want.hits {
			t.Errorf("%s: counted %d idle limit hits, want %d", path, hits, want.hits)
		}
	}
}
