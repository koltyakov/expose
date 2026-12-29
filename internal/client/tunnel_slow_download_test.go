package client

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A visitor slower than the tunnel must receive the whole body. The body is
// larger than the per-tunnel response budget plus every socket buffer on the
// way, so without flow control the server has to cut the download off.
func TestTunnelEndToEndSlowDownload(t *testing.T) {
	const size, visitors = 40 << 20, 3
	expected := sha256.New()
	if _, err := io.Copy(expected, io.LimitReader(&patternReader{}, size)); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%x", expected.Sum(nil))

	for _, transport := range []string{"ws", tunnelCapabilityH3CompatV1, "quic"} {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			h := newEndToEndTunnel(t, transport, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/small" {
					_, _ = io.WriteString(w, "small")
					return
				}
				w.Header().Set("Content-Type", "application/zip")
				w.Header().Set("Content-Length", strconv.Itoa(size))
				_, _ = io.Copy(w, io.LimitReader(&patternReader{}, size))
			}), 5*time.Second)
			h.client.Timeout = 0

			results := make(chan error, visitors)
			for range visitors {
				go func() { results <- slowDownload(ctx, h, size, want) }()
			}
			// Slow downloads must not hold up other visitors of the tunnel.
			for range 10 {
				started := time.Now()
				resp, err := h.get(ctx, "/small")
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || string(body) != "small" {
					t.Fatalf("small response during slow downloads: %q, %v", body, err)
				}
				if took := time.Since(started); took > 2*time.Second {
					t.Fatalf("small response took %s during slow downloads", took)
				}
				time.Sleep(50 * time.Millisecond)
			}
			for range visitors {
				if err := <-results; err != nil {
					t.Error(err)
				}
			}

			metrics := httptest.NewRecorder()
			h.server.MetricsHandler().ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/debug/metrics", nil))
			for _, metric := range []string{"expose_response_queue_rejects_total", "expose_response_queue_bytes"} {
				if !strings.Contains("\n"+metrics.Body.String(), "\n"+metric+" 0\n") {
					t.Errorf("expected %s=0 after slow downloads", metric)
				}
			}
		})
	}
}

// slowDownload reads at roughly 20 MB/s, far below what loopback delivers.
func slowDownload(ctx context.Context, h *endToEndTunnel, size int64, want string) error {
	resp, err := h.get(ctx, "/file.zip")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	hash := sha256.New()
	var received int64
	for {
		n, err := io.CopyN(hash, resp.Body, 1<<20)
		received += n
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("download stopped after %d of %d bytes: %w", received, size, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got := fmt.Sprintf("%x", hash.Sum(nil)); received != size || got != want {
		return fmt.Errorf("received %d of %d bytes, checksum match %t", received, size, got == want)
	}
	return nil
}

// patternReader never ends and never repeats within a chunk boundary.
type patternReader struct{ offset int64 }

func (r *patternReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte((r.offset + int64(i)) % 251)
	}
	r.offset += int64(len(p))
	return len(p), nil
}
