package client

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"
)

// A local app slower than the visitor must still receive the whole upload. The
// body is larger than everything the client may queue plus the socket buffers
// on the way, so without flow control the client has to give up on it.
func TestTunnelEndToEndSlowUpload(t *testing.T) {
	const size, visitors = 40 << 20, 3
	expected := sha256.New()
	if _, err := io.Copy(expected, io.LimitReader(&patternReader{}, size)); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%x %d", expected.Sum(nil), size)

	for _, transport := range []string{"ws", tunnelCapabilityH3CompatV1, "quic"} {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			h := newEndToEndTunnel(t, transport, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/small" {
					_, _ = io.WriteString(w, "small")
					return
				}
				hash := sha256.New()
				var received int64
				for {
					n, err := io.CopyN(hash, r.Body, 1<<20)
					received += n
					if err == io.EOF {
						break
					}
					if err != nil {
						return
					}
					time.Sleep(50 * time.Millisecond)
				}
				_, _ = fmt.Fprintf(w, "%x %d", hash.Sum(nil), received)
			}), 5*time.Second)
			h.client.Timeout = 0

			results := make(chan error, visitors)
			for range visitors {
				go func() {
					resp, err := h.do(ctx, http.MethodPost, "bench", "/upload", io.LimitReader(&patternReader{}, size))
					if err != nil {
						results <- err
						return
					}
					body, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if err != nil || resp.StatusCode != http.StatusOK || string(body) != want {
						err = fmt.Errorf("status %d, body %q, %v", resp.StatusCode, body, err)
					}
					results <- err
				}()
			}
			// Slow uploads must not hold up other visitors of the tunnel.
			for range 10 {
				started := time.Now()
				resp, err := h.get(ctx, "/small")
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || string(body) != "small" {
					t.Fatalf("small response during slow uploads: %q, %v", body, err)
				}
				if took := time.Since(started); took > 2*time.Second {
					t.Fatalf("small response took %s during slow uploads", took)
				}
				time.Sleep(50 * time.Millisecond)
			}
			for range visitors {
				if err := <-results; err != nil {
					t.Error(err)
				}
			}
		})
	}
}
