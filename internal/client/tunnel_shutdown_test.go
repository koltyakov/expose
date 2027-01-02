package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/koltyakov/expose/internal/config"
)

// serverStopRecorder keeps the error that the harness reports as soon as
// Server.Run returned one, with the time.
type serverStopRecorder struct {
	testing.TB
	mu      sync.Mutex
	message string
	at      time.Time
}

func (r *serverStopRecorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.message, r.at = fmt.Sprintf(format, args...), time.Now()
}

// uploadAfterResponse gets the whole response of size bytes and keeps sending
// its upload. over is closed once the server ends the connection.
func uploadAfterResponse(t *testing.T, h *endToEndTunnel, size int64) (over <-chan struct{}) {
	t.Helper()
	conn, err := tls.Dial("tcp", strings.TrimPrefix(h.url, "https://"), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: bench.example.com\r\nTransfer-Encoding: chunked\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = conn.Close() }()
		body, chunk := httputil.NewChunkedWriter(conn), make([]byte, 1024)
		for {
			if _, err := body.Write(chunk); err != nil {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}()
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != size {
		t.Fatalf("response: %d bytes, %v", n, err)
	}
	return done
}

// A visitor that keeps uploading after its response must not hold up the
// shutdown: not until the drain limit, and not until the shutdown drain time
// with an error from Run.
func TestTunnelEndToEndShutdownEndsUploadDrain(t *testing.T) {
	const size, visitors = 1000, 4
	for _, transport := range allTunnelTransports {
		for _, tc := range []struct {
			name      string
			drainTime time.Duration
			forced    bool // the drain time is shorter than net/http's 500ms wait
			limit     time.Duration
		}{
			{"graceful", 3 * time.Second, false, 1500 * time.Millisecond},
			{"forced", 200 * time.Millisecond, true, 450 * time.Millisecond},
		} {
			t.Run(transport+"/"+tc.name, func(t *testing.T) {
				answered := make(chan struct{}, visitors)
				stop := &serverStopRecorder{TB: t}
				var start time.Time
				var open []<-chan struct{}
				// Runs after the harness stopped the server.
				t.Cleanup(func() {
					stop.mu.Lock()
					defer stop.mu.Unlock()
					ended := time.Now()
					if stop.message != "" {
						ended = stop.at
					}
					if forced := strings.Contains(stop.message, "deadline exceeded"); forced != tc.forced || (stop.message != "" && !forced) {
						t.Errorf("forced=%t, want %t: %q", forced, tc.forced, stop.message)
					}
					if took := ended.Sub(start); took > tc.limit {
						t.Errorf("server stopped after %s, want at most %s", took, tc.limit)
					}
					for _, over := range open {
						select {
						case <-over:
						case <-time.After(time.Second):
							t.Error("a visitor's connection outlived the server")
						}
					}
				})
				h := newEndToEndConfiguredTunnel(stop, transport, answerUnread(size, answered), 5*time.Second, "", func(c *config.ServerConfig) {
					c.ShutdownDrainTime = tc.drainTime
				})
				for range visitors {
					open = append(open, uploadAfterResponse(t, h, size))
				}
				for range visitors {
					answered <- struct{}{}
				}
				time.Sleep(100 * time.Millisecond)
				start = time.Now()
			})
		}
	}
}

// holdChallengeListener keeps the ACME challenge server at the lookup of its
// listen address. fail ends the lookup with an error, which is fatal to the
// running server. It replaces the resolver of the whole process, so call it only
// where no goroutine of another test can be left.
func holdChallengeListener(t *testing.T) (held <-chan struct{}, fail func()) {
	t.Helper()
	entered, release := make(chan struct{}), make(chan struct{})
	var enterOnce, failOnce sync.Once
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		enterOnce.Do(func() { close(entered) })
		<-release
		return nil, errors.New("no name server")
	}}
	fail = func() { failOnce.Do(func() { close(release) }) }
	t.Cleanup(func() { fail(); net.DefaultResolver = previous })
	return entered, fail
}

// A server that stops because a listener failed also ends the drains. Closing
// the tunnels does not: a drain no longer uses its tunnel.
func TestTunnelEndToEndFatalErrorEndsUploadDrain(t *testing.T) {
	const size, visitors, limit = 1000, 4, 1500 * time.Millisecond
	const childEnv = "EXPOSE_TEST_FATAL_ERROR_CHILD"
	if os.Getenv(childEnv) == "" {
		// Its own process: see holdChallengeListener.
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^"+t.Name()+"$", "-test.v", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()+" ") {
			t.Fatalf("child: %v\n%s", err, out)
		}
		return
	}
	for _, transport := range allTunnelTransports {
		t.Run(transport, func(t *testing.T) {
			held, fail := holdChallengeListener(t)
			answered := make(chan struct{}, visitors)
			stop := &serverStopRecorder{TB: t}
			var start time.Time
			// Runs after Run returned.
			t.Cleanup(func() {
				stop.mu.Lock()
				defer stop.mu.Unlock()
				if !strings.Contains(stop.message, "challenge server: ") {
					t.Errorf("Run: %q, want the challenge server's error", stop.message)
				}
				if took := stop.at.Sub(start); took > limit {
					t.Errorf("server stopped after %s, want at most %s", took, limit)
				}
			})
			h := newEndToEndConfiguredTunnel(stop, transport, answerUnread(size, answered), 5*time.Second, "", func(c *config.ServerConfig) {
				c.ListenHTTP = "challenge.invalid:80"
				c.ShutdownDrainTime = 3 * time.Second
			})
			select {
			case <-held:
			case <-time.After(5 * time.Second):
				t.Fatal("the challenge server did not look up its address")
			}
			var open []<-chan struct{}
			for range visitors {
				open = append(open, uploadAfterResponse(t, h, size))
			}
			for range visitors {
				answered <- struct{}{}
			}
			time.Sleep(100 * time.Millisecond)
			for _, over := range open {
				select {
				case <-over:
					t.Fatal("a drain ended before the error")
				default:
				}
			}
			start = time.Now()
			fail()
			deadline := time.After(limit)
			for _, over := range open {
				select {
				case <-over:
				case <-deadline:
					t.Fatalf("a drain still ran %s after the error", limit)
				}
			}
		})
	}
}
