package client

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/koltyakov/expose/internal/auth"
	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/server"
	"github.com/koltyakov/expose/internal/serviceapi"
	"github.com/koltyakov/expose/internal/store/sqlite"
)

// Each endpoint runs in its own copy of the test binary. Only the requester and
// origin share a process. The helper's working directory is private to the case.
func TestSplitDownloadEndpoint(t *testing.T) {
	role := os.Getenv("EXPOSE_BENCH_ROLE")
	if role == "" {
		t.Skip("subprocess of TestSplitDownloadMatrix")
	}
	// Only the parent holds the write end of stdin. Its death closes the
	// pipe even if it cannot run test cleanups or finish a profile.
	go func() {
		var unused [1]byte
		_, _ = os.Stdin.Read(unused[:])
		os.Exit(1)
	}()
	if mode := os.Getenv("EXPOSE_BENCH_PROFILE"); mode != "" {
		go serveSplitProfile(mode, role)
	}
	addr, key := os.Getenv("EXPOSE_BENCH_ADDR"), os.Getenv("EXPOSE_BENCH_KEY")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if role == "server" {
		db, err := sqlite.Open("bench.db")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		if _, err := db.CreateAPIKeyWithLimit(t.Context(), "bench", auth.HashAPIKey(key, ""), 1); err != nil {
			t.Fatal(err)
		}
		srv := server.New(endToEndServerConfig(addr, ".", 10*time.Second), db, logger, "test")
		t.Fatal(srv.Run(t.Context()))
	}
	origin, err := url.Parse(os.Getenv("EXPOSE_BENCH_ORIGIN"))
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(origin.Port())
	if err != nil {
		t.Fatal(err)
	}
	c := New(config.ClientConfig{ServerURL: "https://" + addr, APIKey: key, Name: "bench",
		LocalPort: port, Transport: role, Timeout: 10 * time.Second, PingInterval: time.Second}, logger)
	reg, err := c.register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	rt, err := newSessionRuntime(c, t.Context(), origin, reg)
	if err != nil {
		t.Fatal(err)
	}
	if _, multi := rt.(*clientH3MultiStreamRuntime); (role == "quic") != multi {
		t.Fatal("unexpected negotiated transport", rt.transportKind())
	}
	t.Fatal(rt.run())
}

type splitEndpoint struct {
	pid     int
	profile *splitProfiler
}

func startSplitEndpoint(t *testing.T, dir, addr, key, origin, role string) splitEndpoint {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-test.run=^TestSplitDownloadEndpoint$", "-test.timeout=5m")
	if _, err := cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "SSL_CERT_FILE=" + filepath.Join(dir, "cert.pem"),
		"EXPOSE_BENCH_ADDR=" + addr, "EXPOSE_BENCH_KEY=" + key, "EXPOSE_BENCH_ORIGIN=" + origin,
		"EXPOSE_BENCH_ROLE=" + role, "GOMAXPROCS=1"}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	profiler := attachSplitProfiler(t, cmd, role)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if profiler != nil {
		// The child now owns its descriptor; EOF must be visible if it exits.
		_ = cmd.ExtraFiles[0].Close()
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return splitEndpoint{pid: cmd.Process.Pid, profile: profiler}
}

type endpointUsage struct {
	ticks   int64
	peakKiB int64
}

func readEndpointUsage(t *testing.T, pid int) endpointUsage {
	t.Helper()
	dir := fmt.Sprintf("/proc/%d/", pid)
	stat, err := os.ReadFile(dir + "stat")
	if err != nil {
		t.Fatal(err)
	}
	// The command name in parentheses may contain spaces. Fields 14 and 15
	// are cumulative user and kernel CPU ticks for the process.
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	number := func(s string) int64 {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	status, err := os.ReadFile(dir + "status")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(status), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			return endpointUsage{number(fields[11]) + number(fields[12]), number(strings.Fields(line)[1])}
		}
	}
	t.Fatal("missing VmHWM")
	return endpointUsage{}
}

func TestSplitDownloadMatrix(t *testing.T) {
	if os.Getenv("EXPOSE_SPLIT_BENCH") != "1" {
		t.Skip("opt-in Linux download benchmark")
	}
	hzText, err := exec.Command("getconf", "CLK_TCK").Output()
	if err != nil {
		t.Fatal(err)
	}
	hz, err := strconv.Atoi(strings.TrimSpace(string(hzText)))
	if err != nil || hz <= 0 {
		t.Fatal("invalid CLK_TCK", string(hzText))
	}
	order := []string{"ws", "quic"}
	for round := 1; round <= 5; round++ {
		for _, size := range []int{8 << 10, 1 << 20} {
			for _, workers := range []int{1, 8} {
				for _, transport := range order {
					if !t.Run(fmt.Sprintf("%d/%dKiB/c%d/%s", round, size>>10, workers, transport), func(t *testing.T) {
						runSplitDownload(t, round, size, workers, transport, hz)
					}) {
						t.FailNow()
					}
				}
			}
		}
		slices.Reverse(order)
	}
}

func startSplitDownload(t *testing.T, dir, transport string, payload []byte) (*endToEndTunnel, splitEndpoint, splitEndpoint) {
	t.Helper()
	writeEndToEndCert(t, dir)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write(payload)
	}))
	t.Cleanup(origin.Close)
	addr, key := endToEndListenAddress(t), rand.Text()
	srv := startSplitEndpoint(t, dir, addr, key, origin.URL, "server")
	cert, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("invalid test certificate")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, ForceAttemptHTTP2: true}
	t.Cleanup(tr.CloseIdleConnections)
	h := &endToEndTunnel{client: &http.Client{Transport: tr, Timeout: 10 * time.Second}, url: "https://" + addr}
	waitReady := func(path string, expected []byte) {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			var resp *http.Response
			var err error
			if expected == nil {
				resp, err = h.client.Get(h.url + path)
			} else {
				resp, err = h.get(t.Context(), path)
			}
			if err == nil {
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err == nil && resp.StatusCode == 200 && (expected == nil || bytes.Equal(expected, body)) {
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("readiness timeout", path)
	}
	waitReady(serviceapi.Health, nil)
	client := startSplitEndpoint(t, dir, addr, key, origin.URL, transport)
	waitReady("/bench", payload)
	return h, srv, client
}

func runSplitDownload(t *testing.T, round, size, workers int, transport string, hz int) {
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	h, srv, client := startSplitDownload(t, t.TempDir(), transport, payload)
	const count = 1024
	first, last := make([]time.Duration, count), make([]time.Duration, count)
	download := func(i int, buf []byte) error {
		started := time.Now()
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{GotFirstResponseByte: func() { first[i] = time.Since(started) }})
		resp, err := h.get(ctx, "/bench")
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		n, err := io.ReadFull(resp.Body, buf)
		if err != nil {
			return err
		}
		var extra [1]byte
		if extraN, err := resp.Body.Read(extra[:]); extraN != 0 || err != io.EOF {
			return fmt.Errorf("unexpected response end: %d %v", extraN, err)
		}
		last[i] = time.Since(started)
		if resp.StatusCode != 200 || resp.ProtoMajor != 2 || n != size || !bytes.Equal(buf, payload) {
			return fmt.Errorf("unexpected %s response: status %d, bytes %d", resp.Proto, resp.StatusCode, n)
		}
		return nil
	}
	run := func(n int) {
		var wg sync.WaitGroup
		for w := range workers {
			wg.Go(func() {
				buf := make([]byte, size)
				for i := w; i < n; i += workers {
					if err := download(i, buf); err != nil {
						t.Error(err)
						return
					}
				}
			})
		}
		wg.Wait()
		if t.Failed() {
			t.FailNow()
		}
	}
	run(32)
	srv.profile.command(t, "start")
	client.profile.command(t, "start")
	s0, c0 := readEndpointUsage(t, srv.pid), readEndpointUsage(t, client.pid)
	started := time.Now()
	run(count)
	elapsed := time.Since(started)
	s1, c1 := readEndpointUsage(t, srv.pid), readEndpointUsage(t, client.pid)
	client.profile.command(t, "stop")
	srv.profile.command(t, "stop")
	gib := float64(int64(size)*count) / (1 << 30)
	cpu := func(ticks int64) float64 { return float64(ticks) / float64(hz) / gib }
	pct := func(samples []time.Duration) string {
		slices.Sort(samples)
		return fmt.Sprintf("%.3f,%.3f,%.3f", samples[(count-1)*50/100].Seconds()*1000,
			samples[(count-1)*95/100].Seconds()*1000, samples[(count-1)*99/100].Seconds()*1000)
	}
	t.Logf("RESULT,%d,%s,%d,%d,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%s,%s", round, transport, size, workers, count,
		gib*1024/elapsed.Seconds(), cpu(s1.ticks-s0.ticks), cpu(c1.ticks-c0.ticks),
		float64(s1.peakKiB)/1024, float64(c1.peakKiB)/1024, pct(first), pct(last))
}
