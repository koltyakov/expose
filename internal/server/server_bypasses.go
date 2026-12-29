package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/netutil"
	"github.com/koltyakov/expose/internal/store/sqlite"
)

// bypassFailureLogWindow is how long an identical local-service failure is
// logged once at WARN; repeats inside it go to DEBUG and are counted.
const bypassFailureLogWindow = time.Minute

type serverBypass struct {
	config.ServerBypass
	proxy            *httputil.ReverseProxy
	pending          atomic.Int64
	mu               sync.Mutex
	owner            *Server
	closing          bool
	httpPending      int
	upgradePending   int
	limits           bypassLimits
	upgrades         map[*trackedBypassUpgrade]struct{}
	transport        *http.Transport
	rejects          [4]atomic.Int64
	headerCount      atomic.Int64
	headerNanos      atomic.Int64
	upgradeCount     atomic.Int64
	upgradeCompleted atomic.Int64
	upgradeNanos     atomic.Int64
}

func (s *Server) initBypasses(store *sqlite.Store) {
	s.bypasses = make(map[string]*serverBypass, len(s.cfg.Bypasses))
	hosts := make([]string, 0, len(s.cfg.Bypasses))
	for _, cfg := range s.cfg.Bypasses {
		host := config.NormalizeTunnelSubdomain(cfg.Subdomain) + "." + normalizeHost(s.cfg.BaseDomain)
		target := &url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(cfg.Port)}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		// Forward the caller's coding negotiation and upstream representation unchanged.
		transport.DisableCompression = true
		transport.Proxy = nil // Local services must never go through HTTP_PROXY.
		// Each transport dials a single local host. The default per-host idle
		// cap of 2 closes every connection beyond it after use, so concurrent
		// traffic redials per request and piles up TIME_WAIT sockets.
		transport.MaxIdleConnsPerHost = transport.MaxIdleConns
		transport.ResponseHeaderTimeout = durationOr(s.cfg.RequestTimeout, 30*time.Second)
		netutil.BoundLocalWriteBuffer(transport)
		route := &serverBypass{ServerBypass: cfg, owner: s, transport: transport, limits: bypassLimitsFor(cfg, s.cfg), upgrades: make(map[*trackedBypassUpgrade]struct{})}
		proxy := &httputil.ReverseProxy{
			Transport: trackingBypassTransport{bypassTransport{transport, s.cfg.StreamIdleTimeout}, route},
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				pr.Out.Host = pr.In.Host
				stripPublicAccessCookie(pr.Out.Header)
				injectForwardedProxyHeaders(pr.Out.Header, pr.In)
				pr.Out.Header.Del("Host")
				injectForwardedFor(pr.Out.Header, s.clientIP(pr.In))
			},
			ModifyResponse: func(resp *http.Response) error {
				stripUpstreamAltSvc(resp.Header)
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				if r.Context().Err() != nil && errors.Is(err, context.Canceled) {
					// The public client went away; nothing is wrong upstream
					// and nobody is left to read a 502.
					if s.log != nil {
						s.log.Debug("local service request canceled by client", "host", normalizeHost(r.Host))
					}
					return
				}
				if s.log != nil {
					host := normalizeHost(r.Host)
					if ok, suppressed := s.bypassFailureLogs.allow(host + "\x00" + bypassFailureClass(err)); !ok {
						s.log.Debug("local service proxy failed", "host", host, "err", err)
					} else if suppressed > 0 {
						s.log.Warn("local service proxy failed", "host", host, "err", err, "repeats_suppressed", suppressed)
					} else {
						s.log.Warn("local service proxy failed", "host", host, "err", err)
					}
				}
				http.Error(w, "upstream unavailable", http.StatusBadGateway)
			},
		}
		route.proxy = proxy
		s.bypasses[host] = route
		hosts = append(hosts, host)
	}
	if store != nil {
		store.SetReservedHostnames(hosts)
	}
}

// The standard transport only times out response headers. An operator can bound
// each blocked body read as well, including over HTTP/3 where a public read
// deadline cannot interrupt a stalled upstream response. A request body that the
// service still takes counts as activity. By default, and while they are active,
// streams may run indefinitely.
type bypassTransport struct {
	base    http.RoundTripper
	timeout time.Duration // StreamIdleTimeout, zero if unlimited
}

type bypassBodyFailureKey struct{}

func (t bypassTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(r.Context())
	upload := &uploadProgress{}
	out := r.WithContext(ctx)
	if t.timeout > 0 && r.Body != nil && r.Body != http.NoBody {
		out.Body = &bypassRequestBody{r.Body, upload}
	}
	resp, err := t.base.RoundTrip(out)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// Preserve the bidirectional body required by ReverseProxy's upgrade
		// handling; ordinary HTTP body timeouts must not break idle WebSockets.
		if rw, ok := resp.Body.(io.ReadWriteCloser); ok {
			resp.Body = &bypassUpgradeBody{rw, cancel}
			return resp, nil
		}
	}
	failed, _ := r.Context().Value(bypassBodyFailureKey{}).(*error)
	resp.Body = newBypassResponseBody(resp.Body, cancel, t.timeout, failed, upload)
	return resp, nil
}

// bypassRequestBody records when the service has taken enough for the transport
// to read on.
type bypassRequestBody struct {
	io.ReadCloser
	upload *uploadProgress
}

func (b *bypassRequestBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.upload.touch()
	}
	return n, err
}

type bypassResponseBody struct {
	io.ReadCloser
	cancel  context.CancelFunc
	timeout time.Duration
	failed  *error // set and inspected by the proxy handler's goroutine
	upload  *uploadProgress
	// stall cancels the upstream request when one Read blocks for timeout and
	// the upload does not move either. One timer per body, re-armed per Read;
	// created stopped so Read and Close only call its goroutine-safe methods.
	stall   *time.Timer
	stalled atomic.Bool

	mu    sync.Mutex
	since time.Time // start of the Read in progress, zero between reads
}

func newBypassResponseBody(body io.ReadCloser, cancel context.CancelFunc, timeout time.Duration, failed *error, upload *uploadProgress) *bypassResponseBody {
	b := &bypassResponseBody{ReadCloser: body, cancel: cancel, timeout: timeout, failed: failed, upload: upload}
	b.stall = time.AfterFunc(time.Hour, b.expire)
	b.stall.Stop()
	return b
}

func (b *bypassResponseBody) expire() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.since.IsZero() {
		return // the Read has ended meanwhile
	}
	if left := b.upload.left(b.since, b.timeout); left > 0 {
		b.stall.Reset(left)
		return
	}
	b.stalled.Store(true)
	b.cancel()
}

func (b *bypassResponseBody) setReading(since time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.since = since
	if since.IsZero() {
		b.stall.Stop()
	} else {
		b.stall.Reset(b.timeout)
	}
}

func (b *bypassResponseBody) Read(p []byte) (int, error) {
	if b.timeout > 0 {
		b.setReading(time.Now())
		defer b.setReading(time.Time{})
	}
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		if b.stalled.Load() {
			err = streamIdleLimit(b.timeout)
		}
		if b.failed != nil {
			*b.failed = err
		}
	}
	return n, err
}

func (b *bypassResponseBody) Close() error {
	b.stall.Stop()
	defer b.cancel()
	return b.ReadCloser.Close()
}

type bypassUpgradeBody struct {
	io.ReadWriteCloser
	cancel context.CancelFunc
}

func (b *bypassUpgradeBody) Close() error {
	defer b.cancel()
	return b.ReadWriteCloser.Close()
}

func (s *Server) serveBypass(w http.ResponseWriter, r *http.Request, host string) bool {
	route, ok := s.bypasses[host]
	if !ok {
		return false
	}
	if !route.DisableRateLimit && !s.publicLimiter.allow(publicRateLimitKey(host, s.clientIP(r))) {
		s.writePublicRejection(w, r, http.StatusTooManyRequests, "rate limit exceeded", rejectionRateLimit)
		return true
	}
	upgrade := isBypassUpgrade(r)
	if !route.acquire(upgrade) {
		s.writePublicRejection(w, r, http.StatusServiceUnavailable, "local service overloaded", rejectionConcurrency)
		return true
	}
	defer route.release(upgrade)
	var bodyErr error
	ctx := context.WithValue(r.Context(), bypassBodyFailureKey{}, &bodyErr)
	defer func() { // also runs when ReverseProxy aborts the response itself
		if limit := limitHit(r, bodyErr); limit != nil {
			s.recordCutByLimit(r, limit)
		}
	}()
	route.proxy.ServeHTTP(w, r.WithContext(ctx))
	if bodyErr != nil {
		// ReverseProxy only aborts automatically when net/http's server
		// context key is present. HTTP/3 must also signal a truncated body
		// as a failed transfer after the upstream timeout releases the slot.
		panic(http.ErrAbortHandler)
	}
	return true
}

// bypassFailureClass groups proxy errors for log collapsing. Raw messages
// carry ephemeral ports, so keying on them would never repeat.
func bypassFailureClass(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "eof"
	default:
		return "other"
	}
}
