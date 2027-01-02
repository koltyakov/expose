package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/acme/autocert"

	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/netutil"
	"github.com/koltyakov/expose/internal/serviceapi"
	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/turnrelay"
	"github.com/koltyakov/expose/internal/waf"
)

// Run starts the HTTPS server, ACME challenge server, and background janitor.
// It blocks until ctx is cancelled or a fatal error occurs.
func (s *Server) Run(ctx context.Context) error {
	s.runtimeCtx.Store(ctx)
	defer s.siteStats.Range(func(key, _ any) bool {
		s.closeSitePresence(key.(string))
		return true
	})
	if err := s.cleanupPublishedSites(ctx); err != nil {
		return fmt.Errorf("initialize published sites: %w", err)
	}

	resetCount, err := s.store.ResetConnectedTunnels(ctx)
	if err != nil {
		return fmt.Errorf("reset connected tunnels: %w", err)
	}
	if resetCount > 0 {
		s.log.Info("reconciled stale connected tunnels", "count", resetCount)
	}

	disconnectCtx, disconnectCancel := context.WithCancel(context.Background())
	defer func() {
		disconnectCancel()
		s.disconnectWg.Wait()
	}()

	// Counted before it starts: a startup error may reach the Wait first.
	s.disconnectWg.Go(func() { s.runDisconnectWorker(disconnectCtx) })
	go s.runJanitor(ctx)
	go s.runDomainTouchWorker(ctx)
	// The visitor writer outlives the listeners: its deferred stop runs after
	// shutdown, so it flushes every visit recorded before the store closes.
	visitorCtx, visitorCancel := context.WithCancel(context.Background())
	visitorDone := make(chan struct{})
	go s.runSiteVisitorWriter(visitorCtx, visitorDone)
	defer func() {
		visitorCancel()
		<-visitorDone
	}()
	if s.cfg.WAFEnabled {
		go s.runWAFAuditWorker(ctx)
	}

	handler := s.httpHandler()

	var manager *autocert.Manager
	useDynamicACME := s.cfg.TLSMode != tlsModeWildcard
	if useDynamicACME {
		manager = &autocert.Manager{
			Cache:      autocert.DirCache(s.cfg.CertCacheDir),
			Prompt:     autocert.AcceptTOS,
			HostPolicy: s.authorizeACMEHost,
		}
	}

	staticCert, err := s.loadStaticCertificate(s.cfg.TLSMode)
	if err != nil {
		return err
	}
	s.wildcardTLSOn = false
	if staticCert != nil {
		base := normalizeHost(s.cfg.BaseDomain)
		s.wildcardTLSOn = staticCert.supportsHost("probe." + base)
	}

	var tlsConfig *tls.Config
	if manager != nil {
		tlsConfig = manager.TLSConfig()
	} else {
		tlsConfig = &tls.Config{}
	}
	tlsConfig.MinVersion = tls.VersionTLS12
	tlsConfig.GetCertificate = s.selectCertificate(manager, staticCert, s.cfg.TLSMode)
	if s.cfg.TURN.Enabled {
		relay, err := turnrelay.Start(s.cfg.TURN, tlsConfig, s.log)
		if err != nil {
			return fmt.Errorf("TURN relay: %w", err)
		}
		s.turn = relay
		defer func() {
			if err := relay.Close(); err != nil {
				s.log.Warn("close TURN relay", "err", err)
			}
		}()
	}

	httpsServer := &http.Server{
		Addr:              s.cfg.ListenHTTPS,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       durationOr(s.cfg.HTTPSReadTimeout, httpsReadTimeout),
		WriteTimeout:      durationOr(s.cfg.HTTPSWriteTimeout, httpsWriteTimeout),
		IdleTimeout:       durationOr(s.cfg.HTTPSIdleTimeout, httpsIdleTimeout),
		MaxHeaderBytes:    httpsMaxHeaderBytes,
		TLSConfig:         tlsConfig,
		ErrorLog:          log.New(newHTTPSErrorLogWriter(s.log, useDynamicACME), "", 0),
	}

	// A visitor that keeps sending after its response could otherwise hold the
	// shutdown until uploadDrainLimit, and use up its drain time.
	drainCtx, stopDrains := context.WithCancel(context.Background())
	defer stopDrains()
	s.stopUploadDrains = drainCtx.Done()
	httpsServer.RegisterOnShutdown(stopDrains)

	h3TLSConfig := http3.ConfigureTLSConfig(tlsConfig.Clone())
	h3TLSConfig.MinVersion = tls.VersionTLS13
	_ = os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
	h3Server := &http3.Server{
		Addr:           s.cfg.ListenHTTPS,
		Handler:        handler,
		TLSConfig:      h3TLSConfig,
		QUICConfig:     netutil.TunnelQUICConfig(0),
		IdleTimeout:    durationOr(s.cfg.HTTPSIdleTimeout, httpsIdleTimeout),
		MaxHeaderBytes: httpsMaxHeaderBytes,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, http3ConnContextKey{}, c)
		},
	}

	errChSize := 1
	if useDynamicACME {
		errChSize = 2
	}
	errChSize++
	errCh := make(chan error, errChSize)

	var challengeServer *http.Server
	if useDynamicACME {
		challengeServer = &http.Server{
			Addr:              s.cfg.ListenHTTP,
			Handler:           manager.HTTPHandler(http.NotFoundHandler()),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       httpIdleTimeout,
			MaxHeaderBytes:    httpsMaxHeaderBytes,
		}
		go func() {
			s.log.Info("starting ACME challenge server", "addr", s.cfg.ListenHTTP)
			if err := challengeServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("challenge server: %w", err)
			}
		}()
	} else {
		s.log.Info("TLS mode wildcard: dynamic ACME disabled", "hint", "set EXPOSE_TLS_MODE=auto to allow dynamic per-host fallback")
	}

	go func() {
		s.log.Info("starting HTTPS server", "addr", s.cfg.ListenHTTPS)
		if err := httpsServer.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("https server: %w", err)
		}
	}()
	go func() {
		s.log.Info("starting HTTP/3 server", "addr", s.cfg.ListenHTTPS)
		if err := h3Server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http3 server: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		return s.gracefulShutdown(httpsServer, challengeServer, h3Server)
	case err := <-errCh:
		s.hub.stopAdmission()
		s.forceCloseAllSessions("fatal error")
		_ = shutdownServer(httpsServer, durationOr(s.cfg.ShutdownDrainTime, 5*time.Second))
		_ = h3Server.Close()
		if challengeServer != nil {
			_ = shutdownServer(challengeServer, durationOr(s.cfg.ShutdownDrainTime, 5*time.Second))
		}
		waitGroupWait(&s.hub.wg, durationOr(s.cfg.ShutdownWaitTime, 15*time.Second))
		return err
	}
}

func (s *Server) authorizeACMEHost(ctx context.Context, host string) error {
	host = normalizeHost(host)
	if host == normalizeHost(s.cfg.BaseDomain) {
		return nil
	}
	if s.cfg.TURN.Enabled && s.cfg.TURN.ListenTLS != "" && host == normalizeHost(s.cfg.TURN.Host) {
		return nil
	}
	if _, ok := s.bypasses[host]; ok {
		if !s.allowACMEIssuance(host) {
			return errors.New("certificate issuance rate limit exceeded")
		}
		return nil
	}
	// autocert consults HostPolicy on every handshake, before its own cache.
	// siteHosts is the in-memory index of published hosts, so only those
	// reach the (cached) site lookup; tunnel and scanner SNIs skip it.
	if _, published := s.siteHosts.Load(host); published {
		if _, err := s.lookupPublishedSiteShared(ctx, host); err == nil {
			if !s.allowACMEIssuance(host) {
				return errors.New("certificate issuance rate limit exceeded")
			}
			return nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return errors.New("failed to authorize host")
		}
	}
	snap, err := s.resolvePublicRoute(ctx, host)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("host not allowed")
		}
		return errors.New("failed to authorize host")
	}
	if snap.route.Domain.Status != domain.DomainStatusActive {
		return errors.New("host not allowed")
	}
	if snap.session == nil {
		return errors.New("host not allowed")
	}
	if !s.allowACMEIssuance(host) {
		s.log.Warn("ACME issuance rate limit exceeded; refusing new certificate request", "host", host)
		return errors.New("certificate issuance rate limit exceeded")
	}
	return nil
}

// allowACMEIssuance gates first-time certificate issuance so one API key
// registering many junk subdomains cannot burn the base domain's ACME weekly
// quota. Hosts with an already-cached certificate bypass the limiter:
// autocert consults HostPolicy on every handshake (before its own cache), so
// counting those would break existing tunnels and drain the budget on normal
// traffic.
func (s *Server) allowACMEIssuance(host string) bool {
	if s.acmeIssueLimiter == nil {
		return true
	}
	if s.hasCachedACMECert(host) {
		return true // a leftover admission expires through cleanupACMEIssueAdmissions
	}
	now := time.Now()
	s.acmeIssueMu.Lock()
	defer s.acmeIssueMu.Unlock()
	if s.acmeIssueHosts == nil {
		s.acmeIssueHosts = make(map[string]time.Time)
	}
	if expiresAt, ok := s.acmeIssueHosts[host]; ok && now.Before(expiresAt) {
		return true
	}
	if !s.acmeIssueLimiter.allow("acme-issuance") {
		return false
	}
	s.acmeIssueHosts[host] = now.Add(acmeIssueAdmissionTTL)
	return true
}

func (s *Server) cleanupACMEIssueAdmissions() {
	now := time.Now()
	s.acmeIssueMu.Lock()
	for host, expiresAt := range s.acmeIssueHosts {
		if !now.Before(expiresAt) {
			delete(s.acmeIssueHosts, host)
		}
	}
	s.acmeIssueMu.Unlock()
	s.acmeCertSeen.Range(func(host, until any) bool {
		if now.UnixNano() >= until.(int64) {
			s.acmeCertSeen.Delete(host)
		}
		return true
	})
}

// acmeCertSeenTTL bounds how long a found certificate file is remembered.
// autocert asks HostPolicy on every TLS handshake, so without this each
// handshake in dynamic TLS mode stats the cache directory.
const acmeCertSeenTTL = 5 * time.Minute

func (s *Server) hasCachedACMECert(host string) bool {
	dir := strings.TrimSpace(s.cfg.CertCacheDir)
	if dir == "" || host == "" {
		return false
	}
	now := time.Now().UnixNano()
	if until, ok := s.acmeCertSeen.Load(host); ok && now < until.(int64) {
		return true
	}
	for _, name := range []string{host, host + "+rsa"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			s.acmeCertSeen.Store(host, now+int64(acmeCertSeenTTL))
			return true
		}
	}
	return false
}

// forgetACMECert drops a remembered certificate after its files are removed.
func (s *Server) forgetACMECert(host string) {
	s.acmeCertSeen.Delete(host)
}

func requestReadDeadlineMiddleware(next http.Handler, timeout time.Duration) http.Handler {
	if timeout <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hasRequestBody(r) {
			next.ServeHTTP(w, r)
			return
		}
		controller := http.NewResponseController(w)
		if err := controller.SetReadDeadline(time.Now().Add(timeout)); err == nil {
			defer func() {
				deadline := time.Time{}
				if r.ProtoMajor == 1 && hasRequestBody(r) && !serviceapi.IsServicePath(r.URL.Path) {
					// Small responses flush after ServeHTTP returns. net/http may
					// drain the original body during that flush or final Close.
					deadline = time.Now().Add(timeout)
				}
				_ = controller.SetReadDeadline(deadline)
			}()
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) httpHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(serviceapi.Version, s.handleVersion)
	mux.HandleFunc(serviceapi.Exposures, s.handleExposures)
	mux.HandleFunc(serviceapi.TURNCredentials, s.handleTURNCredentials)
	mux.HandleFunc(serviceapi.Sites, s.handleSites)
	mux.HandleFunc(serviceapi.Sites+"/", s.handleSites)
	mux.HandleFunc(serviceapi.Register, s.handleRegister)
	mux.HandleFunc(serviceapi.Connect, s.handleConnect)
	mux.HandleFunc(serviceapi.ConnectH3, s.handleConnectH3)
	mux.HandleFunc(serviceapi.ConnectH3Stream, s.handleConnectH3Stream)
	mux.HandleFunc(serviceapi.Health, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/", s.handlePublic)

	var handler http.Handler = mux
	if s.cfg.WAFEnabled {
		protected := waf.NewMiddleware(waf.Config{
			Enabled:              true,
			AuditOnly:            s.cfg.WAFAuditOnly,
			BodyInspectLimit:     s.cfg.WAFBodyInspectLimit,
			MaxURILength:         s.cfg.WAFMaxURILength,
			MaxHeaderCount:       s.cfg.WAFMaxHeaderCount,
			MaxHeaderBytes:       s.cfg.WAFMaxHeaderBytes,
			ShouldInspectBody:    s.shouldInspectWAFBody,
			ShouldIgnorePathRule: s.shouldIgnoreWAFPathRule,
			ClientAddr:           s.clientIP,
			OnBlock:              s.recordWAFBlock,
		}, s.log)(handler)
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if route, ok := s.bypasses[normalizeHost(r.Host)]; ok && route.DisableWAF && !serviceapi.IsServicePath(r.URL.Path) {
				mux.ServeHTTP(w, r)
				return
			}
			protected.ServeHTTP(w, r)
		})
		s.log.Info("WAF enabled")
	}
	if s.cfg.PublicHTTP3 {
		handler = advertiseHTTP3(handler)
	}
	handler = s.durationLimitMiddleware(handler)
	handler = publicDeadlineMiddleware(handler, s.cfg.RequestTimeout, durationOr(s.cfg.HTTPSWriteTimeout, httpsWriteTimeout))
	return requestReadDeadlineMiddleware(handler, s.cfg.RequestTimeout)
}

// advertiseHTTP3 tells browsers on TCP that the same authority also serves
// HTTP/3, so later connections can skip the separate TCP and TLS round trips.
// WebSockets keep using TCP.
func advertiseHTTP3(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor < 3 {
			port := "443"
			if _, p, err := net.SplitHostPort(r.Host); err == nil && p != "" {
				port = p
			}
			w.Header().Set("Alt-Svc", `h3=":`+port+`"; ma=86400`)
		}
		next.ServeHTTP(w, r)
	})
}

func shouldInspectWAFBody(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	if serviceapi.IsServicePath(r.URL.Path) {
		return false
	}
	return true
}

// shouldInspectWAFBody also skips bodies for hosts this server is known not
// to serve, which handlePublic answers without reading the body: a cached
// route miss, or an IP-literal Host (tunnels and sites have DNS names).
// Hosts not yet resolved are still inspected; handlePublic's lookup then
// caches the answer for later requests. For inspected bodies the preview read
// gets one overall deadline instead of a fresh one per Read.
func (s *Server) shouldInspectWAFBody(r *http.Request) bool {
	if !shouldInspectWAFBody(r) {
		return false
	}
	if !s.mayServeHost(normalizeHost(r.Host)) {
		return false
	}
	if body, ok := r.Body.(*publicDeadlineBody); ok && s.cfg.WAFBodyInspectLimit > 0 {
		body.capDeadline(s.cfg.WAFBodyInspectLimit+1, time.Now().Add(body.timeout))
	}
	return true
}

// mayServeHost reports false only when in-memory state shows host is not
// served. It never touches the store.
func (s *Server) mayServeHost(host string) bool {
	if _, ok := s.bypasses[host]; ok {
		return true
	}
	if _, ok := s.siteHosts.Load(host); ok {
		return true
	}
	if _, ok := s.liveRoutes.lookupHost(host); ok {
		return true
	}
	if _, found, cached := s.routes.lookup(host); cached {
		return found
	}
	return net.ParseIP(host) == nil
}

// gracefulShutdown performs an orderly multi-phase shutdown:
//  1. Drain - stop accepting new connections (http.Server.Shutdown).
//  2. Signal - ask active tunnel sessions to reconnect elsewhere.
//  3. Close - terminate any sessions that didn't exit on their own.
//  4. Wait  - allow read loops to finish within a timeout.
func (s *Server) gracefulShutdown(httpsServer *http.Server, challengeServer *http.Server, h3Server *http3.Server) error {
	started := time.Now()
	defer func() { s.shutdownNanos.Store(time.Since(started).Nanoseconds()) }()
	drainTimeout := durationOr(s.cfg.ShutdownDrainTime, 5*time.Second)
	waitTimeout := durationOr(s.cfg.ShutdownWaitTime, 15*time.Second)
	s.hub.stopAdmission()
	s.closeBypasses()

	s.log.Info("shutdown: draining connections", "timeout", drainTimeout)
	drainErrCh := make(chan error, 1)
	go func() {
		drainErrCh <- s.drainServers(httpsServer, challengeServer, h3Server, drainTimeout)
	}()
	s.signalAllSessions("shutdown")

	s.log.Info("shutdown: waiting for tunnel sessions to finish", "timeout", waitTimeout)
	if !waitGroupWait(&s.hub.wg, waitTimeout) {
		s.log.Warn("shutdown: timed out waiting for tunnel sessions; forcing close", "timeout", waitTimeout)
		s.forceCloseAllSessions("shutdown timeout")
		if !waitGroupWait(&s.hub.wg, 2*time.Second) {
			s.log.Warn("shutdown: timed out waiting for forced tunnel session close")
		}
	}
	firstErr := <-drainErrCh
	if !waitGroupWait(&s.bypassWG, waitTimeout) {
		s.log.Warn("shutdown: timed out waiting for local service proxies", "timeout", waitTimeout)
	}
	// A request admitted before draining may have returned a connection to its
	// upstream idle pool after the first close pass.
	s.closeBypasses()
	s.log.Info("shutdown: complete")
	return firstErr
}

func (s *Server) drainServers(httpsServer *http.Server, challengeServer *http.Server, h3Server *http3.Server, timeout time.Duration) error {
	type shutdownTask struct {
		name string
		run  func() error
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tasks := make([]shutdownTask, 0, 3)
	if httpsServer != nil {
		tasks = append(tasks, shutdownTask{
			name: "https",
			run:  func() error { return shutdownServer(httpsServer, timeout) },
		})
	}
	if h3Server != nil {
		tasks = append(tasks, shutdownTask{
			name: "http3",
			run: func() error {
				err := h3Server.Shutdown(ctx)
				if errors.Is(err, http.ErrServerClosed) {
					return nil
				}
				if err != nil {
					return errors.Join(err, h3Server.Close())
				}
				return nil
			},
		})
	}
	if challengeServer != nil {
		tasks = append(tasks, shutdownTask{
			name: "challenge",
			run:  func() error { return shutdownServer(challengeServer, timeout) },
		})
	}

	errCh := make(chan error, len(tasks))
	var wg sync.WaitGroup
	for _, task := range tasks {
		wg.Add(1)
		go func(task shutdownTask) {
			defer wg.Done()
			if err := task.run(); err != nil {
				errCh <- fmt.Errorf("%s server shutdown: %w", task.name, err)
			}
		}(task)
	}
	wg.Wait()
	close(errCh)

	var firstErr error
	for err := range errCh {
		if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) signalAllSessions(reason string) {
	s.hub.mu.RLock()
	sessions := make([]*session, 0, len(s.hub.sessions))
	for _, sess := range s.hub.sessions {
		sessions = append(sessions, sess)
	}
	s.hub.mu.RUnlock()

	if len(sessions) > 0 && s.log != nil {
		s.log.Info("signaling active tunnel sessions", "count", len(sessions), "reason", reason)
	}

	var wg sync.WaitGroup
	for _, sess := range sessions {
		if sess == nil || sess.writer == nil {
			continue
		}
		wg.Add(1)
		go func(sess *session) {
			defer wg.Done()
			_ = sess.writeJSON(tunnelproto.Message{Kind: tunnelproto.KindClose})
		}(sess)
	}
	wg.Wait()
}

func (s *Server) forceCloseAllSessions(reason string) {
	s.hub.mu.RLock()
	sessions := make([]*session, 0, len(s.hub.sessions))
	for _, sess := range s.hub.sessions {
		sessions = append(sessions, sess)
	}
	s.hub.mu.RUnlock()

	if len(sessions) > 0 && s.log != nil {
		s.log.Info("closing active tunnel sessions", "count", len(sessions), "reason", reason)
	}
	for _, sess := range sessions {
		if sess != nil && sess.transport != nil {
			_ = sess.transport.Close()
		}
	}
}
