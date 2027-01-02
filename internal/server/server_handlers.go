package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/koltyakov/expose/internal/access"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/netutil"
	"github.com/koltyakov/expose/internal/serviceapi"
	"github.com/koltyakov/expose/internal/timerpool"
	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowPreAuthRequest(w, r) {
		return
	}
	keyID, ok := s.authenticate(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if !s.regLimiter.allow(keyID) {
		writeJSON(w, http.StatusTooManyRequests, domain.ErrorResponse{Error: "rate limit exceeded", ErrorCode: errCodeRateLimit})
		return
	}

	prepared, ok := s.parseAndValidateRegisterRequest(w, r)
	if !ok {
		return
	}
	if _, reserved := s.bypasses[prepared.request.Subdomain+"."+normalizeHost(s.cfg.BaseDomain)]; reserved {
		s.writeRegisterAllocateError(w, keyID, s.hostnameConflict(r.Context(), keyID, prepared.request.Subdomain+"."+normalizeHost(s.cfg.BaseDomain)))
		return
	}
	resumeTunnelID := r.Header.Get(domain.RegisterResumeTunnelHeader)
	if err := s.prepareRegisterPasswordHash(r.Context(), keyID, resumeTunnelID, &prepared); err != nil {
		http.Error(w, "failed to hash password", http.StatusInternalServerError)
		return
	}
	s.routeLifecycleMu.Lock()
	lifecycleLocked := true
	defer func() {
		if lifecycleLocked {
			s.routeLifecycleMu.Unlock()
		}
	}()

	domainRec, tunnelRec, resumed, err := s.tryResumeRegisterRoute(
		r.Context(),
		keyID,
		prepared,
		resumeTunnelID,
	)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !resumed {
		keyLimit, err := s.activeTunnels.limitFor(r.Context(), s.store, keyID)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if keyLimit >= 0 {
			reserved, err := s.store.ReservedTunnelCountByKey(r.Context(), keyID, time.Now())
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			if reserved >= keyLimit {
				writeJSON(w, http.StatusTooManyRequests, domain.ErrorResponse{Error: "active tunnel limit reached", ErrorCode: errCodeTunnelLimit})
				return
			}
		}

		domainRec, tunnelRec, err = s.allocateRegisterRoute(r.Context(), keyID, prepared)
		if err != nil {
			s.writeRegisterAllocateError(w, keyID, err)
			return
		}
	}
	if err = s.store.SetTunnelAccessCredentials(r.Context(), tunnelRec.ID, prepared.accessUser, prepared.accessMode, prepared.passwordHash); err != nil {
		http.Error(w, "failed to persist tunnel auth settings", http.StatusInternalServerError)
		return
	}
	tunnelRec.AccessUser = prepared.accessUser
	tunnelRec.AccessMode = prepared.accessMode
	tunnelRec.AccessPasswordHash = prepared.passwordHash
	s.delegatedAccess.removeTunnel(tunnelRec.ID)
	tunnelRec.WAFPathRules = nil
	if len(prepared.request.WAFIgnorePaths) > 0 {
		tunnelRec.WAFPathRules = &domain.WAFPathRules{IgnorePaths: append([]string(nil), prepared.request.WAFIgnorePaths...)}
	}
	if err = s.store.SetTunnelWAFPathRules(r.Context(), tunnelRec.ID, tunnelRec.WAFPathRules); err != nil {
		http.Error(w, "failed to persist tunnel WAF path rules", http.StatusInternalServerError)
		return
	}
	token, err := s.store.CreateConnectToken(r.Context(), tunnelRec.ID, s.cfg.ConnectTokenTTL)
	if err != nil {
		http.Error(w, "failed to create connect token", http.StatusInternalServerError)
		return
	}
	registeredRoute := domain.TunnelRoute{Domain: domainRec, Tunnel: tunnelRec}
	s.liveRoutes.setRegistrationConfig(tunnelRec.ID, prepared.accessUser, prepared.accessMode, prepared.passwordHash, tunnelRec.WAFPathRules)
	s.publishRegisteredRoute(registeredRoute)
	s.routeLifecycleMu.Unlock()
	lifecycleLocked = false

	publicURL, wsURL, h3URL := s.registerURLs(r.Host, domainRec.Hostname, token)
	capabilities := []string{"ws_v1", "h3_compat", "h3_multistream_v2", "h3_multistream", domain.CapabilityWAFIgnorePaths, domain.CapabilityConnectTokenHeader}

	resp := domain.RegisterResponse{
		TunnelID:      tunnelRec.ID,
		PublicURL:     publicURL,
		WSURL:         wsURL,
		H3URL:         h3URL,
		Capabilities:  capabilities,
		ServerTLSMode: s.serverTLSMode(),
		ServerVersion: s.version,
		WAFEnabled:    s.cfg.WAFEnabled,
	}
	writeJSON(w, http.StatusOK, resp)
	s.notifyNewerClient(prepared.request.ClientVersion)
}

func (s *Server) allowPreAuthRequest(w http.ResponseWriter, r *http.Request) bool {
	if s.authLimiter == nil || s.authLimiter.allow(rateLimitClientKey(s.clientIP(r))) {
		return true
	}
	w.Header().Set("Retry-After", "1")
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
	return false
}

// writeRegisterAllocateError reports allocation failures. Hostname conflicts
// carry a client-safe domain error; anything else (e.g. store/SQL failures)
// is logged in detail but answered with a generic message.
func (s *Server) writeRegisterAllocateError(w http.ResponseWriter, keyID string, err error) {
	if isHostnameInUseError(err) {
		writeJSON(w, http.StatusConflict, domain.ErrorResponse{Error: err.Error(), ErrorCode: errCodeHostnameInUse})
		return
	}
	if s.log != nil {
		s.log.Error("failed to allocate tunnel route", "key_id", keyID, "err", err)
	}
	http.Error(w, "failed to allocate tunnel route", http.StatusConflict)
}

func (s *Server) handlePublic(w http.ResponseWriter, r *http.Request) {
	if serviceapi.IsServicePath(r.URL.Path) {
		http.NotFound(w, r)
		return
	}

	host := normalizeHost(r.Host)
	if s.serveBypass(w, r, host) || s.rejectSlowBody(w, r) {
		return
	}
	if !s.allowPublicRouteLookup(host, r) {
		s.writePublicRejection(w, r, http.StatusTooManyRequests, "rate limit exceeded", rejectionLookupRateLimit)
		return
	}
	if s.servePublishedSite(w, r, host) {
		return
	}
	snap, err := s.resolvePublicRoute(r.Context(), host)
	if err != nil {
		status, msg := publicRouteLookupErrorStatus(err)
		if status == http.StatusNotFound {
			s.abortMisdirectedUnknownHost(r, host)
		}
		http.Error(w, msg, status)
		return
	}

	route := snap.route
	sess, status, msg, ok := s.resolvePublicSession(snap)
	if !ok {
		if status == http.StatusNotFound {
			s.abortMisdirectedUnknownHost(r, host)
		}
		http.Error(w, msg, status)
		return
	}

	if !s.allowPublicRequest(route, r) {
		s.writePublicRejection(w, r, http.StatusTooManyRequests, "rate limit exceeded", rejectionRateLimit)
		return
	}
	if publicAccessMode(route) == access.ModeUpstreamBasic {
		r = r.WithContext(context.WithValue(r.Context(), delegatedConnectionKey{}, sess))
	}

	if !s.authorizePublicRequest(w, r, route) {
		return
	}
	r, done, ok := s.limitPublicRequest(w, r)
	if !ok {
		return
	}
	defer done()

	if websocket.IsWebSocketUpgrade(r) {
		if sess.hasH3MultiStream() {
			s.handlePublicWebSocketH3MultiStream(w, r, route, sess)
			return
		}
		s.handlePublicWebSocket(w, r, route, sess)
		return
	}

	if sess.hasH3MultiStream() {
		s.proxyPublicHTTPH3MultiStream(w, r, route, sess)
		return
	}
	s.proxyPublicHTTP(w, r, route, sess)
}

func (s *Server) handlePublicWebSocket(w http.ResponseWriter, r *http.Request, route domain.TunnelRoute, sess *session) {
	if publicAccessProtected(route) && !publicWebSocketOriginAllowed(r) {
		http.Error(w, "websocket origin not allowed", http.StatusForbidden)
		return
	}
	if !sess.tryAcquireWebSocket(maxPendingPerSessionFor(s.cfg)) {
		s.writePublicRejection(w, r, http.StatusServiceUnavailable, "tunnel overloaded", rejectionConcurrency)
		return
	}
	defer sess.releaseWebSocket()

	streamID := s.nextWSStreamID()
	stream := tunneltransport.NewWSQueue(64, &sess.queuedWebSockets, &s.queuedWebSockets)
	sess.wsPendingStore(streamID, stream)
	var peerClose *tunnelproto.WSClose
	defer func() {
		sess.closePendingWS(streamID, nil)
		// A rejection can precede the open ack. This handler owns reliable
		// close delivery in that case too, without tying up the shared reader.
		<-stream.Done() // a concurrent remover may still be publishing its reason
		if rejection := stream.Rejection(streamID); rejection != nil {
			peerClose = rejection
		}
		if peerClose != nil {
			_ = sess.writeJSON(tunnelproto.Message{Kind: tunnelproto.KindWSClose, WSClose: peerClose})
		}
	}()

	headers := tunnelproto.ShallowCloneHeaders(r.Header)
	netutil.RemoveHopByHopHeadersPreserveUpgrade(headers)
	preparePublicAccessHeaders(headers, r, route)
	injectForwardedProxyHeaders(headers, r)
	injectForwardedFor(headers, s.clientIP(r))
	openMsg := tunnelproto.Message{
		Kind: tunnelproto.KindWSOpen,
		WSOpen: &tunnelproto.WSOpen{
			ID:      streamID,
			Method:  r.Method,
			Path:    r.URL.Path,
			RawPath: r.URL.RawPath,
			Query:   r.URL.RawQuery,
			Headers: headers,
		},
	}
	if err := sess.writeJSON(openMsg); err != nil {
		http.Error(w, "tunnel write failed", http.StatusBadGateway)
		return
	}

	timer := timerpool.Acquire(s.cfg.RequestTimeout)
	timerReleased := false
	stopTimer := func() {
		if timerReleased {
			return
		}
		timerReleased = true
		timerpool.Release(timer)
	}
	defer stopTimer()

	ack, status, msg := s.waitForPublicWSOpenAck(r, timer, stream)
	if ack == nil {
		if limit := limitHit(r); limit != nil {
			s.rejectByLimit(w, r, limit)
		} else if msg != "" {
			http.Error(w, msg, status)
		}
		return
	}
	stopTimer()

	if !ack.OK {
		status, message := publicWSOpenFailure(ack)
		if s.handleDelegatedAccessResponse(w, r, route, status, nil) {
			return
		}
		http.Error(w, message, status)
		return
	}

	checkOrigin := func(*http.Request) bool { return true }
	if publicAccessProtected(route) {
		checkOrigin = publicWebSocketOriginAllowed
	}
	upgrader := websocket.Upgrader{CheckOrigin: checkOrigin}
	if p := strings.TrimSpace(ack.Subprotocol); p != "" {
		upgrader.Subprotocols = []string{p}
	}
	publicConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		peerClose = &tunnelproto.WSClose{ID: streamID, Code: websocket.CloseGoingAway, Text: "public upgrade failed"}
		return
	}
	peerClose = &tunnelproto.WSClose{ID: streamID, Code: websocket.CloseNormalClosure}
	defer func() { _ = publicConn.Close() }()

	s.queueDomainTouch(route.Domain.ID)

	readDone := make(chan *tunnelproto.WSClose, 1)
	writeDone := make(chan struct{})
	relayStop := make(chan struct{})
	defer close(relayStop)

	if !s.hub.startRelays(
		publicWSReadRelay(streamID, sess, publicConn, readDone),
		publicWSWriteRelay(r, publicConn, stream, relayStop, writeDone),
	) {
		peerClose = wsShutdownClose(publicConn, streamID)
		return
	}

	select {
	case <-r.Context().Done():
		if limit := limitHit(r); limit != nil {
			s.recordCutByLimit(r, limit)
			peerClose = limit.wsClose(streamID)
			closeWSByLimit(publicConn, peerClose, readDone)
		}
	case reason := <-readDone:
		if reason != nil {
			peerClose = reason
		}
	case <-writeDone:
	case <-stream.Done():
	}
	stream.WriteTerminalClose(publicConn)
}
