package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/koltyakov/expose/internal/auth"
	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/streamflow"
	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
	"github.com/koltyakov/expose/internal/waf"
)

type http3ConnContextKey struct{}

type sessionActivateOptions struct {
	transportName string
	h3Pool        *h3StreamPool
	h3AuthToken   string
	h3StreamV2    bool
	uploadWindow  int64
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if !s.allowPreAuthRequest(w, r) {
		return
	}
	tunnelID, ok := s.consumeConnectToken(w, r)
	if !ok {
		return
	}
	s.routeLifecycleMu.Lock()
	defer s.routeLifecycleMu.Unlock()
	snap, err := s.ensureLiveRouteForTunnel(r.Context(), tunnelID)
	if err != nil {
		http.Error(w, "invalid tunnel", http.StatusUnauthorized)
		return
	}
	keepLiveRoute := snap.session != nil
	defer func() {
		if !keepLiveRoute {
			s.liveRoutes.deleteHostIfDomain(snap.route.Domain.Hostname, snap.route.Domain.ID)
		}
	}()
	if _, reserved := s.bypasses[normalizeHost(snap.route.Domain.Hostname)]; reserved {
		s.writeRegisterAllocateError(w, snap.route.Domain.APIKeyID, s.hostnameConflict(r.Context(), snap.route.Domain.APIKeyID, snap.route.Domain.Hostname))
		return
	}

	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		s.log.Error("websocket upgrade failed", "err", err)
		return
	}
	transport := tunneltransport.NewWebSocketTransport(conn)

	limit, err := s.activeTunnels.limitFor(r.Context(), s.store, snap.route.Domain.APIKeyID)
	if err != nil {
		_ = conn.Close()
		s.log.Error("failed to resolve tunnel limit", "tunnel_id", tunnelID, "err", err)
		return
	}
	if !s.activeTunnels.canConnect(snap.route.Domain.APIKeyID, tunnelID, limit) {
		_ = conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, domain.ErrTunnelLimitReached.Error()),
			time.Now().Add(5*time.Second),
		)
		_ = conn.Close()
		s.log.Warn("refused tunnel connect: active tunnel limit reached", "tunnel_id", tunnelID)
		return
	}
	if err := s.store.TrySetTunnelConnected(r.Context(), tunnelID); err != nil {
		if errors.Is(err, domain.ErrTunnelLimitReached) {
			_ = conn.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.ClosePolicyViolation, domain.ErrTunnelLimitReached.Error()),
				time.Now().Add(5*time.Second),
			)
			_ = conn.Close()
			s.log.Warn("refused tunnel connect: active tunnel limit reached", "tunnel_id", tunnelID)
			return
		}
		if errors.Is(err, domain.ErrAPIKeyRevoked) {
			_ = conn.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.ClosePolicyViolation, domain.ErrAPIKeyRevoked.Error()),
				time.Now().Add(5*time.Second),
			)
			_ = conn.Close()
			s.log.Warn("refused tunnel connect: api key revoked", "tunnel_id", tunnelID)
			return
		}
		_ = conn.Close()
		s.log.Error("failed to mark tunnel connected", "tunnel_id", tunnelID, "err", err)
		return
	}
	s.activeTunnels.markConnected(snap.route.Domain.APIKeyID, tunnelID)
	writer := tunneltransport.NewWebSocketWritePump(conn, wsWriteTimeout, wsWriteControlQueueSize, wsWriteDataQueueSize)
	if s.activateSession(tunnelID, conn, transport, writer, sessionActivateOptions{uploadWindow: offeredUploadWindow(r)}) {
		keepLiveRoute = true
	}
}

func (s *Server) handleConnectH3(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowPreAuthRequest(w, r) {
		return
	}
	tunnelID, ok := s.consumeConnectToken(w, r)
	if !ok {
		return
	}
	s.routeLifecycleMu.Lock()
	defer s.routeLifecycleMu.Unlock()
	snap, err := s.ensureLiveRouteForTunnel(r.Context(), tunnelID)
	if err != nil {
		http.Error(w, "invalid tunnel", http.StatusUnauthorized)
		return
	}
	keepLiveRoute := snap.session != nil
	defer func() {
		if !keepLiveRoute {
			s.liveRoutes.deleteHostIfDomain(snap.route.Domain.Hostname, snap.route.Domain.ID)
		}
	}()
	if _, reserved := s.bypasses[normalizeHost(snap.route.Domain.Hostname)]; reserved {
		s.writeRegisterAllocateError(w, snap.route.Domain.APIKeyID, s.hostnameConflict(r.Context(), snap.route.Domain.APIKeyID, snap.route.Domain.Hostname))
		return
	}
	httpStreamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "http3 stream takeover unavailable", http.StatusInternalServerError)
		return
	}
	limit, err := s.activeTunnels.limitFor(r.Context(), s.store, snap.route.Domain.APIKeyID)
	if err != nil {
		s.log.Error("failed to resolve tunnel limit", "tunnel_id", tunnelID, "err", err)
		http.Error(w, "failed to resolve tunnel limit", http.StatusInternalServerError)
		return
	}
	if !s.activeTunnels.canConnect(snap.route.Domain.APIKeyID, tunnelID, limit) {
		http.Error(w, domain.ErrTunnelLimitReached.Error(), http.StatusTooManyRequests)
		s.log.Warn("refused http3 tunnel connect: active tunnel limit reached", "tunnel_id", tunnelID)
		return
	}

	opts, err := prepareH3SessionOptions(strings.TrimSpace(r.Header.Get("X-Expose-H3-Mode")))
	if err != nil {
		http.Error(w, "failed to establish h3 session", http.StatusInternalServerError)
		return
	}
	if opts.h3AuthToken != "" {
		w.Header().Set(h3SessionHeader, opts.h3AuthToken)
	}

	if err := s.store.TrySetTunnelConnected(r.Context(), tunnelID); err != nil {
		if errors.Is(err, domain.ErrTunnelLimitReached) {
			http.Error(w, domain.ErrTunnelLimitReached.Error(), http.StatusTooManyRequests)
			s.log.Warn("refused http3 tunnel connect: active tunnel limit reached", "tunnel_id", tunnelID)
			return
		}
		if errors.Is(err, domain.ErrAPIKeyRevoked) {
			http.Error(w, domain.ErrAPIKeyRevoked.Error(), http.StatusUnauthorized)
			s.log.Warn("refused http3 tunnel connect: api key revoked", "tunnel_id", tunnelID)
			return
		}
		s.log.Error("failed to mark tunnel connected", "tunnel_id", tunnelID, "err", err)
		http.Error(w, "failed to mark tunnel connected", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	// HTTPStream no longer sends the response header; flush it first so the
	// stream is writable and a failed send aborts the takeover.
	if err := http.NewResponseController(w).Flush(); err != nil {
		s.log.Error("http3 stream takeover failed", "tunnel_id", tunnelID, "err", err)
		if snap.session == nil {
			s.markTunnelDisconnectedNowLocked(s.serverContext(), tunnelID)
		}
		return
	}
	stream := httpStreamer.HTTPStream()
	s.activeTunnels.markConnected(snap.route.Domain.APIKeyID, tunnelID)
	var conn *quic.Conn
	if v := r.Context().Value(http3ConnContextKey{}); v != nil {
		if qc, ok := v.(*quic.Conn); ok {
			conn = qc
		}
	}
	closeFn := abortH3ControlStream(stream, conn)
	transport := tunneltransport.NewStreamTransport("quic", stream, closeFn)
	var writer *tunneltransport.WritePump
	if opts.h3StreamV2 {
		transport = tunneltransport.NewStreamTransportV2("quic", stream, closeFn)
		writer = tunneltransport.NewStreamWritePumpV2(stream, wsWriteTimeout, wsWriteControlQueueSize, wsWriteDataQueueSize, func() { _ = closeFn() })
	} else {
		writer = tunneltransport.NewStreamWritePump(stream, wsWriteTimeout, wsWriteControlQueueSize, wsWriteDataQueueSize, func() { _ = closeFn() })
	}
	if !opts.h3StreamV2 {
		opts.transportName = "quic"
	}
	opts.uploadWindow = offeredUploadWindow(r)
	if s.activateSession(tunnelID, nil, transport, writer, opts) {
		keepLiveRoute = true
	}
}

// abortH3ControlStream returns the close function for a taken-over control
// stream. The transport, its WritePump and session teardown may all call it,
// possibly while the pump is inside Write. It therefore resets both stream
// directions instead of calling Close: Close sends a graceful FIN and reads
// write state that a concurrent Write mutates. The first call does the work;
// later calls wait for it and return its result. conn may be nil.
func abortH3ControlStream(stream *http3.Stream, conn *quic.Conn) func() error {
	var (
		once sync.Once
		err  error
	)
	return func() error {
		once.Do(func() {
			stream.CancelRead(0)
			stream.CancelWrite(0)
			if conn != nil {
				err = conn.CloseWithError(0, "")
			}
		})
		return err
	}
}

func prepareH3SessionOptions(mode string) (sessionActivateOptions, error) {
	wantMultiStream := strings.EqualFold(strings.TrimSpace(mode), "multistream")
	wantMultiStreamV2 := strings.EqualFold(strings.TrimSpace(mode), "multistream-v2")
	if !wantMultiStream && !wantMultiStreamV2 {
		return sessionActivateOptions{}, nil
	}

	sessionToken, err := h3SessionTokenGenerator()
	if err != nil {
		return sessionActivateOptions{}, err
	}

	opts := sessionActivateOptions{
		h3Pool:      newH3StreamPool(h3WorkerQueueDepth),
		h3AuthToken: sessionToken,
	}
	if wantMultiStreamV2 {
		opts.transportName = "quic_v2"
		opts.h3StreamV2 = true
	}
	return opts, nil
}

func (s *Server) handleConnectH3Stream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sessionToken := strings.TrimSpace(r.Header.Get(h3SessionHeader))
	sess := s.lookupSessionByH3Token(sessionToken)
	if sess == nil || sess.closing.Load() || !sess.hasH3MultiStream() {
		http.Error(w, "invalid h3 session", http.StatusUnauthorized)
		return
	}

	httpStreamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "http3 stream takeover unavailable", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		s.log.Error("http3 worker stream takeover failed", "tunnel_id", sess.tunnelID, "err", err)
		return
	}
	stream := httpStreamer.HTTPStream()
	if !sess.addH3Worker(stream) {
		closeH3Stream(stream)
		return
	}
}

// offeredUploadWindow reads the flow control a connecting client offers for
// uploads. Windows too small to make progress count as none.
func offeredUploadWindow(r *http.Request) int64 {
	window, err := strconv.ParseInt(r.Header.Get(domain.UploadWindowHeader), 10, 64)
	if err != nil || window < streamflow.MinShare {
		return 0
	}
	return window
}

func (s *Server) consumeConnectToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	token := connectTokenFromRequest(r)
	if token == "" {
		http.Error(w, "missing token", http.StatusBadRequest)
		return "", false
	}
	tunnelID, err := s.store.ConsumeConnectToken(r.Context(), token)
	if err != nil {
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return "", false
	}
	return tunnelID, true
}

// connectTokenFromRequest prefers the Authorization header so tokens stay out
// of URLs (and proxy access logs); the query parameter remains as a legacy
// fallback for older clients.
func connectTokenFromRequest(r *http.Request) string {
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); authz != "" {
		if scheme, value, ok := strings.Cut(authz, " "); ok && strings.EqualFold(scheme, "Bearer") {
			if token := strings.TrimSpace(value); token != "" {
				return token
			}
		}
	}
	return strings.TrimSpace(r.URL.Query().Get("token"))
}

// activateSession publishes a connected tunnel and starts reading from it. It
// returns false if shutdown began: the tunnel is then closed, and no longer
// recorded as connected unless an earlier session of it still runs. Callers
// hold routeLifecycleMu.
func (s *Server) activateSession(
	tunnelID string,
	conn *websocket.Conn,
	transport tunneltransport.Transport,
	writer *tunneltransport.WritePump,
	opts sessionActivateOptions,
) bool {
	transportName := tunneltransport.NameOf(transport)
	if strings.TrimSpace(opts.transportName) != "" {
		transportName = strings.TrimSpace(opts.transportName)
	}
	sess := &session{
		tunnelID:        tunnelID,
		conn:            conn,
		transport:       transport,
		writer:          writer,
		transportName:   transportName,
		h3StreamV2:      opts.h3StreamV2,
		h3StreamPool:    opts.h3Pool,
		h3AuthToken:     strings.TrimSpace(opts.h3AuthToken),
		uploadWindow:    opts.uploadWindow,
		pending:         make(map[string]*pendingRequest),
		wsPending:       make(map[string]*wsStream),
		queuedResponses: byteBudget{limit: queuedResponseLimit(s.cfg.MaxQueuedResponseBytesPerTunnel, config.DefaultMaxQueuedResponseBytesPerTunnel)},
	}
	if sess.h3AuthToken != "" {
		s.registerH3SessionToken(sess.h3AuthToken, sess)
	}
	sess.transport.SetReadLimit(webSocketReadLimitFor(s.cfg))
	sess.touch(time.Now())
	prev, ok := s.replaceSession(tunnelID, sess)
	if !ok {
		s.refuseSession(sess, prev != nil)
		return false
	}
	s.connectionsTotal.Add(1)
	s.attachPublishedSession(tunnelID, sess)
	if prev != nil && prev != sess {
		s.log.Warn("replacing existing tunnel session", "tunnel_id", tunnelID, "transport", prev.transportName)
		if prev.h3AuthToken != "" {
			s.unregisterH3SessionToken(prev.h3AuthToken, prev)
		}
		prev.closeH3StreamPool()
		if prev.transport != nil {
			_ = prev.transport.Close()
		}
	}
	s.log.Info("tunnel connected", "tunnel_id", tunnelID, "transport", sess.transportName)

	go func() {
		defer s.hub.wg.Done() // counted by replaceSession
		s.readLoop(sess)
	}()
	return true
}

// refuseSession closes a tunnel that connected after shutdown began, which
// would never be told to leave.
func (s *Server) refuseSession(sess *session, hasCurrent bool) {
	if sess.h3AuthToken != "" {
		s.unregisterH3SessionToken(sess.h3AuthToken, sess)
	}
	sess.closeH3StreamPool()
	_ = sess.transport.Close()
	sess.writer.Close()
	if !hasCurrent {
		// The server context may already be done.
		s.markTunnelDisconnectedNowLocked(context.Background(), sess.tunnelID)
	}
	s.log.Info("refused tunnel connect: server is shutting down", "tunnel_id", sess.tunnelID, "transport", sess.transportName)
}

func (s *Server) readLoop(sess *session) {
	defer func() {
		if sess.transport != nil {
			_ = sess.transport.Close()
		} else if sess.conn != nil {
			_ = sess.conn.Close()
		}
		if sess.writer != nil {
			sess.writer.Close()
		}
		if sess.h3AuthToken != "" {
			s.unregisterH3SessionToken(sess.h3AuthToken, sess)
		}
		sess.closeH3StreamPool()
		sess.closePending()
		s.closeResponseWindow(sess)
		sess.closeWSPending()
		s.routeLifecycleMu.Lock()
		removedCurrent := s.removeSessionIfCurrent(sess)
		if removedCurrent {
			s.clearPublishedSession(sess.tunnelID, sess)
			s.activeTunnels.markDisconnected(sess.tunnelID)
		}
		s.routeLifecycleMu.Unlock()
		if removedCurrent {
			s.queueTunnelDisconnect(sess.tunnelID)
			s.log.Info("tunnel disconnected", "tunnel_id", sess.tunnelID, "transport", sess.transportName)
		} else {
			s.log.Debug("stale tunnel session closed", "tunnel_id", sess.tunnelID)
		}
	}()

	for {
		var msg tunnelproto.Message
		if err := sess.transport.ReadMessage(&msg); err != nil {
			if sess.transportName == "ws" {
				if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseNormalClosure, websocket.CloseAbnormalClosure) {
					s.log.Warn("tunnel read error", "tunnel_id", sess.tunnelID, "transport", sess.transportName, "err", err)
					return
				}
				if websocket.IsCloseError(err, websocket.CloseGoingAway, websocket.CloseNormalClosure, websocket.CloseAbnormalClosure) {
					// A client exiting or dropping its connection is routine;
					// "tunnel disconnected" already records it.
					s.log.Debug("tunnel connection closed", "tunnel_id", sess.tunnelID, "err", err)
					return
				}
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
				s.log.Warn("tunnel read error", "tunnel_id", sess.tunnelID, "err", err)
			}
			return
		}
		sess.touch(time.Now())

		switch msg.Kind {
		case tunnelproto.KindResponse:
			if msg.Response == nil {
				continue
			}
			if msg.Response.Streamed {
				if pending, ok := sess.pendingLoad(msg.Response.ID); ok {
					pending.deliverHeader(msg.Response)
				}
			} else {
				if pending, ok := sess.pendingLoadAndDelete(msg.Response.ID); ok {
					sess.releasePending()
					pending.deliverHeader(msg.Response)
					pending.finish()
					sess.uploads.Unpace(msg.Response.ID)
				}
			}
		case tunnelproto.KindRespBody:
			if msg.BodyChunk == nil {
				continue
			}
			if pending, ok := sess.pendingLoad(msg.BodyChunk.ID); ok {
				payload, err := msg.BodyChunk.Payload()
				if err != nil {
					tunnelproto.ReleaseBodyChunk(msg.BodyChunk.Data)
					continue
				}
				if err := pending.sendBody(payload); err != nil {
					tunnelproto.ReleaseBodyChunk(payload)
					if err != errResponseQueueBudgetExceeded {
						continue // the public handler already closed this request
					}
					s.responseQueueRejects.Add(1)
					s.log.Warn("stream consumer too slow, aborting",
						"tunnel_id", sess.tunnelID, "req_id", msg.BodyChunk.ID)
					if pending, deleted := sess.pendingDelete(msg.BodyChunk.ID); deleted {
						sess.releasePending()
						pending.abort()
						pending.discardBody()
						_ = sess.cancelRequestAsync(msg.BodyChunk.ID)
					}
				}
			} else {
				tunnelproto.ReleaseBodyChunk(msg.BodyChunk.Data)
			}
		case tunnelproto.KindRespBodyEnd:
			if msg.BodyChunk == nil {
				continue
			}
			if pending, ok := sess.pendingLoadAndDelete(msg.BodyChunk.ID); ok {
				sess.releasePending()
				sess.uploads.Unpace(msg.BodyChunk.ID)
				if msg.BodyChunk.Error != "" {
					s.log.Warn("upstream response stream failed, aborting",
						"tunnel_id", sess.tunnelID, "req_id", msg.BodyChunk.ID, "error", msg.BodyChunk.Error)
					pending.abort()
				} else {
					pending.finish()
				}
			}
		case tunnelproto.KindReqAck:
			if msg.ReqAck != nil {
				sess.uploads.Acknowledge(msg.ReqAck.ID, msg.ReqAck.Chunks)
				if pending, ok := sess.pendingLoad(msg.ReqAck.ID); ok {
					pending.upload.touch()
				}
			}
		case tunnelproto.KindWSOpenAck:
			if msg.WSOpenAck == nil {
				continue
			}
			if result := sess.wsPendingSend(msg.WSOpenAck.ID, msg, 0); result != tunneltransport.WSEnqueued {
				s.abortQueuedWebSocket(sess, result.CloseMessage(msg.WSOpenAck.ID))
			}
		case tunnelproto.KindWSData:
			if msg.WSData == nil {
				continue
			}
			if result := sess.wsPendingSend(msg.WSData.ID, msg, wsDataDispatchWait); result != tunneltransport.WSEnqueued {
				s.abortQueuedWebSocket(sess, result.CloseMessage(msg.WSData.ID))
			}
		case tunnelproto.KindWSClose:
			if msg.WSClose == nil {
				continue
			}
			sess.wsPendingSend(msg.WSClose.ID, msg, 0)
		case tunnelproto.KindPing:
			pong := tunnelproto.Message{Kind: tunnelproto.KindPong}
			if s.cfg.WAFEnabled {
				if total := s.wafBlocksForTunnel(sess.tunnelID); total > 0 {
					pong.Stats = &tunnelproto.Stats{WAFBlocked: total}
				}
			}
			// Async: a blocking pong would stall the read loop, and with it
			// every request multiplexed over this tunnel, behind whatever the
			// write pump is currently sending to a slow peer.
			if err := sess.writeJSONAsync(pong); errors.Is(err, tunneltransport.ErrWritePumpBackpressure) {
				s.log.Warn("dropped pong: control lane saturated", "tunnel_id", sess.tunnelID)
			}
		}
	}
}

func (s *Server) authenticate(r *http.Request) (string, bool) {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if authz == "" {
		return "", false
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(authz, prefix) {
		return "", false
	}
	key := strings.TrimSpace(strings.TrimPrefix(authz, prefix))
	if key == "" {
		return "", false
	}
	h := auth.HashAPIKey(key, s.cfg.APIKeyPepper)
	keyID, err := s.store.ResolveAPIKeyID(r.Context(), h)
	if err != nil {
		return "", false
	}
	return keyID, true
}

func (s *session) writeJSON(msg tunnelproto.Message) error {
	if s.writer == nil {
		return tunneltransport.ErrWritePumpClosed
	}
	return s.writer.WriteJSON(msg)
}

func (s *session) writeBinaryFrame(frameKind byte, id string, wsMessageType int, payload []byte) error {
	if s.writer == nil {
		return tunneltransport.ErrWritePumpClosed
	}
	return s.writer.WriteBinaryFrame(frameKind, id, wsMessageType, payload)
}

func (s *session) writeWSData(streamID string, messageType int, payload []byte) error {
	return s.writeBinaryFrame(tunnelproto.BinaryFrameWSData, streamID, messageType, payload)
}

func (s *session) cancelRequest(id string) error {
	if strings.TrimSpace(id) == "" {
		return nil
	}
	if s.writer == nil {
		return nil
	}
	return s.writeJSON(tunnelproto.Message{
		Kind:      tunnelproto.KindReqCancel,
		ReqCancel: &tunnelproto.RequestCancel{ID: id},
	})
}

// writeJSONAsync queues a control message without waiting for it to be
// written. Used from the read loop, which must not block on a slow peer.
func (s *session) writeJSONAsync(msg tunnelproto.Message) error {
	if s.writer == nil {
		return tunneltransport.ErrWritePumpClosed
	}
	return s.writer.WriteJSONAsync(msg)
}

// cancelRequestAsync is cancelRequest for callers on the read loop.
func (s *session) cancelRequestAsync(id string) error {
	if strings.TrimSpace(id) == "" || s.writer == nil {
		return nil
	}
	return s.writeJSONAsync(tunnelproto.Message{
		Kind:      tunnelproto.KindReqCancel,
		ReqCancel: &tunnelproto.RequestCancel{ID: id},
	})
}

func (s *session) touch(t time.Time) {
	s.lastSeenUnixNano.Store(t.UnixNano())
}

func (s *session) lastSeen() time.Time {
	n := s.lastSeenUnixNano.Load()
	if n == 0 {
		return time.Unix(0, 0)
	}
	return time.Unix(0, n)
}

func (s *session) closePending() {
	s.pendingMu.Lock()
	for k, pending := range s.pending {
		delete(s.pending, k)
		s.pendingCount.Add(-1)
		pending.abort()
		pending.discardBody()
	}
	s.pendingMu.Unlock()
}

func (s *session) pendingStore(id string, req *pendingRequest) {
	s.pendingMu.Lock()
	s.pending[id] = req
	s.pendingMu.Unlock()
}

func (s *session) pendingLoad(id string) (*pendingRequest, bool) {
	s.pendingMu.RLock()
	req, ok := s.pending[id]
	s.pendingMu.RUnlock()
	return req, ok
}

func (s *session) pendingLoadAndDelete(id string) (*pendingRequest, bool) {
	s.pendingMu.Lock()
	req, ok := s.pending[id]
	if ok {
		delete(s.pending, id)
	}
	s.pendingMu.Unlock()
	return req, ok
}

func (s *session) pendingDelete(id string) (*pendingRequest, bool) {
	s.pendingMu.Lock()
	req, ok := s.pending[id]
	if ok {
		delete(s.pending, id)
	}
	s.pendingMu.Unlock()
	return req, ok
}

func (s *session) wsPendingStore(id string, stream *wsStream) {
	s.wsMu.Lock()
	s.wsPending[id] = stream
	s.wsMu.Unlock()
}

func (s *session) wsPendingSend(id string, msg tunnelproto.Message, wait time.Duration) tunneltransport.WSQueueResult {
	// Resolve the stream under the lock, then release it before sending.
	// Holding wsMu across a blocking send let one stalled consumer block
	// wsPendingStore/Abort/closeWSPending for the full wait; because Go's
	// RWMutex queues new readers behind a waiting writer, that stalled every
	// other WebSocket on the session, not just this stream.
	s.wsMu.RLock()
	stream, ok := s.wsPending[id]
	s.wsMu.RUnlock()
	if !ok {
		return tunneltransport.WSEnqueued
	}
	return stream.Send(msg, wait)
}

func (s *Server) abortQueuedWebSocket(sess *session, reason *tunnelproto.WSClose) {
	s.log.Warn("closing websocket", "reason", reason.Text, "tunnel_id", sess.tunnelID, "stream_id", reason.ID)
	sess.closePendingWS(reason.ID, reason)
}

func (s *session) closePendingWS(id string, reason *tunnelproto.WSClose) {
	s.wsMu.Lock()
	stream, ok := s.wsPending[id]
	if ok {
		delete(s.wsPending, id)
	}
	s.wsMu.Unlock()
	if ok {
		stream.CloseWithReason(reason)
	}
}

func (s *session) closeWSPending() {
	s.wsMu.Lock()
	streams := make([]*wsStream, 0, len(s.wsPending))
	for id, stream := range s.wsPending {
		delete(s.wsPending, id)
		streams = append(streams, stream)
	}
	s.wsMu.Unlock()
	for _, stream := range streams {
		stream.Close()
	}
}

// recordWAFBlock increments the WAF-blocked counter for the given hostname
// and emits a structured audit log entry that identifies the protected
// tunnel endpoint.
//
// The WAF runs before route resolution, so evt.Host is attacker-chosen.
// Per-host counters exist only for hosts already known in memory (live or
// cached tunnel routes, published sites, bypasses); everything else shares a
// single counter. Otherwise unique Host headers grow wafBlocks without bound
// for the whole retention window, and each one cost a store lookup.
func (s *Server) recordWAFBlock(evt waf.BlockEvent) {
	route, routed := s.wafRouteForHost(evt.Host)
	served := routed || s.servesHost(evt.Host)
	// The redacted URI is only logged for served hosts, or for unknown hosts
	// at debug level; skip building it for routine scanner noise.
	evt = evt.Resolve(served || (s.log != nil && s.log.Enabled(context.Background(), slog.LevelDebug)))
	s.recordSiteWAF(evt)
	var count int64
	if served {
		val, ok := s.wafBlocks.Load(evt.Host)
		if !ok {
			val, _ = s.wafBlocks.LoadOrStore(evt.Host, &wafCounter{})
		}
		counter := val.(*wafCounter)
		counter.lastSeenUnixNano.Store(time.Now().UnixNano())
		count = counter.total.Add(1)
	} else {
		count = s.wafUnknownHostBlocks.Add(1)
	}

	event := wafAuditEvent{
		event:       evt,
		totalBlocks: count,
		route:       route,
		routed:      routed,
		served:      served,
	}
	if s.wafAuditQueue != nil {
		select {
		case s.wafAuditQueue <- event:
		default:
			s.wafAuditDrops.Add(1)
		}
		return
	}

	s.logWAFAuditEvent(context.Background(), event)
}

// wafRouteForHost resolves host from in-memory route state only. It never
// queries the store: blocked requests must stay cheap for unknown hosts.
func (s *Server) wafRouteForHost(host string) (domain.TunnelRoute, bool) {
	if snap, ok := s.liveRoutes.lookupHost(host); ok {
		return snap.route, true
	}
	if route, found, cached := s.routes.lookup(host); cached && found {
		return route, true
	}
	return domain.TunnelRoute{}, false
}

// servesHost reports whether host is the server's own domain (API and TURN),
// a published site or a server-local bypass, all bounded by configuration.
func (s *Server) servesHost(host string) bool {
	if host == normalizeHost(s.cfg.BaseDomain) || (s.cfg.TURN.Enabled && host == normalizeHost(s.cfg.TURN.Host)) {
		return host != ""
	}
	if _, ok := s.siteHosts.Load(host); ok {
		return true
	}
	_, ok := s.bypasses[host]
	return ok
}

func (s *Server) runWAFAuditWorker(ctx context.Context) {
	if s.wafAuditQueue == nil {
		return
	}

	for {
		select {
		case <-ctx.Done():
			return
		case evt := <-s.wafAuditQueue:
			s.logWAFAuditEvent(ctx, evt)
		}
	}
}

func (s *Server) logWAFAuditEvent(ctx context.Context, audit wafAuditEvent) {
	if s.log == nil {
		return
	}
	tunnelID := "unknown"
	domainName := audit.event.Host
	if audit.routed {
		tunnelID = audit.route.Tunnel.ID
		domainName = audit.route.Domain.Hostname
	}
	// Probes against hostnames this server does not serve are routine
	// scanner noise; keep them out of the default log level. The shared
	// counter still records them.
	level := slog.LevelWarn
	if !audit.served {
		level = slog.LevelDebug
	}
	if !s.log.Enabled(ctx, level) {
		return
	}
	// Query strings may carry tokens; log the path only.
	uriPath, _, _ := strings.Cut(audit.event.RequestURI, "?")
	msg := "waf audit: request blocked"
	if s.cfg.WAFAuditOnly {
		msg = "waf audit: request matched"
	}
	// This is the only record per match: the middleware defers to OnBlock.
	s.log.Log(ctx, level, msg,
		"rule", audit.event.Rule,
		"tunnel_id", tunnelID,
		"domain", domainName,
		"method", audit.event.Method,
		"uri", uriPath,
		"remote", audit.event.RemoteAddr,
		"ua", audit.event.UserAgent,
		"total_blocks", audit.totalBlocks,
	)
}

// wafBlocksForTunnel returns the total number of WAF-blocked requests for
// all hostnames associated with the given tunnel.
func (s *Server) wafBlocksForTunnel(tunnelID string) int64 {
	hostnames := s.liveRoutes.hostsForTunnel(tunnelID)

	var total int64
	for _, h := range hostnames {
		if val, ok := s.wafBlocks.Load(h); ok {
			total += val.(*wafCounter).total.Load()
		}
	}
	return total
}

func (s *session) tryAcquirePending(limit int64) bool {
	if limit <= 0 {
		return true
	}
	next := s.pendingCount.Add(1)
	if next <= limit {
		return true
	}
	s.pendingCount.Add(-1)
	return false
}

func (s *session) releasePending() {
	s.pendingCount.Add(-1)
}

func (s *session) tryAcquireWebSocket(limit int64) bool {
	if limit <= 0 {
		return true
	}
	next := s.webSocketCount.Add(1)
	if next <= limit {
		return true
	}
	s.webSocketCount.Add(-1)
	return false
}

func (s *session) releaseWebSocket() {
	s.webSocketCount.Add(-1)
}

// replaceSession makes next the current session of its tunnel and adds it to
// hub.wg, in one step that shutdown cannot divide. It returns the session that
// was current. ok is false, with nothing changed, once shutdown began.
func (s *Server) replaceSession(tunnelID string, next *session) (prev *session, ok bool) {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	prev = s.hub.sessions[tunnelID]
	if s.hub.closing {
		return prev, false
	}
	s.hub.sessions[tunnelID] = next
	s.hub.wg.Add(1)
	return prev, true
}

func (s *Server) removeSessionIfCurrent(sess *session) bool {
	defer s.delegatedAccess.removeConnection(sess)
	s.hub.mu.Lock()
	current, ok := s.hub.sessions[sess.tunnelID]
	if !ok || current != sess {
		s.hub.mu.Unlock()
		return false
	}
	delete(s.hub.sessions, sess.tunnelID)
	s.hub.mu.Unlock()
	return true
}

func (s *Server) isSessionCurrent(sess *session) bool {
	if s == nil || s.hub == nil || sess == nil {
		return false
	}
	s.hub.mu.RLock()
	current := s.hub.sessions[sess.tunnelID]
	s.hub.mu.RUnlock()
	return current == sess
}

func (s *Server) ensureLiveRouteForTunnel(ctx context.Context, tunnelID string) (liveRouteSnapshot, error) {
	if snap, ok := s.liveRoutes.lookupTunnel(tunnelID); ok {
		return snap, nil
	}
	return s.liveRoutes.upsertTunnelFromStore(ctx, s.store, tunnelID)
}
