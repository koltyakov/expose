// Package server implements the expose HTTPS reverse-proxy server with
// WebSocket-based tunnel management, ACME TLS, and session lifecycle.
package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"log/slog"

	"github.com/koltyakov/expose/internal/bytebudget"
	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/publish"
	"github.com/koltyakov/expose/internal/store/sqlite"
	"github.com/koltyakov/expose/internal/streamflow"
	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
	"github.com/koltyakov/expose/internal/turnrelay"
	"github.com/koltyakov/expose/internal/waf"
)

type tunnelRegistrar interface {
	AllocateDomainAndTunnelWithClientMeta(ctx context.Context, keyID, mode, subdomain, baseDomain, clientMeta string) (domain.Domain, domain.Tunnel, error)
	SetTunnelAccessCredentials(ctx context.Context, tunnelID, user, mode, hash string) error
	SetTunnelWAFPathRules(ctx context.Context, tunnelID string, rules *domain.WAFPathRules) error
	CreateConnectToken(ctx context.Context, tunnelID string, ttl time.Duration) (string, error)
	ResumeTunnelSession(ctx context.Context, tunnelID, keyID, clientMeta string) (domain.Domain, domain.Tunnel, error)
	IsHostnameActive(ctx context.Context, host string) (bool, error)
}

type tunnelConnector interface {
	ConsumeConnectToken(ctx context.Context, token string) (string, error)
	TrySetTunnelConnected(ctx context.Context, tunnelID string) error
	RevokedConnectedTunnelIDs(ctx context.Context) ([]string, error)
	SetTunnelDisconnected(ctx context.Context, tunnelID string) error
	SetTunnelsDisconnected(ctx context.Context, tunnelIDs []string) error
	ResetConnectedTunnels(ctx context.Context) (int64, error)
	CloseTemporaryTunnel(ctx context.Context, tunnelID string) (string, bool, error)
}

type routeResolver interface {
	FindRouteByHost(ctx context.Context, host string) (domain.TunnelRoute, error)
	FindRouteByTunnelID(ctx context.Context, tunnelID string) (domain.TunnelRoute, error)
	TouchDomains(ctx context.Context, domainIDs []string) error
}

type tunnelLimiter interface {
	ActiveTunnelCountByKey(ctx context.Context, keyID string) (int, error)
	ReservedTunnelCountByKey(ctx context.Context, keyID string, now time.Time) (int, error)
	GetAPIKeyTunnelLimit(ctx context.Context, keyID string) (int, error)
}

type serverStore interface {
	tunnelRegistrar
	tunnelConnector
	routeResolver
	tunnelLimiter
	ResolveAPIKeyID(ctx context.Context, keyHash string) (string, error)
	PurgeInactiveTunnelDomains(ctx context.Context, olderThan time.Time, limit int) ([]domain.Domain, error)
	PurgeStaleConnectTokens(ctx context.Context, now, usedOlderThan time.Time, limit int) (int64, error)
	OperationalStats() sqlite.OperationalStats
}

var _ serverStore = (*sqlite.Store)(nil)

// Server is the main expose HTTPS server that manages tunnel registrations,
// WebSocket sessions, TLS certificates, and public HTTP proxying.
type Server struct {
	turn                 *turnrelay.Relay
	cfg                  config.ServerConfig
	store                serverStore
	log                  *slog.Logger
	hub                  *hub
	version              string
	updateChecks         chan struct{}
	updateCheckMu        sync.Mutex
	lastUpdateCheck      time.Time
	wildcardTLSOn        bool
	requestSeq           atomic.Uint64
	regLimiter           *rateLimiter
	authLimiter          *rateLimiter
	lookupLimiter        *rateLimiter
	publicLimiter        *rateLimiter
	accessLimiter        *rateLimiter
	accessChecks         atomic.Int64
	acmeIssueLimiter     *rateLimiter
	acmeIssueMu          sync.Mutex
	acmeIssueHosts       map[string]time.Time
	acmeCertSeen         sync.Map // host -> int64 unix nanos until which its cached cert is trusted to exist
	trustedProxies       []netip.Prefix
	bypasses             map[string]*serverBypass
	bypassWG             sync.WaitGroup
	stopUploadDrains     <-chan struct{} // closed once the HTTPS server shuts down; nil before Run
	basicAuthCache       basicAuthSuccessCache
	basicAuthFlights     basicAuthFlightGroup
	delegatedAccess      delegatedAccessSessions
	routes               routeCache
	routeLookups         lookupGroup[liveRouteSnapshot]
	routeVersions        routeVersions
	liveRoutes           *liveRouteIndex
	activeTunnels        *activeTunnelTracker
	runtimeCtx           atomic.Value // context.Context
	domainTouches        chan string
	domainTouched        sync.Map // domain ID -> *atomic.Int64, unix nanos last queued
	routeLifecycleMu     sync.Mutex
	sitesMu              sync.RWMutex
	siteDirPins          siteDirPinSet // created under sitesMu; see site_dir_pin.go
	siteUploads          siteUploadLimiter
	siteRoots            *publish.RootCache // closed under sitesMu before deleting a publication
	siteHosts            sync.Map
	siteLookups          siteLookupCache
	siteManifests        siteManifestCache
	siteStats            sync.Map // publication ID -> *siteStats
	disconnects          chan string
	disconnectMu         sync.Mutex
	disconnectQ          map[string]struct{}
	disconnectWg         sync.WaitGroup
	wafBlocks            sync.Map // hostname → *wafCounter
	wafAuditQueue        chan wafAuditEvent
	h3Sessions           sync.Map // auth token -> *session
	wafAuditDrops        atomic.Int64
	wafUnknownHostBlocks atomic.Int64 // blocks for hosts this server does not serve
	domainTouchDrops     atomic.Int64
	siteVisitors         chan sqlite.SiteVisitor // new visitors awaiting the batch writer
	siteVisitorDrops     atomic.Int64
	disconnectDrops      atomic.Int64
	routeCacheHits       atomic.Int64
	routeCacheMisses     atomic.Int64
	routeStoreLoads      atomic.Int64
	connectionsTotal     atomic.Int64
	shutdownNanos        atomic.Int64
	queuedResponses      byteBudget
	responseLoans        byteBudget // see responseWindow
	queuedWebSockets     bytebudget.Counter
	responseQueueRejects atomic.Int64
	limitHits            limitCounters

	rejectionLogLimiter *rateLimiter
	// bypassFailureLogs collapses repeated local-service failures, e.g. one
	// WARN per request while a bypassed service restarts.
	bypassFailureLogs repeatLimiter
}

type wafAuditEvent struct {
	event       waf.BlockEvent
	totalBlocks int64
	route       domain.TunnelRoute
	routed      bool // route resolved from in-memory state
	served      bool // routed, a published site, or a bypass
}

type wafCounter struct {
	total            atomic.Int64
	lastSeenUnixNano atomic.Int64
}

type hub struct {
	mu       sync.RWMutex
	sessions map[string]*session
	// closing is set when shutdown starts. From then on no tunnel session and
	// no visitor WebSocket relay may start.
	closing bool
	// wg counts both, for shutdown to wait on. Add to it only under mu and
	// while closing is unset. Every Add then comes before the Wait, and
	// shutdown signals every session that it waits for.
	wg sync.WaitGroup
}

// stopAdmission makes the sessions and wg final, apart from what ends. Call it
// before signaling or closing the sessions and waiting for them.
func (h *hub) stopAdmission() {
	h.mu.Lock()
	h.closing = true
	h.mu.Unlock()
}

// startRelays runs the relays of one visitor WebSocket, counted by wg. It
// starts none of them and returns false once shutdown began.
func (h *hub) startRelays(relays ...func()) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closing {
		return false
	}
	for _, relay := range relays {
		h.wg.Go(relay)
	}
	return true
}

type wsStream = tunneltransport.WSQueue

type session struct {
	tunnelID         string
	conn             *websocket.Conn
	transport        tunneltransport.Transport
	writer           sessionWriter
	transportName    string
	h3StreamV2       bool
	h3StreamPool     *h3StreamPool
	h3AuthToken      string
	h3WorkerSignal   atomic.Bool
	h3WorkerDemand   atomic.Int32
	pendingMu        sync.RWMutex
	pending          map[string]*pendingRequest
	wsMu             sync.RWMutex
	wsPending        map[string]*wsStream
	pendingCount     atomic.Int64
	webSocketCount   atomic.Int64
	lastSeenUnixNano atomic.Int64
	closing          atomic.Bool
	queuedResponses  byteBudget
	window           responseWindow
	acks             streamflow.Acks
	uploads          streamflow.Sender
	uploadWindow     int64 // offered by the client, zero if it cannot pace uploads
	queuedWebSockets bytebudget.Counter
}

type sessionWriter interface {
	WriteJSON(tunnelproto.Message) error
	// WriteJSONAsync queues a control message without waiting for the write
	// to complete, for callers that must not block (see the read loop).
	WriteJSONAsync(tunnelproto.Message) error
	// WriteJSONWait waits for room in the control queue without giving up on
	// the tunnel.
	WriteJSONWait(tunnelproto.Message) error
	WriteBinaryFrame(byte, string, int, []byte) error
	Close()
}

const (
	tlsModeAuto                 = "auto"
	tlsModeDynamic              = "dynamic"
	tlsModeWildcard             = "wildcard"
	maxRegisterBodyBytes        = 64 * 1024
	minWSReadLimit              = 32 * 1024 * 1024
	defaultMaxPendingPerSession = 128
	streamingThreshold          = 256 * 1024
	streamingChunkSize          = 256 * 1024
	wsWriteTimeout              = 15 * time.Second
	httpsReadTimeout            = 30 * time.Second
	httpsWriteTimeout           = 60 * time.Second
	httpsIdleTimeout            = 120 * time.Second
	httpIdleTimeout             = 60 * time.Second
	usedTokenRetention          = 1 * time.Hour
	tokenPurgeBatchLimit        = 1000
	domainTouchQueueSize        = 2048
	domainTouchTimeout          = 3 * time.Second
	disconnectQueueSize         = 4096
	disconnectBatchSize         = 64
	disconnectFlushInterval     = 75 * time.Millisecond
	disconnectTimeout           = 10 * time.Second
	publicRateLimitCleanupAge   = 5 * time.Minute
	acmeIssueCleanupAge         = time.Hour
	acmeIssueAdmissionTTL       = 10 * time.Minute
	lookupRateLimit             = 20.0
	lookupBurstLimit            = 40.0
	preAuthRateLimit            = 10.0
	preAuthBurstLimit           = 30.0
	wafAuditQueueSize           = 2048
	wsDataDispatchWait          = 0
	defaultWAFCounterRetention  = time.Hour
	wsWriteControlQueueSize     = 64
	wsWriteDataQueueSize        = 128
	// tunnelWSBufferSize sizes the tunnel websocket read buffers. Tunnel
	// frames carry up to streamingChunkSize payloads; the gorilla default of
	// 4KB fragments each chunk into dozens of small reads and syscalls.
	tunnelWSBufferSize = 64 * 1024
	// tunnelWSWriteBufferSize fits a full streaming chunk plus frame overhead
	// so each chunk flushes to the socket in a single write. The buffers are
	// shared across tunnel connections via wsWriteBufferPool rather than held
	// per connection.
	tunnelWSWriteBufferSize = 264 * 1024
)

// httpsMaxHeaderBytes caps request headers on every public listener. The WAF
// regex cost grows with header bytes, so the 1 MiB net/http default let one
// request buy hundreds of milliseconds of CPU. 64 KiB stays above common
// upstream limits (Node.js 16 KiB, nginx 4x8 KiB).
const httpsMaxHeaderBytes = 64 << 10

// wsWriteBufferPool shares tunnel websocket write buffers across connections;
// gorilla acquires a buffer per message write and returns it afterwards.
var wsWriteBufferPool = &sync.Pool{}

const (
	errCodeHostnameInUse = "hostname_in_use"
	errCodeRateLimit     = "rate_limit"
	errCodeTunnelLimit   = "tunnel_limit"
)

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  tunnelWSBufferSize,
	WriteBufferSize: tunnelWSWriteBufferSize,
	WriteBufferPool: wsWriteBufferPool,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

// New creates a Server with the given configuration, store, and logger.
func New(cfg config.ServerConfig, store *sqlite.Store, logger *slog.Logger, version string) *Server {
	if strings.TrimSpace(cfg.AccessCookieSecret) == "" {
		cfg.AccessCookieSecret = newEphemeralAccessCookieSecret()
		if logger != nil {
			logger.Warn("access cookie secret not configured; using an ephemeral secret, protected-route form sessions will reset on restart", "env", "EXPOSE_ACCESS_COOKIE_SECRET")
		}
	}
	warnUnlimitedPublishing(cfg, logger)
	var publicLimiter *rateLimiter
	if cfg.PublicRateLimitRPS > 0 {
		publicLimiter = newConfiguredRateLimiter(
			float64(cfg.PublicRateLimitRPS),
			float64(cfg.PublicRateLimitBurst),
			publicRateLimitCleanupAge,
		)
	}
	var acmeIssueLimiter *rateLimiter
	if cfg.ACMEIssueRatePerHour > 0 {
		perHour := float64(cfg.ACMEIssueRatePerHour)
		acmeIssueLimiter = newConfiguredRateLimiter(perHour/3600, perHour, acmeIssueCleanupAge)
	}
	trustedProxies := make([]netip.Prefix, 0, len(cfg.TrustedProxyCIDRs))
	for _, cidr := range cfg.TrustedProxyCIDRs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			if logger != nil {
				logger.Warn("ignoring invalid trusted proxy CIDR", "cidr", cidr, "err", err)
			}
			continue
		}
		trustedProxies = append(trustedProxies, prefix)
	}
	s := &Server{
		cfg:              cfg,
		store:            store,
		log:              logger,
		hub:              &hub{sessions: map[string]*session{}},
		version:          version,
		updateChecks:     make(chan struct{}, 1),
		regLimiter:       newRateLimiter(),
		authLimiter:      newConfiguredRateLimiter(preAuthRateLimit, preAuthBurstLimit, regCleanupAge),
		lookupLimiter:    newConfiguredRateLimiter(lookupRateLimit, lookupBurstLimit, regCleanupAge),
		publicLimiter:    publicLimiter,
		accessLimiter:    newConfiguredRateLimiter(accessAuthFailRate, accessAuthFailBurst, accessAuthCleanupAge),
		acmeIssueLimiter: acmeIssueLimiter,
		acmeIssueHosts:   make(map[string]time.Time),
		trustedProxies:   trustedProxies,
		routes:           routeCache{entries: make(map[string]routeCacheEntry), hostsByTunnel: make(map[string]map[string]struct{}), ttl: durationOr(cfg.RouteCacheTTL, defaultRouteCacheTTL)},
		liveRoutes:       newLiveRouteIndex(),
		activeTunnels:    newActiveTunnelTracker(),
		domainTouches:    make(chan string, domainTouchQueueSize),
		siteVisitors:     make(chan sqlite.SiteVisitor, siteVisitorQueueSize),
		disconnects:      make(chan string, disconnectQueueSize),
		disconnectQ:      make(map[string]struct{}),
		wafAuditQueue:    make(chan wafAuditEvent, wafAuditQueueSize),
		siteRoots:        publish.NewRootCache(siteRootCacheSize),
		queuedResponses:  byteBudget{limit: queuedResponseLimit(cfg.MaxQueuedResponseBytes, config.DefaultMaxQueuedResponseBytes)},

		rejectionLogLimiter: newConfiguredRateLimiter(1, 5, 0),
		bypassFailureLogs:   repeatLimiter{window: bypassFailureLogWindow},
	}
	// Half the budget can be lent to fast downloads. The rest is for what
	// every tunnel and response may queue without a loan.
	s.responseLoans.limit = s.queuedResponses.limit / 2
	s.initBypasses(store)
	return s
}

// warnUnlimitedPublishing names what an API key holder may use up when a
// publishing limit is off. An unset size limit counts, because servers up to
// v0.34.0 defaulted to 10 MiB.
func warnUnlimitedPublishing(cfg config.ServerConfig, logger *slog.Logger) {
	if logger == nil {
		return
	}
	if cfg.PublishMaxBytes == 0 {
		logger.Warn("published sites have no size limit; one API key can fill the disk", "env", "EXPOSE_PUBLISH_MAX_BYTES")
	}
	if cfg.PublishMaxFiles == 0 {
		logger.Warn("published sites have no file count limit; one API key can exhaust the server's memory", "env", "EXPOSE_PUBLISH_MAX_FILES")
	}
}

func queuedResponseLimit(value, fallback int64) int64 {
	if value > 0 {
		return value
	}
	return fallback
}

func newEphemeralAccessCookieSecret() string {
	buf := make([]byte, 32)
	// crypto/rand.Read never fails (it panics internally on a broken
	// entropy source since Go 1.24), so no predictable fallback is needed.
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// durationOr returns d if positive, otherwise the fallback.
func durationOr(d, fallback time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return fallback
}

func maxPendingPerSessionFor(cfg config.ServerConfig) int64 {
	if cfg.MaxPendingPerTunnel > 0 {
		return int64(cfg.MaxPendingPerTunnel)
	}
	return defaultMaxPendingPerSession
}

func webSocketReadLimitFor(cfg config.ServerConfig) int64 {
	return max(cfg.MaxBodyBytes*2, int64(minWSReadLimit))
}

func wafCounterRetentionFor(cfg config.ServerConfig) time.Duration {
	return durationOr(cfg.WAFCounterRetention, defaultWAFCounterRetention)
}
