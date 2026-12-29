// Package client implements the expose tunnel client that registers with the
// server, maintains a WebSocket session, and proxies traffic to a local port.
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/netutil"
	"github.com/koltyakov/expose/internal/selfupdate"
	"github.com/koltyakov/expose/internal/traffic"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

// TunnelReadyEvent is emitted when a client successfully registers and has an
// active tunnel session ready.
type TunnelReadyEvent struct {
	TunnelID      string
	PublicURL     string
	Transport     string
	ServerVersion string
	ServerTLSMode string
	WAFEnabled    bool
}

// RegisterFailureEvent is emitted when tunnel registration fails.
type RegisterFailureEvent struct {
	Err       error
	RetryIn   time.Duration
	WillRetry bool
}

// SessionDisconnectEvent is emitted when an active tunnel session drops and
// the client will attempt to reconnect.
type SessionDisconnectEvent struct {
	Err error
}

// LifecycleHooks allows callers to observe client lifecycle transitions
// without scraping log output.
type LifecycleHooks struct {
	OnTunnelReady     func(TunnelReadyEvent)
	OnRegisterFailure func(RegisterFailureEvent)
	OnSessionDrop     func(SessionDisconnectEvent)
}

type TrafficRecorder interface {
	RecordTraffic(direction traffic.Direction, bytes int64)
}

type TrafficSinkFunc func(direction traffic.Direction, bytes int64)

func (f TrafficSinkFunc) RecordTraffic(direction traffic.Direction, bytes int64) {
	if f != nil {
		f(direction, bytes)
	}
}

// ErrAutoUpdated is returned from [Client.Run] when the binary was replaced
// by the auto-updater and the caller should restart the process.
var ErrAutoUpdated = errors.New("binary updated; restart required")

// Client connects to the expose server and proxies public traffic to a local port.
type Client struct {
	cfg         config.ClientConfig
	log         *slog.Logger
	version     string       // client version, set via SetVersion
	display     *Display     // optional interactive terminal display
	apiClient   *http.Client // for registration API calls
	fwdClient   *http.Client // for local upstream forwarding
	h3TLSConfig *tls.Config  // optional HTTP/3 TLS override for internal use/tests
	autoUpdate  bool         // when true, periodically self-update and restart
	// skipStartupUpdateCheck defers the first auto-update check to the
	// interval, for a process that an update has just started.
	skipStartupUpdateCheck bool
	// checkAndApply overrides selfupdate.CheckAndApply in tests.
	checkAndApply func(context.Context, string) (*selfupdate.Result, error)
	resumeID      string // last tunnel ID, reused on reconnect attempts
	hooks         LifecycleHooks
	trafficSink   TrafficRecorder
}

// SetDisplay configures the interactive terminal display.
// When set, the client renders an ngrok-style interface instead of plain
// structured log output for tunnel status and request logging.
func (c *Client) SetDisplay(d *Display) {
	c.display = d
}

// SetLogger replaces the client's logger.
func (c *Client) SetLogger(l *slog.Logger) {
	c.log = l
}

// SetVersion sets the client version string for server exchange.
func (c *Client) SetVersion(v string) {
	c.version = v
}

// SetAutoUpdate enables background self-update. When enabled the client
// periodically checks for new releases and also reacts to server version
// changes detected during reconnection. If an update is applied the Run
// method returns [ErrAutoUpdated].
func (c *Client) SetAutoUpdate(enabled bool) {
	c.autoUpdate = enabled
}

// SetSkipStartupUpdateCheck makes the auto-update loop wait one interval
// before its first check. Use it when an update has just restarted the
// process, so the new binary does not query the release API again at once.
func (c *Client) SetSkipStartupUpdateCheck(skip bool) {
	c.skipStartupUpdateCheck = skip
}

// SetLifecycleHooks configures optional callbacks for tunnel lifecycle events.
func (c *Client) SetLifecycleHooks(hooks LifecycleHooks) {
	c.hooks = hooks
}

func (c *Client) SetTrafficSink(sink TrafficRecorder) {
	c.trafficSink = sink
}

const (
	reconnectInitialDelay        = 2 * time.Second
	reconnectSecondStageDelay    = 5 * time.Second
	reconnectThirdStageDelay     = 15 * time.Second
	reconnectInitialWindow       = 30 * time.Second
	reconnectSecondStageWindow   = 5 * time.Minute
	defaultMaxConcurrentForwards = 128
	wsMessageBufferSize          = 64
	clientWSWriteTimeout         = 15 * time.Second
	clientWSReadLimit            = 64 * 1024 * 1024
	localForwardResponseMaxB64   = 10 * 1024 * 1024
	wsHandshakeTimeout           = 10 * time.Second
	tlsProvisioningInfoRetries   = 3
	streamingThreshold           = 256 * 1024
	streamingChunkSize           = 256 * 1024
	// inlineResponseWindow bounds how long a response body may keep arriving
	// and still be sent inline with its headers. Slower bodies are streamed.
	inlineResponseWindow    = 25 * time.Millisecond
	streamingReqBodyBufSize = 64
	// uploadWindow is what the server may send of all streamed request bodies
	// on a shared tunnel before local applications take it. It bounds queued
	// memory, not upload sizes, and must cover the tunnel's bandwidth times
	// its round trip.
	uploadWindow = 16 << 20
	// pacedReqBodyBufSize holds every chunk that fits in uploadWindow.
	pacedReqBodyBufSize = uploadWindow / tunnelproto.MinRequestChunkCharge
	// localWSWriteQueueSize bounds messages queued for one local websocket.
	// A consumer that falls further behind is closed, as on the server.
	localWSWriteQueueSize   = 256
	wsWriteControlQueueSize = 64
	wsWriteDataQueueSize    = 128
	visitorRetention        = 10 * time.Minute
	// tunnelWSBufferSize sizes the tunnel websocket read buffers. Tunnel
	// frames carry up to streamingChunkSize payloads; the gorilla default of
	// 4KB fragments each chunk into dozens of small reads and syscalls.
	tunnelWSBufferSize = 64 * 1024
	// tunnelWSWriteBufferSize fits a full streaming chunk plus frame overhead
	// so each chunk flushes to the socket in a single write.
	tunnelWSWriteBufferSize = 264 * 1024
)

// wsWriteBufferPool shares tunnel websocket write buffers across connections;
// gorilla acquires a buffer per message write and returns it afterwards.
var wsWriteBufferPool = &sync.Pool{}

// New creates a Client with the given configuration and logger.
func New(cfg config.ClientConfig, logger *slog.Logger) *Client {
	return &Client{
		cfg: cfg,
		log: logger,
		apiClient: &http.Client{
			Timeout: cfg.Timeout,
		},
		fwdClient: &http.Client{
			Transport: newForwardHTTPTransport(cfg),
			// Redirects belong to the public caller. Following them here can
			// turn an application's redirect endpoint into access to the LAN.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func newForwardHTTPTransport(cfg config.ClientConfig) *http.Transport {
	base, _ := http.DefaultTransport.(*http.Transport)
	tr := base.Clone()
	// Forward the caller's coding negotiation and upstream representation unchanged.
	tr.DisableCompression = true
	tr.MaxIdleConns = 100
	tr.MaxIdleConnsPerHost = 100
	tr.MaxConnsPerHost = maxConcurrentForwardsFor(cfg)
	tr.IdleConnTimeout = 90 * time.Second
	// forwardAndSend bounds header inactivity using the request's TimeoutMs
	// and refreshes that deadline during an active upload. A fixed transport
	// timeout would silently cap larger server-configured header timeouts.
	tr.ResponseHeaderTimeout = 0
	netutil.BoundLocalWriteBuffer(tr)
	return tr
}

func maxConcurrentForwardsFor(cfg config.ClientConfig) int {
	if cfg.MaxConcurrentForwards > 0 {
		return cfg.MaxConcurrentForwards
	}
	return defaultMaxConcurrentForwards
}
