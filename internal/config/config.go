// Package config defines the configuration structs and flag/env parsing
// for the expose server and client.
package config

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/koltyakov/expose/internal/access"
	"github.com/koltyakov/expose/internal/netutil"
)

// ClientConfig holds all settings required by the tunnel client.
type ClientConfig struct {
	// ReadyTimeout, when positive, makes the client exit with an error if no
	// tunnel becomes ready within this long after start. Zero retries forever.
	ReadyTimeout          time.Duration
	Profile               string
	ServerURL             string
	APIKey                string
	Transport             string
	User                  string
	Password              string
	Protect               bool
	ProtectMode           string
	LocalPort             int
	DisplayLocalAddr      string
	Name                  string
	RegistrationMode      string
	Timeout               time.Duration
	PingInterval          time.Duration
	MaxConcurrentForwards int
	PprofListen           string
	// LogLevel filters non-interactive client logs (debug|info|warn|error).
	// Per-request lines are info, so warn keeps only problems.
	LogLevel string
	// LogFormat is "text" (logfmt) or "json" (one object per line). JSON also
	// replaces the interactive terminal dashboard.
	LogFormat string
	// OmitRequestLogs drops the per-request "forwarded request" lines from
	// non-interactive output while keeping lifecycle records such as
	// "tunnel ready". The zero value keeps request lines.
	OmitRequestLogs bool
	WAFIgnorePaths  []string
}

// ServerConfig holds all settings required by the expose HTTPS server.
type ServerConfig struct {
	TURN                            TURNConfig
	Bypasses                        []ServerBypass
	ListenHTTPS                     string
	ListenHTTP                      string
	PprofListen                     string
	DBPath                          string
	PublishDir                      string
	PublishMaxBytes                 int64
	PublishMaxFiles                 int
	DBMaxOpenConns                  int
	DBMaxIdleConns                  int
	BaseDomain                      string
	APIKeyPepper                    string
	AccessCookieSecret              string
	TLSMode                         string
	CertCacheDir                    string
	TLSCertFile                     string
	TLSKeyFile                      string
	LogLevel                        string
	LogFormat                       string
	RequestTimeout                  time.Duration
	MaxBodyBytes                    int64 // WebSocket frame sizing only; HTTP body streams have no total-size cap.
	ConnectTokenTTL                 time.Duration
	ClientPingTimeout               time.Duration
	HeartbeatCheckInterval          time.Duration
	CleanupInterval                 time.Duration
	TunnelRetention                 time.Duration
	WAFEnabled                      bool
	WAFAuditOnly                    bool
	WAFBodyInspectLimit             int64
	WAFMaxURILength                 int
	WAFMaxHeaderCount               int
	WAFMaxHeaderBytes               int
	MaxPendingPerTunnel             int
	MaxQueuedResponseBytes          int64
	MaxQueuedResponseBytesPerTunnel int64
	// Optional limits for tunneled transfers, for operators who serve other
	// people. Zero, the default, means unlimited.
	MaxRequestBytes      int64         // one request body
	MaxResponseBytes     int64         // one response body
	MaxStreamDuration    time.Duration // one request with its response, or one WebSocket
	StreamIdleTimeout    time.Duration // a pause in both directions once a response body started
	PublicRateLimitRPS   int
	PublicRateLimitBurst int
	ACMEIssueRatePerHour int
	TrustedProxyCIDRs    []string
	RouteCacheTTL        time.Duration
	WAFCounterRetention  time.Duration

	// Publishing transfer bounds are separate from ordinary request deadlines.
	PublishUploadIdleTimeout          time.Duration
	PublishMaxConcurrentUploads       int
	PublishMaxConcurrentUploadsPerKey int

	// PublicHTTP3 advertises the HTTP/3 listener to browsers with Alt-Svc.
	// The public UDP port must match the public TCP port.
	PublicHTTP3 bool

	// Timeout and pool tuning (optional - zero values fall back to sane
	// defaults defined in the server package).
	HTTPSReadTimeout  time.Duration
	HTTPSWriteTimeout time.Duration
	HTTPSIdleTimeout  time.Duration
	ShutdownDrainTime time.Duration
	ShutdownWaitTime  time.Duration
}

const defaultClientPingInterval = 30 * time.Second
const defaultServerClientPingTimeout = 3 * time.Minute
const defaultServerHeartbeatCheckInterval = 30 * time.Second
const defaultServerCleanupInterval = 10 * time.Minute

// DefaultTunnelRetention is the reservation window for disconnected tunnels.
const DefaultTunnelRetention = 24 * time.Hour
const defaultServerHTTPSListen = ":10443"
const defaultServerHTTPChallengeListen = ":10080"
const defaultServerDBPath = "./expose.db"

// Per-site content limits. Zero means unlimited. The server keeps the file list
// of a site in memory, so only the file count has a limit by default.
const DefaultPublishMaxBytes int64 = 0
const DefaultPublishMaxFiles = 20_000

// Publishing bounds are independent of ordinary request deadlines.
const DefaultPublishUploadIdleTimeout = 30 * time.Second
const DefaultPublishMaxConcurrentUploads = 8
const DefaultPublishMaxConcurrentUploadsPerKey = 2

// Queued response budgets apply to streamed HTTP body buffers waiting for public
// consumers on multiplexed tunnels, not to total transfer sizes.
const DefaultMaxQueuedResponseBytes int64 = 128 << 20
const DefaultMaxQueuedResponseBytesPerTunnel int64 = 32 << 20
const defaultServerCertCacheDir = "./cert"

// ParseClientFlags parses CLI flags and env vars into a [ClientConfig].
func ParseClientFlags(args []string) (ClientConfig, error) {
	args = NormalizeProtectFlagArgs(args)

	var envErrs []error
	cfg := ClientConfig{
		ServerURL:             EnvOrDefault("EXPOSE_DOMAIN", ""),
		APIKey:                EnvOrDefault("EXPOSE_API_KEY", ""),
		Transport:             normalizeClientTransport(EnvOrDefault("EXPOSE_TRANSPORT", "ws")),
		User:                  EnvOrDefault("EXPOSE_USER", "admin"),
		Password:              EnvOrDefault("EXPOSE_PASSWORD", ""),
		LocalPort:             envInt("EXPOSE_PORT", 0, &envErrs),
		Name:                  EnvOrDefault("EXPOSE_SUBDOMAIN", ""),
		Timeout:               30 * time.Second,
		PingInterval:          defaultClientPingInterval,
		MaxConcurrentForwards: envInt("EXPOSE_MAX_CONCURRENT_FORWARDS", 128, &envErrs),
		PprofListen:           strings.TrimSpace(EnvOrDefault("EXPOSE_PPROF_LISTEN", "")),
		LogLevel:              EnvOrDefault("EXPOSE_LOG_LEVEL", "info"),
		LogFormat:             EnvOrDefault("EXPOSE_LOG_FORMAT", "text"),
		OmitRequestLogs:       !envBool("EXPOSE_LOG_REQUESTS", true, &envErrs),
		WAFIgnorePaths:        splitCommaSeparated(EnvOrDefault("EXPOSE_WAF_IGNORE_PATHS", "")),
		ReadyTimeout:          envDuration("EXPOSE_READY_TIMEOUT", 0, &envErrs),
	}
	if err := errors.Join(envErrs...); err != nil {
		return cfg, err
	}
	logRequests := !cfg.OmitRequestLogs
	jsonOutput := strings.EqualFold(strings.TrimSpace(cfg.LogFormat), "json")

	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	fs.StringVar(&cfg.Profile, "profile", "", "Saved login profile (default when omitted)")
	fs.StringVar(&cfg.ServerURL, "server", cfg.ServerURL, "Server public URL (e.g. https://example.com)")
	SecretVar(fs, &cfg.APIKey, "api-key", "API key")
	fs.StringVar(&cfg.Transport, "transport", cfg.Transport, "Tunnel transport: ws|quic")
	fs.StringVar(&cfg.ProtectMode, "protect", cfg.ProtectMode, "Protect this tunnel; modes: form (default), basic or upstream-basic")
	fs.IntVar(&cfg.LocalPort, "port", cfg.LocalPort, "Local upstream port on 127.0.0.1")
	fs.StringVar(&cfg.Name, "domain", cfg.Name, "Requested tunnel subdomain (e.g. myapp)")
	fs.StringVar(&cfg.PprofListen, "pprof-listen", cfg.PprofListen, "Optional pprof listen address (e.g. 127.0.0.1:6060)")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "Non-interactive log level: debug|info|warn|error")
	fs.BoolVar(&logRequests, "log-requests", logRequests, "Log each forwarded request when output is not a terminal")
	fs.BoolVar(&jsonOutput, "json", jsonOutput, "Print JSON log lines instead of the terminal dashboard")
	fs.DurationVar(&cfg.ReadyTimeout, "ready-timeout", cfg.ReadyTimeout, "Exit with an error if no tunnel is ready within this duration (0 retries forever)")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	cfg.OmitRequestLogs = !logRequests
	cfg.LogFormat = "text"
	if jsonOutput {
		cfg.LogFormat = "json"
	}

	cfg.Name = strings.TrimSpace(cfg.Name)
	cfg.Name = NormalizeTunnelSubdomain(cfg.Name)
	cfg.Transport = normalizeClientTransport(cfg.Transport)
	cfg.User = trimOrDefault(cfg.User, "admin")
	cfg.Password = strings.TrimSpace(cfg.Password)
	cfg.PprofListen = strings.TrimSpace(cfg.PprofListen)
	// Unknown levels fall back to info, matching the server, so a shared .env
	// cannot stop the client from starting.
	cfg.LogLevel = strings.ToLower(strings.TrimSpace(cfg.LogLevel))
	mode, err := access.NormalizeMode(cfg.ProtectMode)
	if err != nil {
		return cfg, err
	}
	cfg.ProtectMode = mode
	if mode == access.ModeUpstreamBasic {
		// Delegated protection never uses the operator's edge credentials.
		cfg.User, cfg.Password = "", ""
	}
	if cfg.LocalPort == 0 {
		return cfg, errors.New("missing --port or EXPOSE_PORT")
	}
	if cfg.LocalPort <= 0 || cfg.LocalPort > 65535 {
		return cfg, errors.New("local port must be between 1 and 65535")
	}
	if len(cfg.Password) > 256 {
		return cfg, errors.New("password must be at most 256 characters")
	}
	if cfg.MaxConcurrentForwards <= 0 {
		return cfg, errors.New("max concurrent forwards must be > 0")
	}
	if err := ValidateTunnelSubdomain(cfg.Name); err != nil {
		return cfg, err
	}
	switch cfg.Transport {
	case "ws", "quic":
	default:
		return cfg, errors.New("transport must be one of: ws, quic")
	}
	if cfg.Password != "" && cfg.ProtectMode == "" {
		cfg.ProtectMode = access.ModeForm
	}
	cfg.Protect = cfg.ProtectMode != ""

	return cfg, nil
}

func splitCommaSeparated(value string) []string {
	var out []string
	for part := range strings.SplitSeq(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// NormalizeProtectFlagArgs rewrites --protect, --protect=true and
// --protect=false flag forms into --protect=<mode> equivalents.
func NormalizeProtectFlagArgs(args []string) []string {
	if len(args) == 0 {
		return args
	}
	out := make([]string, 0, len(args))
	for _, arg := range args {
		switch arg {
		case "--protect":
			out = append(out, "--protect="+access.ModeForm)
		case "--protect=true":
			out = append(out, "--protect="+access.ModeForm)
		case "--protect=false":
			out = append(out, "--protect=off")
		default:
			out = append(out, arg)
		}
	}
	return out
}

// ParseServerFlags parses CLI flags and env vars into a [ServerConfig].
func ParseServerFlags(args []string) (ServerConfig, error) {
	var envErrs []error
	bypassesJSON := EnvOrDefault("EXPOSE_BYPASSES", "")
	cfg := ServerConfig{
		ListenHTTPS:                     EnvOrDefault("EXPOSE_LISTEN_HTTPS", defaultServerHTTPSListen),
		ListenHTTP:                      EnvOrDefault("EXPOSE_LISTEN_HTTP_CHALLENGE", defaultServerHTTPChallengeListen),
		PprofListen:                     strings.TrimSpace(EnvOrDefault("EXPOSE_PPROF_LISTEN", "")),
		DBPath:                          EnvOrDefault("EXPOSE_DB_PATH", defaultServerDBPath),
		PublishDir:                      EnvOrDefault("EXPOSE_PUBLISH_DIR", ""),
		PublishMaxBytes:                 envInt64("EXPOSE_PUBLISH_MAX_BYTES", DefaultPublishMaxBytes, &envErrs),
		PublishMaxFiles:                 envInt("EXPOSE_PUBLISH_MAX_FILES", DefaultPublishMaxFiles, &envErrs),
		DBMaxOpenConns:                  envInt("EXPOSE_DB_MAX_OPEN_CONNS", 10, &envErrs),
		DBMaxIdleConns:                  envInt("EXPOSE_DB_MAX_IDLE_CONNS", 10, &envErrs),
		BaseDomain:                      EnvOrDefault("EXPOSE_DOMAIN", ""),
		APIKeyPepper:                    EnvOrDefault("EXPOSE_API_KEY_PEPPER", ""),
		AccessCookieSecret:              EnvOrDefault("EXPOSE_ACCESS_COOKIE_SECRET", ""),
		TLSMode:                         EnvOrDefault("EXPOSE_TLS_MODE", "auto"),
		CertCacheDir:                    EnvOrDefault("EXPOSE_CERT_CACHE_DIR", defaultServerCertCacheDir),
		TLSCertFile:                     EnvOrDefault("EXPOSE_TLS_CERT_FILE", ""),
		TLSKeyFile:                      EnvOrDefault("EXPOSE_TLS_KEY_FILE", ""),
		LogLevel:                        EnvOrDefault("EXPOSE_LOG_LEVEL", "info"),
		LogFormat:                       EnvOrDefault("EXPOSE_LOG_FORMAT", "text"),
		RequestTimeout:                  envDuration("EXPOSE_REQUEST_TIMEOUT", 30*time.Second, &envErrs),
		HTTPSWriteTimeout:               envDuration("EXPOSE_HTTPS_WRITE_TIMEOUT", 60*time.Second, &envErrs),
		MaxBodyBytes:                    10 * 1024 * 1024,
		ConnectTokenTTL:                 60 * time.Second,
		ClientPingTimeout:               defaultServerClientPingTimeout,
		HeartbeatCheckInterval:          defaultServerHeartbeatCheckInterval,
		CleanupInterval:                 defaultServerCleanupInterval,
		TunnelRetention:                 envDuration("EXPOSE_TUNNEL_RETENTION", DefaultTunnelRetention, &envErrs),
		WAFEnabled:                      envBool("EXPOSE_WAF_ENABLE", true, &envErrs),
		WAFAuditOnly:                    envBool("EXPOSE_WAF_AUDIT_ONLY", false, &envErrs),
		WAFBodyInspectLimit:             envInt64("EXPOSE_WAF_BODY_INSPECT_LIMIT", 16*1024, &envErrs),
		WAFMaxURILength:                 envInt("EXPOSE_WAF_MAX_URI_LENGTH", 0, &envErrs),
		WAFMaxHeaderCount:               envInt("EXPOSE_WAF_MAX_HEADER_COUNT", 0, &envErrs),
		WAFMaxHeaderBytes:               envInt("EXPOSE_WAF_MAX_HEADER_BYTES", 0, &envErrs),
		MaxPendingPerTunnel:             envInt("EXPOSE_MAX_PENDING_PER_TUNNEL", 128, &envErrs),
		MaxQueuedResponseBytes:          envInt64("EXPOSE_MAX_QUEUED_RESPONSE_BYTES", DefaultMaxQueuedResponseBytes, &envErrs),
		MaxQueuedResponseBytesPerTunnel: envInt64("EXPOSE_MAX_QUEUED_RESPONSE_BYTES_PER_TUNNEL", DefaultMaxQueuedResponseBytesPerTunnel, &envErrs),
		MaxRequestBytes:                 envInt64("EXPOSE_MAX_REQUEST_BYTES", 0, &envErrs),
		MaxResponseBytes:                envInt64("EXPOSE_MAX_RESPONSE_BYTES", 0, &envErrs),
		MaxStreamDuration:               envDuration("EXPOSE_MAX_STREAM_DURATION", 0, &envErrs),
		StreamIdleTimeout:               envDuration("EXPOSE_STREAM_IDLE_TIMEOUT", 0, &envErrs),
		PublicRateLimitRPS:              envInt("EXPOSE_PUBLIC_RATE_LIMIT_RPS", 0, &envErrs),
		PublicRateLimitBurst:            envInt("EXPOSE_PUBLIC_RATE_LIMIT_BURST", 0, &envErrs),
		ACMEIssueRatePerHour:            envInt("EXPOSE_ACME_ISSUE_RATE_PER_HOUR", 10, &envErrs),
		TrustedProxyCIDRs:               splitCommaSeparated(EnvOrDefault("EXPOSE_TRUSTED_PROXY_CIDRS", "")),
		RouteCacheTTL:                   envDuration("EXPOSE_ROUTE_CACHE_TTL", time.Minute, &envErrs),
		WAFCounterRetention:             envDuration("EXPOSE_WAF_COUNTER_RETENTION", time.Hour, &envErrs),
		PublicHTTP3:                     envBool("EXPOSE_PUBLIC_HTTP3", false, &envErrs),
		TURN:                            turnConfigFromEnv(&envErrs),

		PublishUploadIdleTimeout:          envDuration("EXPOSE_PUBLISH_UPLOAD_IDLE_TIMEOUT", DefaultPublishUploadIdleTimeout, &envErrs),
		PublishMaxConcurrentUploads:       envInt("EXPOSE_PUBLISH_MAX_CONCURRENT_UPLOADS", DefaultPublishMaxConcurrentUploads, &envErrs),
		PublishMaxConcurrentUploadsPerKey: envInt("EXPOSE_PUBLISH_MAX_CONCURRENT_UPLOADS_PER_KEY", DefaultPublishMaxConcurrentUploadsPerKey, &envErrs),
	}
	if err := errors.Join(envErrs...); err != nil {
		return cfg, err
	}

	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.StringVar(&bypassesJSON, "bypasses", bypassesJSON, "Server-only local service routes as a JSON array")
	cfg.TURN.registerFlags(fs)
	fs.StringVar(&cfg.ListenHTTPS, "listen", cfg.ListenHTTPS, "HTTPS listen address")
	fs.StringVar(&cfg.ListenHTTP, "http-challenge-listen", cfg.ListenHTTP, "HTTP-01 challenge listen address")
	fs.StringVar(&cfg.PprofListen, "pprof-listen", cfg.PprofListen, "Optional pprof listen address (e.g. 127.0.0.1:6060)")
	fs.StringVar(&cfg.DBPath, "db", cfg.DBPath, "SQLite database path")
	fs.StringVar(&cfg.PublishDir, "publish-dir", cfg.PublishDir, "Published site storage directory (default: <db path>.sites)")
	fs.Int64Var(&cfg.PublishMaxBytes, "publish-max-bytes", cfg.PublishMaxBytes, "Maximum total extracted bytes per published site (0 = unlimited)")
	fs.IntVar(&cfg.PublishMaxFiles, "publish-max-files", cfg.PublishMaxFiles, "Maximum files per published site, including explicit archive directories (0 = unlimited)")
	fs.DurationVar(&cfg.PublishUploadIdleTimeout, "publish-upload-idle-timeout", cfg.PublishUploadIdleTimeout, "Maximum wait for progress while reading a site upload")
	fs.IntVar(&cfg.PublishMaxConcurrentUploads, "publish-max-concurrent-uploads", cfg.PublishMaxConcurrentUploads, "Maximum active site uploads across all API keys")
	fs.IntVar(&cfg.PublishMaxConcurrentUploadsPerKey, "publish-max-concurrent-uploads-per-key", cfg.PublishMaxConcurrentUploadsPerKey, "Maximum active site uploads per API key")
	fs.Int64Var(&cfg.MaxQueuedResponseBytes, "max-queued-response-bytes", cfg.MaxQueuedResponseBytes, "Maximum retained streamed HTTP response queue bytes across multiplexed tunnels")
	fs.Int64Var(&cfg.MaxQueuedResponseBytesPerTunnel, "max-queued-response-bytes-per-tunnel", cfg.MaxQueuedResponseBytesPerTunnel, "Maximum retained streamed HTTP response queue bytes per multiplexed tunnel")
	fs.DurationVar(&cfg.RequestTimeout, "request-timeout", cfg.RequestTimeout, "Public request read, tunnel queue, and response header wait timeout")
	fs.Int64Var(&cfg.MaxRequestBytes, "max-request-bytes", cfg.MaxRequestBytes, "Maximum body bytes of one tunneled request (0 = unlimited)")
	fs.Int64Var(&cfg.MaxResponseBytes, "max-response-bytes", cfg.MaxResponseBytes, "Maximum body bytes of one tunneled response (0 = unlimited)")
	fs.DurationVar(&cfg.MaxStreamDuration, "max-stream-duration", cfg.MaxStreamDuration, "Maximum duration of one tunneled request or WebSocket (0 = unlimited)")
	fs.DurationVar(&cfg.StreamIdleTimeout, "stream-idle-timeout", cfg.StreamIdleTimeout, "Maximum pause in both directions once a response body started (0 = unlimited)")
	fs.DurationVar(&cfg.HTTPSWriteTimeout, "https-write-timeout", cfg.HTTPSWriteTimeout, "Public response write inactivity timeout")
	fs.IntVar(&cfg.DBMaxOpenConns, "db-max-open-conns", cfg.DBMaxOpenConns, "SQLite max open connections")
	fs.IntVar(&cfg.DBMaxIdleConns, "db-max-idle-conns", cfg.DBMaxIdleConns, "SQLite max idle connections")
	fs.StringVar(&cfg.BaseDomain, "domain", cfg.BaseDomain, "Public base domain, e.g. example.com")
	SecretVar(fs, &cfg.APIKeyPepper, "api-key-pepper", "API key hash pepper override")
	SecretVar(fs, &cfg.AccessCookieSecret, "access-cookie-secret", "Secret used to sign protected-route access cookies")
	fs.StringVar(&cfg.TLSMode, "tls-mode", cfg.TLSMode, "TLS mode: auto|dynamic|wildcard")
	fs.StringVar(&cfg.CertCacheDir, "cert-cache-dir", cfg.CertCacheDir, "TLS cert cache dir")
	fs.StringVar(&cfg.TLSCertFile, "tls-cert-file", cfg.TLSCertFile, "Static TLS cert PEM file (optional, DNS-01 wildcard)")
	fs.StringVar(&cfg.TLSKeyFile, "tls-key-file", cfg.TLSKeyFile, "Static TLS key PEM file (optional, DNS-01 wildcard)")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "Log level: debug|info|warn|error")
	fs.DurationVar(&cfg.TunnelRetention, "tunnel-retention", cfg.TunnelRetention, "Release offline tunnel hostnames after this inactivity period")
	fs.BoolVar(&cfg.PublicHTTP3, "public-http3", cfg.PublicHTTP3, "Advertise HTTP/3 (Alt-Svc) to browsers; public UDP must use the same port as TCP")
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if fs.NArg() > 0 {
		if fs.Arg(0) == "list" {
			return cfg, errors.New("use 'expose list' to list tunnels and published sites")
		}
		return cfg, fmt.Errorf("unexpected server argument %q (see expose server --help)", fs.Arg(0))
	}

	cfg.ListenHTTPS = normalizeListenAddr(cfg.ListenHTTPS)
	cfg.ListenHTTP = normalizeListenAddr(cfg.ListenHTTP)
	cfg.PprofListen = normalizeListenAddr(cfg.PprofListen)
	cfg.AccessCookieSecret = strings.TrimSpace(cfg.AccessCookieSecret)

	if strings.TrimSpace(cfg.BaseDomain) == "" {
		return cfg, errors.New("missing --domain or EXPOSE_DOMAIN")
	}
	if err := ValidateDomainHost(cfg.BaseDomain); err != nil {
		return cfg, err
	}
	cfg.BaseDomain = normalizeDomainHost(cfg.BaseDomain)
	var err error
	cfg.Bypasses, err = parseServerBypasses(bypassesJSON, cfg.BaseDomain)
	if err != nil {
		return cfg, err
	}
	cfg.TLSMode = normalizeLowerOrDefault(cfg.TLSMode, "auto")
	switch cfg.TLSMode {
	case "auto", "dynamic", "wildcard":
	default:
		return cfg, errors.New("tls mode must be one of: auto, dynamic, wildcard")
	}
	if cfg.ClientPingTimeout <= 0 {
		return cfg, errors.New("client ping timeout must be > 0")
	}
	if cfg.HeartbeatCheckInterval <= 0 {
		return cfg, errors.New("heartbeat check interval must be > 0")
	}
	if cfg.CleanupInterval <= 0 {
		return cfg, errors.New("cleanup interval must be > 0")
	}
	if cfg.TunnelRetention <= 0 {
		return cfg, errors.New("tunnel retention must be > 0")
	}
	if cfg.PublishMaxBytes < 0 {
		return cfg, errors.New("publish max bytes must be >= 0")
	}
	if cfg.PublishMaxFiles < 0 {
		return cfg, errors.New("publish max files must be >= 0")
	}
	if cfg.PublishUploadIdleTimeout <= 0 {
		return cfg, errors.New("publish upload idle timeout must be > 0")
	}
	if cfg.PublishMaxConcurrentUploads <= 0 || cfg.PublishMaxConcurrentUploadsPerKey <= 0 {
		return cfg, errors.New("publish concurrent upload limits must be > 0")
	}
	if cfg.DBMaxOpenConns <= 0 {
		return cfg, errors.New("db max open conns must be > 0")
	}
	if cfg.DBMaxIdleConns <= 0 {
		return cfg, errors.New("db max idle conns must be > 0")
	}
	if cfg.DBMaxIdleConns > cfg.DBMaxOpenConns {
		return cfg, errors.New("db max idle conns must be <= db max open conns")
	}
	if cfg.MaxPendingPerTunnel <= 0 {
		return cfg, errors.New("max pending per tunnel must be > 0")
	}
	if cfg.MaxQueuedResponseBytes <= 0 || cfg.MaxQueuedResponseBytesPerTunnel <= 0 {
		return cfg, errors.New("queued response byte limits must be > 0")
	}
	if cfg.RequestTimeout <= 0 || cfg.HTTPSWriteTimeout <= 0 {
		return cfg, errors.New("request and HTTPS write timeouts must be > 0")
	}
	if cfg.MaxRequestBytes < 0 || cfg.MaxResponseBytes < 0 {
		return cfg, errors.New("max request and response bytes must be >= 0")
	}
	if cfg.MaxStreamDuration < 0 || cfg.StreamIdleTimeout < 0 {
		return cfg, errors.New("max stream duration and stream idle timeout must be >= 0")
	}
	if cfg.WAFBodyInspectLimit < 0 {
		return cfg, errors.New("waf body inspect limit must be >= 0")
	}
	if cfg.PublicRateLimitRPS < 0 {
		return cfg, errors.New("public rate limit rps must be >= 0")
	}
	if cfg.PublicRateLimitBurst < 0 {
		return cfg, errors.New("public rate limit burst must be >= 0")
	}
	if cfg.PublicRateLimitRPS == 0 && cfg.PublicRateLimitBurst > 0 {
		return cfg, errors.New("public rate limit burst requires public rate limit rps > 0")
	}
	if cfg.PublicRateLimitRPS > 0 && cfg.PublicRateLimitBurst == 0 {
		cfg.PublicRateLimitBurst = cfg.PublicRateLimitRPS * 2
	}
	if cfg.ACMEIssueRatePerHour < 0 {
		return cfg, errors.New("acme issue rate per hour must be >= 0")
	}
	for _, cidr := range cfg.TrustedProxyCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return cfg, fmt.Errorf("invalid trusted proxy cidr %q: %w", cidr, err)
		}
	}
	if cfg.RouteCacheTTL <= 0 {
		return cfg, errors.New("route cache ttl must be > 0")
	}
	if cfg.WAFCounterRetention <= 0 {
		return cfg, errors.New("waf counter retention must be > 0")
	}
	if err := cfg.TURN.normalizeAndValidate(cfg.BaseDomain); err != nil {
		return cfg, err
	}

	return cfg, nil
}
func normalizeClientTransport(v string) string {
	return normalizeLowerOrDefault(v, "ws")
}

func EnvOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// SecretVar defines a string flag for a secret, with *p as its default. Unlike
// flag.StringVar it keeps the default, often loaded from .env, out of the usage
// text, which --help and every mistyped flag print.
func SecretVar(fs *flag.FlagSet, p *string, name, usage string) {
	fs.StringVar(p, name, *p, usage)
	fs.Lookup(name).DefValue = ""
}

// envInt, envInt64, envDuration, and envBool are the strict variants used by
// flag parsing: a set-but-unparsable value records an error instead of being
// silently replaced by the default (a typo in EXPOSE_PUBLIC_RATE_LIMIT_RPS
// must not silently disable rate limiting).
func envInt(key string, def int, errs *[]error) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("invalid %s=%q: expected an integer", key, v))
		return def
	}
	return n
}

func envInt64(key string, def int64, errs *[]error) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("invalid %s=%q: expected an integer", key, v))
		return def
	}
	return n
}

func envDuration(key string, def time.Duration, errs *[]error) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("invalid %s=%q: expected a duration like 30s or 5m", key, v))
		return def
	}
	return d
}

func envBool(key string, def bool, errs *[]error) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return def
	}
	switch v {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		*errs = append(*errs, fmt.Errorf("invalid %s=%q: expected true or false", key, v))
		return def
	}
}

func EnvIntOrDefault(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func EnvInt64OrDefault(key string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func EnvDurationOrDefault(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}

func trimOrDefault(v, def string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return def
	}
	return v
}

func EnvBoolOrDefault(key string, def bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return def
	}
	switch v {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return def
	}
}

func normalizeLowerOrDefault(v, def string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" {
		return def
	}
	return v
}

// normalizeListenAddr accepts a listen address in several forms and returns
// a canonical "host:port" (or ":port") string suitable for net.Listen:
//
//	"10443"           → ":10443"
//	":10443"          → ":10443"
//	"0.0.0.0:10443"   → "0.0.0.0:10443"
//	"[::1]:10443"     → "[::1]:10443"
func normalizeListenAddr(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return v
	}
	// Already contains a colon that is part of host:port - leave as-is,
	// but if the entire value is digits-only it's a bare port number.
	if isAllDigits(v) {
		return ":" + v
	}
	if strings.HasPrefix(v, ":") {
		return v // e.g. ":10443"
	}
	// Could be "host:port" or an IPv6 bracketed address - pass through.
	return v
}

func isAllDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}

func normalizeDomainHost(v string) string {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return ""
	}
	if !strings.Contains(v, "://") {
		v = "https://" + v
	}
	u, err := url.Parse(v)
	if err != nil {
		return netutil.NormalizeHost(v)
	}
	if u.Host == "" {
		return netutil.NormalizeHost(u.Path)
	}
	return netutil.NormalizeHost(u.Host)
}

func NormalizeTunnelSubdomain(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}

func ValidateTunnelSubdomain(v string) error {
	v = NormalizeTunnelSubdomain(v)
	if v == "" {
		return nil
	}
	if strings.Contains(v, "://") {
		return errors.New("domain must be a hostname, not a URL")
	}
	if err := validateHostnameSyntax(v); err != nil {
		return fmtSubdomainError(err)
	}
	return nil
}

func ValidateDomainHost(v string) error {
	raw := strings.TrimSpace(v)
	if raw == "" {
		return errors.New("domain is required")
	}
	for _, r := range raw {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return errors.New("domain must not contain whitespace")
		}
	}
	v = normalizeDomainHost(raw)
	if ip := net.ParseIP(v); ip != nil {
		return nil
	}
	if v == "localhost" {
		return nil
	}
	if err := validateHostnameSyntax(v); err != nil {
		return fmtDomainError(err)
	}
	return nil
}

func validateHostnameSyntax(v string) error {
	if len(v) > 253 {
		return errors.New("must be at most 253 characters")
	}
	labels := strings.SplitSeq(v, ".")
	for label := range labels {
		if label == "" {
			return errors.New("must not contain empty labels")
		}
		if len(label) > 63 {
			return errors.New("labels must be at most 63 characters")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("labels must not start or end with '-'")
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z':
			case r >= '0' && r <= '9':
			case r == '-':
			default:
				return errors.New("must contain only letters, digits, dots, and '-'")
			}
		}
	}
	return nil
}

func fmtSubdomainError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New("domain " + err.Error())
}

func fmtDomainError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New("domain " + err.Error())
}
