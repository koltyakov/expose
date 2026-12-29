package config

import (
	"strings"
	"testing"
	"time"
)

func TestNormalizeDomainHost(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"example.com":                 "example.com",
		"https://example.com/path":    "example.com",
		"http://EXAMPLE.com:443/abc":  "example.com",
		"  sub.example.com.  ":        "sub.example.com",
		"https://[2001:db8::1]:10443": "2001:db8::1",
	}

	for in, want := range tests {
		if got := normalizeDomainHost(in); got != want {
			t.Fatalf("normalizeDomainHost(%q): got %q, want %q", in, got, want)
		}
	}
}

func TestServerRejectsUnexpectedArguments(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"list"}, "use 'expose list'"},
		{[]string{"--domain=example.com", "typo"}, `unexpected server argument "typo"`},
	} {
		if _, err := ParseServerFlags(tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ParseServerFlags(%q): got %v, want error containing %q", tc.args, err, tc.want)
		}
	}
}

func TestTunnelRetentionConfig(t *testing.T) {
	t.Setenv("EXPOSE_TUNNEL_RETENTION", "")
	cfg, err := ParseServerFlags([]string{"--domain=example.com"})
	if err != nil || cfg.TunnelRetention != 24*time.Hour {
		t.Fatalf("default retention: %s, %v", cfg.TunnelRetention, err)
	}
	t.Setenv("EXPOSE_TUNNEL_RETENTION", "168h")
	cfg, err = ParseServerFlags([]string{"--domain=example.com"})
	if err != nil || cfg.TunnelRetention != 168*time.Hour {
		t.Fatalf("env retention: %s, %v", cfg.TunnelRetention, err)
	}
	cfg, err = ParseServerFlags([]string{"--domain=example.com", "--tunnel-retention=48h"})
	if err != nil || cfg.TunnelRetention != 48*time.Hour {
		t.Fatalf("flag retention: %s, %v", cfg.TunnelRetention, err)
	}
	for _, value := range []string{"0", "-1h", "invalid"} {
		t.Setenv("EXPOSE_TUNNEL_RETENTION", value)
		if _, err := ParseServerFlags([]string{"--domain=example.com"}); err == nil {
			t.Fatalf("accepted invalid retention %q", value)
		}
	}
	t.Setenv("EXPOSE_TUNNEL_RETENTION", "")
	for _, value := range []string{"0", "-1h"} {
		if _, err := ParseServerFlags([]string{"--domain=example.com", "--tunnel-retention=" + value}); err == nil {
			t.Fatalf("accepted invalid retention flag %q", value)
		}
	}
}

func TestPublishLimitConfig(t *testing.T) {
	names := []string{"EXPOSE_PUBLISH_MAX_BYTES", "EXPOSE_PUBLISH_MAX_FILES"}
	flags := []string{"--publish-max-bytes", "--publish-max-files"}
	for _, name := range names {
		t.Setenv(name, "")
	}
	cfg, err := ParseServerFlags([]string{"--domain=example.com"})
	if err != nil || cfg.PublishMaxBytes != 0 || cfg.PublishMaxFiles != 20_000 {
		t.Fatalf("default limits: %d, %d, %v", cfg.PublishMaxBytes, cfg.PublishMaxFiles, err)
	}
	t.Setenv(names[0], "26214400")
	t.Setenv(names[1], "25000")
	cfg, err = ParseServerFlags([]string{"--domain=example.com"})
	if err != nil || cfg.PublishMaxBytes != 25<<20 || cfg.PublishMaxFiles != 25000 {
		t.Fatalf("env limits: %d, %d, %v", cfg.PublishMaxBytes, cfg.PublishMaxFiles, err)
	}
	cfg, err = ParseServerFlags([]string{"--domain=example.com", "--publish-max-bytes=5242880", "--publish-max-files=10"})
	if err != nil || cfg.PublishMaxBytes != 5<<20 || cfg.PublishMaxFiles != 10 {
		t.Fatalf("flag limits: %d, %d, %v", cfg.PublishMaxBytes, cfg.PublishMaxFiles, err)
	}
	cfg, err = ParseServerFlags([]string{"--domain=example.com", "--publish-max-bytes=0", "--publish-max-files=0"})
	if err != nil || cfg.PublishMaxBytes != 0 || cfg.PublishMaxFiles != 0 {
		t.Fatalf("flags did not disable limits: %d, %d, %v", cfg.PublishMaxBytes, cfg.PublishMaxFiles, err)
	}
	for i, name := range names {
		for _, value := range []string{"-1", "invalid", "9223372036854775808"} {
			t.Setenv(name, value)
			if _, err := ParseServerFlags([]string{"--domain=example.com"}); err == nil {
				t.Fatalf("accepted %s=%q", name, value)
			}
			t.Setenv(name, "0")
			if _, err := ParseServerFlags([]string{"--domain=example.com", flags[i] + "=" + value}); err == nil {
				t.Fatalf("accepted %s=%q", flags[i], value)
			}
		}
	}
}

func TestPublishUploadBoundsConfig(t *testing.T) {
	names := []string{
		"EXPOSE_PUBLISH_UPLOAD_IDLE_TIMEOUT",
		"EXPOSE_PUBLISH_MAX_CONCURRENT_UPLOADS",
		"EXPOSE_PUBLISH_MAX_CONCURRENT_UPLOADS_PER_KEY",
	}
	for _, name := range names {
		t.Setenv(name, "")
	}
	cfg, err := ParseServerFlags([]string{"--domain=example.com"})
	if err != nil || cfg.PublishUploadIdleTimeout != 30*time.Second || cfg.PublishMaxConcurrentUploads != 8 || cfg.PublishMaxConcurrentUploadsPerKey != 2 {
		t.Fatalf("default upload bounds: %+v, %v", cfg, err)
	}
	t.Setenv(names[0], "2m")
	t.Setenv(names[1], "12")
	t.Setenv(names[2], "3")
	cfg, err = ParseServerFlags([]string{"--domain=example.com"})
	if err != nil || cfg.PublishUploadIdleTimeout != 2*time.Minute || cfg.PublishMaxConcurrentUploads != 12 || cfg.PublishMaxConcurrentUploadsPerKey != 3 {
		t.Fatalf("env upload bounds: %+v, %v", cfg, err)
	}
	cfg, err = ParseServerFlags([]string{"--domain=example.com", "--publish-upload-idle-timeout=45s", "--publish-max-concurrent-uploads=4", "--publish-max-concurrent-uploads-per-key=1"})
	if err != nil || cfg.PublishUploadIdleTimeout != 45*time.Second || cfg.PublishMaxConcurrentUploads != 4 || cfg.PublishMaxConcurrentUploadsPerKey != 1 {
		t.Fatalf("flag upload bounds: %+v, %v", cfg, err)
	}
	flags := []string{"publish-upload-idle-timeout", "publish-max-concurrent-uploads", "publish-max-concurrent-uploads-per-key"}
	for i, name := range names {
		for _, value := range []string{"0", "-1", "invalid"} {
			if i == 0 && value == "-1" {
				value = "-1s"
			}
			t.Setenv(name, value)
			if _, err := ParseServerFlags([]string{"--domain=example.com"}); err == nil {
				t.Fatalf("accepted %s=%q", name, value)
			}
			t.Setenv(name, "")
			if _, err := ParseServerFlags([]string{"--domain=example.com", "--" + flags[i] + "=" + value}); err == nil {
				t.Fatalf("accepted --%s=%s", flags[i], value)
			}
		}
	}
}

func TestQueuedResponseByteLimitConfig(t *testing.T) {
	for _, name := range []string{"EXPOSE_MAX_QUEUED_RESPONSE_BYTES", "EXPOSE_MAX_QUEUED_RESPONSE_BYTES_PER_TUNNEL"} {
		t.Setenv(name, "")
	}
	cfg, err := ParseServerFlags([]string{"--domain=example.com"})
	if err != nil || cfg.MaxQueuedResponseBytes != 128<<20 || cfg.MaxQueuedResponseBytesPerTunnel != 32<<20 {
		t.Fatalf("default response budgets: %+v, %v", cfg, err)
	}
	t.Setenv("EXPOSE_MAX_QUEUED_RESPONSE_BYTES", "4096")
	t.Setenv("EXPOSE_MAX_QUEUED_RESPONSE_BYTES_PER_TUNNEL", "2048")
	cfg, err = ParseServerFlags([]string{"--domain=example.com", "--max-queued-response-bytes=8192"})
	if err != nil || cfg.MaxQueuedResponseBytes != 8192 || cfg.MaxQueuedResponseBytesPerTunnel != 2048 {
		t.Fatalf("configured response budgets: %+v, %v", cfg, err)
	}
	for _, name := range []string{"EXPOSE_MAX_QUEUED_RESPONSE_BYTES", "EXPOSE_MAX_QUEUED_RESPONSE_BYTES_PER_TUNNEL"} {
		for _, value := range []string{"0", "-1", "bad"} {
			t.Setenv(name, value)
			if _, err := ParseServerFlags([]string{"--domain=example.com"}); err == nil {
				t.Fatalf("accepted %s=%q", name, value)
			}
		}
		t.Setenv(name, "4096")
	}
}

// Tunneled transfers are unlimited unless the operator sets a limit.
func TestTransferLimitConfig(t *testing.T) {
	limits := func(cfg ServerConfig) [4]int64 {
		return [4]int64{cfg.MaxRequestBytes, cfg.MaxResponseBytes, int64(cfg.MaxStreamDuration), int64(cfg.StreamIdleTimeout)}
	}
	env := map[string]string{
		"EXPOSE_MAX_REQUEST_BYTES":   "1000",
		"EXPOSE_MAX_RESPONSE_BYTES":  "2000",
		"EXPOSE_MAX_STREAM_DURATION": "1h",
		"EXPOSE_STREAM_IDLE_TIMEOUT": "5m",
	}
	for name := range env {
		t.Setenv(name, "")
	}
	cfg, err := ParseServerFlags([]string{"--domain=example.com"})
	if err != nil || limits(cfg) != [4]int64{} {
		t.Fatalf("defaults %v, %v; want no limits", limits(cfg), err)
	}
	for name, value := range env {
		t.Setenv(name, value)
	}
	cfg, err = ParseServerFlags([]string{"--domain=example.com"})
	if want := [4]int64{1000, 2000, int64(time.Hour), int64(5 * time.Minute)}; err != nil || limits(cfg) != want {
		t.Fatalf("from the environment: %v, %v; want %v", limits(cfg), err, want)
	}
	cfg, err = ParseServerFlags([]string{"--domain=example.com", "--max-request-bytes=1", "--max-response-bytes=0", "--max-stream-duration=2s", "--stream-idle-timeout=0"})
	if want := [4]int64{1, 0, int64(2 * time.Second), 0}; err != nil || limits(cfg) != want {
		t.Fatalf("from flags: %v, %v; want %v", limits(cfg), err, want)
	}
	for name, value := range env {
		for _, invalid := range []string{"-1", "-1s", "bad"} {
			t.Setenv(name, invalid)
			if _, err := ParseServerFlags([]string{"--domain=example.com"}); err == nil {
				t.Errorf("accepted %s=%q", name, invalid)
			}
		}
		t.Setenv(name, value)
	}
}

func TestPublicInactivityTimeoutConfig(t *testing.T) {
	t.Setenv("EXPOSE_REQUEST_TIMEOUT", "2m")
	t.Setenv("EXPOSE_HTTPS_WRITE_TIMEOUT", "45s")
	cfg, err := ParseServerFlags([]string{"--domain=example.com"})
	if err != nil || cfg.RequestTimeout != 2*time.Minute || cfg.HTTPSWriteTimeout != 45*time.Second {
		t.Fatalf("env timeouts: %+v, %v", cfg, err)
	}
	cfg, err = ParseServerFlags([]string{"--domain=example.com", "--request-timeout=10s", "--https-write-timeout=20s"})
	if err != nil || cfg.RequestTimeout != 10*time.Second || cfg.HTTPSWriteTimeout != 20*time.Second {
		t.Fatalf("flag timeouts: %+v, %v", cfg, err)
	}
	for _, name := range []string{"EXPOSE_REQUEST_TIMEOUT", "EXPOSE_HTTPS_WRITE_TIMEOUT"} {
		for _, value := range []string{"0", "-1s", "bad"} {
			t.Setenv(name, value)
			if _, err := ParseServerFlags([]string{"--domain=example.com"}); err == nil {
				t.Fatalf("accepted %s=%q", name, value)
			}
		}
		t.Setenv(name, "30s")
	}
}

func TestParseClientFlagsPasswordSourcesAndTrim(t *testing.T) {
	t.Setenv("EXPOSE_PASSWORD", " from-env ")

	cfg, err := ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Password != "from-env" {
		t.Fatalf("expected trimmed env password, got %q", cfg.Password)
	}
}

func TestParseClientFlagsTransportDefaultsAndValidation(t *testing.T) {
	cfg, err := ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != "ws" {
		t.Fatalf("expected default transport ws, got %q", cfg.Transport)
	}

	cfg, err = ParseClientFlags([]string{"--port", "8080", "--transport", "quic"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != "quic" {
		t.Fatalf("expected transport quic, got %q", cfg.Transport)
	}

	if _, err := ParseClientFlags([]string{"--port", "8080", "--transport", "bogus"}); err == nil {
		t.Fatal("expected invalid transport error")
	}
}

func TestParseClientFlagsWAFIgnorePaths(t *testing.T) {
	t.Setenv("EXPOSE_WAF_IGNORE_PATHS", "/from-env,/cache")
	cfg, err := ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(cfg.WAFIgnorePaths, ","), "/from-env,/cache"; got != want {
		t.Fatalf("WAFIgnorePaths = %q, want %q", got, want)
	}
}

func TestParseClientFlagsRejectsWAFIgnorePathFlag(t *testing.T) {
	if _, err := ParseClientFlags([]string{"--port", "8080", "--waf-ignore-path", "/generated"}); err == nil {
		t.Fatal("expected WAF ignore paths to be environment-only")
	}
}

func TestParseClientFlagsPasswordLengthValidation(t *testing.T) {
	t.Setenv("EXPOSE_PASSWORD", strings.Repeat("a", 257))
	_, err := ParseClientFlags([]string{"--port", "8080"})
	if err == nil {
		t.Fatal("expected password length validation error")
	}
}

func TestParseClientFlagsProtectFlag(t *testing.T) {
	cfg, err := ParseClientFlags([]string{"--port", "8080", "--protect"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Protect {
		t.Fatal("expected --protect to enable protection")
	}
	if cfg.ProtectMode != "form" {
		t.Fatalf("expected --protect to default to form mode, got %q", cfg.ProtectMode)
	}
}

func TestParseClientFlagsRejectsInvalidDomain(t *testing.T) {
	if _, err := ParseClientFlags([]string{"--port", "8080", "--domain", "incorrect one"}); err == nil {
		t.Fatal("expected invalid domain error")
	}
}

func TestParseClientFlagsProtectBasicMode(t *testing.T) {
	cfg, err := ParseClientFlags([]string{"--port", "8080", "--protect=basic"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Protect {
		t.Fatal("expected --protect=basic to enable protection")
	}
	if cfg.ProtectMode != "basic" {
		t.Fatalf("expected basic mode, got %q", cfg.ProtectMode)
	}
}

func TestParseClientFlagsProtectUpstreamBasic(t *testing.T) {
	t.Setenv("EXPOSE_USER", "operator")
	t.Setenv("EXPOSE_PASSWORD", strings.Repeat("x", 257))
	cfg, err := ParseClientFlags([]string{"--port", "8080", "--protect=upstream-basic"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Protect || cfg.ProtectMode != "upstream-basic" || cfg.User != "" || cfg.Password != "" {
		t.Fatalf("delegation must not use edge credentials: %+v", cfg)
	}
}

func TestParseClientFlagsPasswordEnablesProtect(t *testing.T) {
	t.Setenv("EXPOSE_PASSWORD", "abc")
	cfg, err := ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Protect {
		t.Fatal("expected password to imply protection enabled")
	}
	if cfg.ProtectMode != "form" {
		t.Fatalf("expected password to imply form mode, got %q", cfg.ProtectMode)
	}
}

func TestNormalizeListenAddr(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want string
	}{
		{"10443", ":10443"},
		{":10443", ":10443"},
		{"0.0.0.0:10443", "0.0.0.0:10443"},
		{"[::1]:10443", "[::1]:10443"},
		{"443", ":443"},
		{":443", ":443"},
		{"  10443  ", ":10443"},
		{"", ""},
		{"localhost:8080", "localhost:8080"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got := normalizeListenAddr(tt.in)
			if got != tt.want {
				t.Errorf("normalizeListenAddr(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseServerFlagsListenNormalization(t *testing.T) {
	t.Setenv("EXPOSE_LISTEN_HTTPS", "10443")
	t.Setenv("EXPOSE_LISTEN_HTTP_CHALLENGE", "10080")

	cfg, err := ParseServerFlags([]string{"--domain", "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenHTTPS != ":10443" {
		t.Fatalf("expected :10443, got %q", cfg.ListenHTTPS)
	}
	if cfg.ListenHTTP != ":10080" {
		t.Fatalf("expected :10080, got %q", cfg.ListenHTTP)
	}
}

func TestParseServerFlagsRejectsInvalidDomain(t *testing.T) {
	if _, err := ParseServerFlags([]string{"--domain", "bad domain"}); err == nil {
		t.Fatal("expected invalid server domain error")
	}
}

func TestParseClientFlagsUserDefaultAndOverride(t *testing.T) {
	cfg, err := ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.User != "admin" {
		t.Fatalf("expected default user admin, got %q", cfg.User)
	}

	t.Setenv("EXPOSE_USER", "alice")
	cfg, err = ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.User != "alice" {
		t.Fatalf("expected EXPOSE_USER override, got %q", cfg.User)
	}

	t.Setenv("EXPOSE_USER", "")
	cfg, err = ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.User != "admin" {
		t.Fatalf("expected empty EXPOSE_USER to fallback to admin, got %q", cfg.User)
	}
}

func TestParseClientFlagsMaxConcurrentForwardsFromEnv(t *testing.T) {
	t.Setenv("EXPOSE_MAX_CONCURRENT_FORWARDS", "64")

	cfg, err := ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxConcurrentForwards != 64 {
		t.Fatalf("expected max concurrent forwards 64, got %d", cfg.MaxConcurrentForwards)
	}
}

func TestParseClientFlagsMaxConcurrentForwardsDefault(t *testing.T) {
	cfg, err := ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxConcurrentForwards != 128 {
		t.Fatalf("expected default max concurrent forwards 128, got %d", cfg.MaxConcurrentForwards)
	}
}

func TestParseClientFlagsPprofListenFromEnv(t *testing.T) {
	t.Setenv("EXPOSE_PPROF_LISTEN", "127.0.0.1:6060")

	cfg, err := ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PprofListen != "127.0.0.1:6060" {
		t.Fatalf("expected pprof listen 127.0.0.1:6060, got %q", cfg.PprofListen)
	}
}

func TestParseServerFlagsAdvancedTunablesFromEnv(t *testing.T) {
	t.Setenv("EXPOSE_DB_MAX_OPEN_CONNS", "24")
	t.Setenv("EXPOSE_DB_MAX_IDLE_CONNS", "12")
	t.Setenv("EXPOSE_MAX_PENDING_PER_TUNNEL", "96")
	t.Setenv("EXPOSE_ROUTE_CACHE_TTL", "2m")
	t.Setenv("EXPOSE_WAF_COUNTER_RETENTION", "30m")
	t.Setenv("EXPOSE_PPROF_LISTEN", "127.0.0.1:6060")
	t.Setenv("EXPOSE_ACCESS_COOKIE_SECRET", "cookie-secret")

	cfg, err := ParseServerFlags([]string{"--domain", "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxPendingPerTunnel != 96 {
		t.Fatalf("expected max pending per tunnel 96, got %d", cfg.MaxPendingPerTunnel)
	}
	if cfg.DBMaxOpenConns != 24 {
		t.Fatalf("expected db max open conns 24, got %d", cfg.DBMaxOpenConns)
	}
	if cfg.DBMaxIdleConns != 12 {
		t.Fatalf("expected db max idle conns 12, got %d", cfg.DBMaxIdleConns)
	}
	if cfg.RouteCacheTTL != 2*time.Minute {
		t.Fatalf("expected route cache ttl 2m, got %s", cfg.RouteCacheTTL)
	}
	if cfg.WAFCounterRetention != 30*time.Minute {
		t.Fatalf("expected waf counter retention 30m, got %s", cfg.WAFCounterRetention)
	}
	if cfg.PprofListen != "127.0.0.1:6060" {
		t.Fatalf("expected pprof listen 127.0.0.1:6060, got %q", cfg.PprofListen)
	}
	if cfg.AccessCookieSecret != "cookie-secret" {
		t.Fatalf("expected access cookie secret from env, got %q", cfg.AccessCookieSecret)
	}
}

func TestParseServerFlagsMaxPendingPerTunnelDefault(t *testing.T) {
	cfg, err := ParseServerFlags([]string{"--domain", "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxPendingPerTunnel != 128 {
		t.Fatalf("expected default max pending per tunnel 128, got %d", cfg.MaxPendingPerTunnel)
	}
}

func TestParseServerFlagsWAFAndPublicRateLimitFromEnv(t *testing.T) {
	t.Setenv("EXPOSE_WAF_AUDIT_ONLY", "true")
	t.Setenv("EXPOSE_WAF_BODY_INSPECT_LIMIT", "32768")
	t.Setenv("EXPOSE_PUBLIC_RATE_LIMIT_RPS", "12")
	t.Setenv("EXPOSE_PUBLIC_RATE_LIMIT_BURST", "24")

	cfg, err := ParseServerFlags([]string{"--domain", "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.WAFAuditOnly {
		t.Fatal("expected WAF audit-only mode to be enabled")
	}
	if cfg.WAFBodyInspectLimit != 32768 {
		t.Fatalf("expected WAF body inspect limit 32768, got %d", cfg.WAFBodyInspectLimit)
	}
	if cfg.PublicRateLimitRPS != 12 {
		t.Fatalf("expected public rate limit rps 12, got %d", cfg.PublicRateLimitRPS)
	}
	if cfg.PublicRateLimitBurst != 24 {
		t.Fatalf("expected public rate limit burst 24, got %d", cfg.PublicRateLimitBurst)
	}
}

func TestParseServerFlagsDefaultsPublicRateLimitBurst(t *testing.T) {
	t.Setenv("EXPOSE_PUBLIC_RATE_LIMIT_RPS", "7")

	cfg, err := ParseServerFlags([]string{"--domain", "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PublicRateLimitBurst != 14 {
		t.Fatalf("expected derived public rate limit burst 14, got %d", cfg.PublicRateLimitBurst)
	}
}

func TestParseServerFlagsRejectsInvalidWAFAndPublicRateLimits(t *testing.T) {
	t.Setenv("EXPOSE_WAF_BODY_INSPECT_LIMIT", "-1")
	if _, err := ParseServerFlags([]string{"--domain", "example.com"}); err == nil {
		t.Fatal("expected negative WAF body inspect limit to fail")
	}

	t.Setenv("EXPOSE_WAF_BODY_INSPECT_LIMIT", "1024")
	t.Setenv("EXPOSE_PUBLIC_RATE_LIMIT_RPS", "0")
	t.Setenv("EXPOSE_PUBLIC_RATE_LIMIT_BURST", "5")
	if _, err := ParseServerFlags([]string{"--domain", "example.com"}); err == nil {
		t.Fatal("expected public rate limit burst without rps to fail")
	}
}

func TestParseServerFlagsRejectsRemovedQUICFlags(t *testing.T) {
	if _, err := ParseServerFlags([]string{"--domain", "example.com", "--quic-listen", ":443"}); err == nil {
		t.Fatal("expected removed --quic-listen flag to fail parsing")
	}
	if _, err := ParseServerFlags([]string{"--domain", "example.com", "--quic-advertise-authority", "quic.example.com:443"}); err == nil {
		t.Fatal("expected removed --quic-advertise-authority flag to fail parsing")
	}
}

func TestParseServerFlagsRejectsInvalidEnvValues(t *testing.T) {
	t.Setenv("EXPOSE_DOMAIN", "example.com")
	t.Setenv("EXPOSE_PUBLIC_RATE_LIMIT_RPS", "1O0") // letter O typo
	if _, err := ParseServerFlags(nil); err == nil || !strings.Contains(err.Error(), "EXPOSE_PUBLIC_RATE_LIMIT_RPS") {
		t.Fatalf("ParseServerFlags(bad int) error = %v, want invalid env error", err)
	}
	t.Setenv("EXPOSE_PUBLIC_RATE_LIMIT_RPS", "")

	t.Setenv("EXPOSE_WAF_ENABLE", "ture")
	if _, err := ParseServerFlags(nil); err == nil || !strings.Contains(err.Error(), "EXPOSE_WAF_ENABLE") {
		t.Fatalf("ParseServerFlags(bad bool) error = %v, want invalid env error", err)
	}
	t.Setenv("EXPOSE_WAF_ENABLE", "")

	t.Setenv("EXPOSE_ROUTE_CACHE_TTL", "sixty")
	if _, err := ParseServerFlags(nil); err == nil || !strings.Contains(err.Error(), "EXPOSE_ROUTE_CACHE_TTL") {
		t.Fatalf("ParseServerFlags(bad duration) error = %v, want invalid env error", err)
	}
}

func TestParseClientFlagsRejectsInvalidEnvValues(t *testing.T) {
	t.Setenv("EXPOSE_PORT", "80eighty")
	if _, err := ParseClientFlags(nil); err == nil || !strings.Contains(err.Error(), "EXPOSE_PORT") {
		t.Fatalf("ParseClientFlags(bad port) error = %v, want invalid env error", err)
	}
}

func TestParseServerFlagsPublicHTTP3IsOptIn(t *testing.T) {
	cfg, err := ParseServerFlags([]string{"--domain", "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PublicHTTP3 {
		t.Fatal("HTTP/3 must not be advertised unless the operator opts in")
	}

	t.Setenv("EXPOSE_PUBLIC_HTTP3", "true")
	cfg, err = ParseServerFlags([]string{"--domain", "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.PublicHTTP3 {
		t.Fatal("expected EXPOSE_PUBLIC_HTTP3 to enable the advertisement")
	}
	cfg, err = ParseServerFlags([]string{"--domain", "example.com", "--public-http3=false"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PublicHTTP3 {
		t.Fatal("expected the flag to override the environment")
	}
}

func TestParseClientFlagsLogLevel(t *testing.T) {
	t.Setenv("EXPOSE_LOG_LEVEL", "")
	cfg, err := ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogLevel != "info" {
		t.Fatalf("default LogLevel = %q, want info", cfg.LogLevel)
	}
	t.Setenv("EXPOSE_LOG_LEVEL", " WARN ")
	if cfg, err = ParseClientFlags([]string{"--port", "8080"}); err != nil || cfg.LogLevel != "warn" {
		t.Fatalf("env LogLevel = %q, %v; want warn", cfg.LogLevel, err)
	}
	if cfg, err = ParseClientFlags([]string{"--port", "8080", "--log-level", "error"}); err != nil || cfg.LogLevel != "error" {
		t.Fatalf("flag LogLevel = %q, %v; want error", cfg.LogLevel, err)
	}
}

func TestParseClientFlagsAgentOutputOptions(t *testing.T) {
	t.Setenv("EXPOSE_LOG_FORMAT", "")
	t.Setenv("EXPOSE_LOG_REQUESTS", "")
	cfg, err := ParseClientFlags([]string{"--port", "8080"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogFormat != "text" || cfg.OmitRequestLogs {
		t.Fatalf("defaults: format=%q omit=%v", cfg.LogFormat, cfg.OmitRequestLogs)
	}
	if cfg, err = ParseClientFlags([]string{"--port", "8080", "--json", "--log-requests=false"}); err != nil || cfg.LogFormat != "json" || !cfg.OmitRequestLogs {
		t.Fatalf("flags: format=%q omit=%v err=%v", cfg.LogFormat, cfg.OmitRequestLogs, err)
	}
	t.Setenv("EXPOSE_LOG_FORMAT", "JSON")
	t.Setenv("EXPOSE_LOG_REQUESTS", "false")
	if cfg, err = ParseClientFlags([]string{"--port", "8080"}); err != nil || cfg.LogFormat != "json" || !cfg.OmitRequestLogs {
		t.Fatalf("env: format=%q omit=%v err=%v", cfg.LogFormat, cfg.OmitRequestLogs, err)
	}
	if cfg, err = ParseClientFlags([]string{"--port", "8080", "--json=false", "--log-requests"}); err != nil || cfg.LogFormat != "text" || cfg.OmitRequestLogs {
		t.Fatalf("flags over env: format=%q omit=%v err=%v", cfg.LogFormat, cfg.OmitRequestLogs, err)
	}
	t.Setenv("EXPOSE_LOG_REQUESTS", "maybe")
	if _, err := ParseClientFlags([]string{"--port", "8080"}); err == nil {
		t.Fatal("expected invalid EXPOSE_LOG_REQUESTS error")
	}
}
