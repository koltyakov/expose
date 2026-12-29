package cli

import (
	"fmt"
	"os/exec"
	"strings"
)

func printUsage() {
	fmt.Println(`expose - Bring Your Own Infrastructure (BYOI) HTTP tunnel

Expose local HTTP ports to the internet through your own server.

Usage:
  expose http <port>                    Expose local port (temporary subdomain)
  expose http <port> --domain=myapp     Expose with a named subdomain
                                        --protect enables form protection, --protect=basic opts into Basic Auth
                                        --protect=upstream-basic delegates form credentials to your app's Basic Auth
                                        --json --log-requests=false --ready-timeout=30s: quiet JSON lines for scripts and agents
  expose static [dir]                   Expose a static directory (stable default subdomain)
                                        --folders enables listings, --spa enables root index fallback
  expose pub <dir>                     Upload and host a static site on the server
                                        --domain=myapp assigns a name, --ttl=24h schedules deletion
                                        --ttl=0 disables expiry (service admin keys only)
                                        incremental uploads by default, --full uploads all files without comparison
                                        --watch republishes local changes and shows live hosting stats
                                        --watch --staged publishes only Git-staged changes
                                        --root publishes to the base domain itself (service admin keys only)
  expose pub list                      List your published sites
  expose pub connect <dir>             Show live stats for a published folder
  expose pub connect --domain=docs     Show live stats for a published subdomain
  expose pub delete <dir>              Delete the publication associated with a local folder
  expose pub delete --domain=docs      Delete a publication by subdomain
  expose soak --port 3000               Run a multi-tunnel client soak test against one local port
  expose auth curl --url URL            Login to a protected route and print curl-ready auth output
  expose login                          Save server URL and API key
  expose login --profile work            Save a separate server login
  expose profile list                    List saved login profiles (--json for scripts)
  expose list                           List your tunnels and published sites (--json for scripts)
  expose up                             Start routes from ./expose.yml
  expose up -f expose.yml               Start routes from YAML config
  expose up init                        Create expose.yml via wizard
  expose server                         Start tunnel server
  expose server --turn                  Also run a public WebRTC TURN relay (requires TURN env settings)
  expose server init                    Guided server setup + .env write
  expose server version                 Print the running server's version
  expose apikey create --name NAME      Create a new API key
  expose apikey list                    List all API keys
  expose apikey revoke --id=ID          Revoke an API key
  expose apikey set-admin --id=ID       Grant the service admin role (--admin=false removes it)
  expose update                         Update to the latest release (--check, --yes)
  expose version                        Print the local binary's version
  expose help                           Show this help

Client profiles:
  Add --profile NAME to login, http, static, tunnel, list, pub, up, soak, or server version.
  Omit it to keep using the existing default login and credential precedence.
  An explicit profile overrides environment/project credentials, except for --server/--api-key flags.
  Example: expose http 3000 --profile work

Quick Start:
  1. expose server                                 # start server
  2. expose apikey create --name default            # create API key
  3. expose login --server example.com --api-key KEY  # save credentials
  4. expose http 3000                               # expose local port
     or: expose static ./public                     # expose a static site
     or: expose up init && expose up                # multi-route project config

Environment Variables:
  EXPOSE_DOMAIN           Server base domain (e.g. example.com)
  EXPOSE_API_KEY          API key for client authentication
  EXPOSE_USER             Protected-route username (default: admin)
  EXPOSE_PASSWORD         Optional public access password for this tunnel session
  EXPOSE_PORT             Local port to expose
  EXPOSE_SUBDOMAIN        Requested subdomain name
  EXPOSE_PPROF_LISTEN     Optional pprof listen address (e.g. 127.0.0.1:6060)
  EXPOSE_MAX_CONCURRENT_FORWARDS  Per-client local forward concurrency (default: 128)
  EXPOSE_WAF_IGNORE_PATHS  Comma-separated URL prefixes ignored by the WAF sensitive-file rule
  EXPOSE_TLS_MODE         TLS mode: auto|dynamic|wildcard (default: auto)
  EXPOSE_PUBLISH_DIR      Published site storage directory (default: <db path>.sites)
  EXPOSE_PUBLISH_MAX_BYTES  Maximum extracted bytes per published site (default: 0, unlimited)
  EXPOSE_PUBLISH_MAX_FILES  Maximum files per published site, including explicit archive directories (default: 20000; 0 = unlimited)
  EXPOSE_PUBLISH_UPLOAD_IDLE_TIMEOUT  Site upload read inactivity timeout (default: 30s)
  EXPOSE_PUBLISH_MAX_CONCURRENT_UPLOADS  Active site uploads globally (default: 8)
  EXPOSE_PUBLISH_MAX_CONCURRENT_UPLOADS_PER_KEY  Active site uploads per API key (default: 2)
  EXPOSE_DB_PATH          SQLite database path (default: ./expose.db)
  EXPOSE_DB_MAX_OPEN_CONNS  SQLite max open connections (default: 10)
  EXPOSE_DB_MAX_IDLE_CONNS  SQLite max idle connections (default: 10)
  EXPOSE_ACCESS_COOKIE_SECRET  Secret used to sign protected-route access cookies
  EXPOSE_LOG_LEVEL        Log level: debug|info|warn|error (default: info)
  EXPOSE_LOG_FORMAT       Log format: text|json (default: text; json also replaces the client dashboard)
  EXPOSE_LOG_REQUESTS     Client: log each forwarded request when not on a terminal (default: true)
  EXPOSE_WAF_ENABLE       Enable the built-in WAF (default: true)
  EXPOSE_WAF_AUDIT_ONLY   Run WAF in dry-run mode without blocking (default: false)
  EXPOSE_WAF_BODY_INSPECT_LIMIT  Public request-body bytes inspected by the WAF (default: 16384, 0 disables)
  EXPOSE_MAX_PENDING_PER_TUNNEL   Per-tunnel in-flight request cap on the server (default: 128)
  EXPOSE_PUBLIC_RATE_LIMIT_RPS    Optional public request rate limit per hostname+client IP (default: 0)
  EXPOSE_PUBLIC_RATE_LIMIT_BURST  Burst for the public request rate limit (default: 0 -> 2x RPS when enabled)
  EXPOSE_TRUSTED_PROXY_CIDRS      Comma-separated trusted proxy CIDRs; client IP is then resolved from X-Forwarded-For (default: empty)
  EXPOSE_ACME_ISSUE_RATE_PER_HOUR Max new ACME certificate issuances per hour (default: 10, 0 disables)
  EXPOSE_ROUTE_CACHE_TTL          Positive route cache TTL on the server (default: 1m)
  EXPOSE_TUNNEL_RETENTION         Release offline tunnel hostnames after inactivity (default: 24h)
  EXPOSE_WAF_COUNTER_RETENTION    Retention window for in-memory WAF counters (default: 1h)
  EXPOSE_AUTOUPDATE       Enable automatic self-update (true|1|yes)
  EXPOSE_TURN_ENABLE      Enable the public WebRTC TURN relay (default: false)
  EXPOSE_TURN_PUBLIC_IP   Public IPv4 advertised by the relay
  EXPOSE_TURN_SECRET      TURN REST shared secret, at least 32 characters
  EXPOSE_TURN_LISTEN_TLS  Optional TURN TLS listener, separate from HTTPS (e.g. :5349)

For detailed documentation, see: https://github.com/koltyakov/expose`)
}

// Version is set at build time via -ldflags.
var Version = "dev"

// resolveVersion resolves the version string. For dev builds it attempts
// git describe; for release builds (where Version is set via ldflags) it
// only normalizes the "v" prefix.
func resolveVersion() {
	if Version == "dev" {
		if desc, err := exec.Command("git", "describe", "--tags", "--always").Output(); err == nil {
			if v := strings.TrimSpace(string(desc)); v != "" {
				Version = v + "-dev"
			}
		}
	}
	if Version != "dev" && !strings.HasPrefix(Version, "v") {
		Version = "v" + Version
	}
}

func printVersion() {
	fmt.Println("expose", Version)
}
