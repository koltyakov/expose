# Server Configuration

Complete reference for all server flags, environment variables, and defaults.

## Starting the Server

Interactive setup (recommended for first time):

```bash
expose server init
```

The init wizard asks for each parameter, writes a `.env` file, and optionally creates your first API key. Use `expose server init --env-file /path/to/server.env` to choose a different output path.

The wizard accepts `dynamic` and `wildcard` TLS modes and defaults to `dynamic`. The normal `expose server` runtime also accepts `auto`, and defaults to `auto` when `EXPOSE_TLS_MODE` is unset.

Manual start:

```bash
export EXPOSE_DOMAIN=example.com
expose server
```

## Environment Variables & Flags

Every setting can be provided as a CLI flag or environment variable. Environment variables take effect when the corresponding flag is not explicitly passed.

| Flag                      | Env Variable                     | Default       | Description                                                    |
| ------------------------- | -------------------------------- | ------------- | -------------------------------------------------------------- |
| `--domain`                | `EXPOSE_DOMAIN`                  | _(required)_  | Public base domain (e.g. `example.com`)                        |
| `--bypasses`              | `EXPOSE_BYPASSES`                | `[]`          | JSON array of server-only subdomain routes to local HTTP ports |
| `--listen`                | `EXPOSE_LISTEN_HTTPS`            | `:10443`      | HTTPS listen address                                           |
| `--http-challenge-listen` | `EXPOSE_LISTEN_HTTP_CHALLENGE`   | `:10080`      | ACME HTTP-01 challenge listener                                |
| `--pprof-listen`          | `EXPOSE_PPROF_LISTEN`            | -             | Optional pprof listen address (loopback only unless `EXPOSE_PPROF_ALLOW_REMOTE=true`) |
| -                         | `EXPOSE_PPROF_ALLOW_REMOTE`      | `false`       | Allow an unauthenticated pprof listener on a non-loopback address |
| `--db`                    | `EXPOSE_DB_PATH`                 | `./expose.db` | SQLite database path                                           |
| `--publish-dir`           | `EXPOSE_PUBLISH_DIR`             | `<db path>.sites` | Storage directory for published static sites                 |
| `--publish-max-bytes`     | `EXPOSE_PUBLISH_MAX_BYTES`       | `0` | Total extracted bytes per site, including reused files. `0` means unlimited. [Set a limit on shared servers](publishing.md#publishing-limits) |
| `--publish-max-files`     | `EXPOSE_PUBLISH_MAX_FILES`       | `20000` | Files per site, including explicit archive directories. `0` means unlimited |
| `--publish-upload-idle-timeout` | `EXPOSE_PUBLISH_UPLOAD_IDLE_TIMEOUT` | `30s` | Maximum wait for progress on a site upload body read |
| `--publish-max-concurrent-uploads` | `EXPOSE_PUBLISH_MAX_CONCURRENT_UPLOADS` | `8` | Maximum active site uploads across all API keys |
| `--publish-max-concurrent-uploads-per-key` | `EXPOSE_PUBLISH_MAX_CONCURRENT_UPLOADS_PER_KEY` | `2` | Maximum active site uploads per API key |
| `--db-max-open-conns`     | `EXPOSE_DB_MAX_OPEN_CONNS`       | `10`          | SQLite max open connections                                    |
| `--db-max-idle-conns`     | `EXPOSE_DB_MAX_IDLE_CONNS`       | `10`          | SQLite max idle connections                                    |
| `--tls-mode`              | `EXPOSE_TLS_MODE`                | `auto`        | TLS mode: `auto`, `dynamic`, or `wildcard`                     |
| `--cert-cache-dir`        | `EXPOSE_CERT_CACHE_DIR`          | `./cert`      | ACME certificate cache directory                               |
| `--tls-cert-file`         | `EXPOSE_TLS_CERT_FILE`           | -             | Static PEM certificate (for wildcard/auto)                     |
| `--tls-key-file`          | `EXPOSE_TLS_KEY_FILE`            | -             | Static PEM private key (for wildcard/auto)                     |
| `--api-key-pepper`        | `EXPOSE_API_KEY_PEPPER`          | random, persisted | Explicit pepper for API key hashing                         |
| `--access-cookie-secret`  | `EXPOSE_ACCESS_COOKIE_SECRET`    | random, persisted | Secret used to sign protected-route access cookies          |
| `--log-level`             | `EXPOSE_LOG_LEVEL`               | `info`        | Log verbosity: `debug`, `info`, `warn`, `error`                |
| -                         | `EXPOSE_LOG_FORMAT`              | `text`        | Log record format: `text` (logfmt) or `json` (one object per line) |
| `--tunnel-retention`      | `EXPOSE_TUNNEL_RETENTION`        | `24h`         | Inactivity period before releasing offline tunnel hostnames |
| `--public-http3`          | `EXPOSE_PUBLIC_HTTP3`            | `false`       | Advertise HTTP/3 to browsers with `Alt-Svc` (public UDP must use the same port as TCP) |
| -                         | `EXPOSE_WAF_ENABLE`              | `true`        | Enable/disable the Web Application Firewall                    |
| -                         | `EXPOSE_WAF_AUDIT_ONLY`          | `false`       | Evaluate WAF rules without blocking requests                   |
| -                         | `EXPOSE_WAF_BODY_INSPECT_LIMIT`  | `16384`       | Max public request-body bytes the WAF inspects (`0` disables)  |
| -                         | `EXPOSE_WAF_MAX_URI_LENGTH`      | `8192`        | Maximum request URI length before the WAF blocks it             |
| -                         | `EXPOSE_WAF_MAX_HEADER_COUNT`    | `64`          | Maximum non-exempt header-value count before the WAF blocks it  |
| -                         | `EXPOSE_WAF_MAX_HEADER_BYTES`    | `32768`       | Maximum total non-exempt header-value bytes the WAF scans before blocking the request (`headers-too-large`). Public listeners reject headers over 64 KiB first |
| -                         | `EXPOSE_MAX_PENDING_PER_TUNNEL`  | `128`         | Max in-flight public HTTP requests per active tunnel           |
| `--max-queued-response-bytes` | `EXPOSE_MAX_QUEUED_RESPONSE_BYTES` | `134217728` | Global retained HTTP body queue capacity for multiplexed tunnels, 128 MiB |
| `--max-queued-response-bytes-per-tunnel` | `EXPOSE_MAX_QUEUED_RESPONSE_BYTES_PER_TUNNEL` | `33554432` | Per-tunnel retained HTTP body queue capacity, 32 MiB. Up to half of it paces downloads |
| `--max-request-bytes` | `EXPOSE_MAX_REQUEST_BYTES` | `0` | Body bytes of one tunneled request. `0` means unlimited. See [transfer limits](#transfer-limits) |
| `--max-response-bytes` | `EXPOSE_MAX_RESPONSE_BYTES` | `0` | Body bytes of one tunneled response. `0` means unlimited |
| `--max-stream-duration` | `EXPOSE_MAX_STREAM_DURATION` | `0` | Total time for one tunneled request with its response, or one WebSocket. `0` means unlimited |
| `--stream-idle-timeout` | `EXPOSE_STREAM_IDLE_TIMEOUT` | `0` | Longest pause after the response has started, with no data moving in either direction. `0` means unlimited |
| `--request-timeout` | `EXPOSE_REQUEST_TIMEOUT` | `30s` | Timeout for each request body read, the tunnel queue, and response headers. Does not limit a response in progress |
| `--https-write-timeout` | `EXPOSE_HTTPS_WRITE_TIMEOUT` | `60s` | Maximum duration of one public response write or flush |
| -                         | `EXPOSE_PUBLIC_RATE_LIMIT_RPS`   | `0`           | Optional public request rate limit per hostname+client IP      |
| -                         | `EXPOSE_PUBLIC_RATE_LIMIT_BURST` | `0`           | Burst for the public request limit (`0` auto-derives from RPS) |
| -                         | `EXPOSE_ACME_ISSUE_RATE_PER_HOUR` | `10`         | Max new ACME issuances per hour (`0` disables this limiter)    |
| -                         | `EXPOSE_TRUSTED_PROXY_CIDRS`     | -             | Comma-separated proxy CIDRs trusted when resolving client IP   |
| -                         | `EXPOSE_ROUTE_CACHE_TTL`         | `1m`          | Positive hostname route cache TTL before DB revalidation       |
| -                         | `EXPOSE_WAF_COUNTER_RETENTION`   | `1h`          | Retention window for in-memory per-host WAF counters           |
| -                         | `EXPOSE_AUTOUPDATE`              | `false`       | Enable automatic self-update (`true`/`1`/`yes`)                |

### Transfer limits

By default, expose does not limit how large a tunneled upload or download is, how long it takes, or how long an event stream stays quiet. If you run a server for other people, for example as a hosted service, set the limits you need:

```bash
EXPOSE_MAX_REQUEST_BYTES=1073741824
EXPOSE_MAX_RESPONSE_BYTES=5368709120
EXPOSE_MAX_STREAM_DURATION=6h
EXPOSE_STREAM_IDLE_TIMEOUT=10m
EXPOSE_PUBLISH_MAX_BYTES=104857600
```

Each limit applies to one transfer and to every tunnel on the server. There are no per-key limits or quotas over time. The last one covers [published sites](publishing.md#publishing-limits), which are also limited to 20,000 files by default.

| Limit hit | Before the response starts | After it has started |
| --- | --- | --- |
| Request size | `413`, `request-size-limit` | Aborts the transfer |
| Response size | `502`, `response-size-limit` | Aborts the transfer |
| Stream duration | `504`, `stream-duration-limit` | Aborts the transfer, or closes the WebSocket with code `1008` |
| Stream idle | Not applicable, `EXPOSE_REQUEST_TIMEOUT` covers this wait | Aborts the transfer |

- The reason is in the `X-Expose-Error` header and the response body names the limit. There is no `Retry-After`, because the same request would fail again.
- An aborted transfer always looks like an error to the visitor, never like a complete file.
- A request with a `Content-Length` above the limit is rejected before the local application sees it. Without `Content-Length`, the server counts bytes as they arrive, so the application may already have received part of the body.
- A compressed body counts with its compressed size. Headers and WebSocket messages do not count.
- The duration counts from the start of the request. It includes the time to send the body, WAF inspection, and the wait for the application.
- The idle timeout starts with the response. Upload data that the application takes counts as activity, so a response may wait for a long upload to finish.
- Browsers reconnect a server-sent event stream by themselves after a duration or idle limit.
- The idle timeout also applies to [server-local services](#server-local-services). The other limits do not.
- The server logs every kind of hit with its reason, sampled as described below, and counts all of them in `expose_limit_hits_total{reason="..."}`. Rejected publications count there too, as `publish-size-limit`, `publish-file-limit`, and `storage-full`.

Without an idle timeout, a response from an application that hangs keeps one of the tunnel's request slots until the visitor disconnects. There are 128 of them (`EXPOSE_MAX_PENDING_PER_TUNNEL`), and once they are used up, new requests to that tunnel fail with `503`. Set `EXPOSE_STREAM_IDLE_TIMEOUT` if that can happen to you.

Quiet responses and slowly read uploads need a client and a server newer than v0.34.0. If either one is older, a response is cut after `EXPOSE_REQUEST_TIMEOUT` without data. See [Upgrading](upgrading.md#some-fixes-need-both-sides).

### Public request rejection diagnostics

WAF inspection and public request rate limiting are independent. The WAF does
not count asset requests or grant an exemption after a successful HTML request.
Public rate limiting is disabled when `EXPOSE_PUBLIC_RATE_LIMIT_RPS=0`.
When enabled, size `EXPOSE_PUBLIC_RATE_LIMIT_BURST` for the initial asset burst
and for visitors sharing an IP. This does not change the sustained RPS limit.

Expose-generated public admission failures include an `X-Expose-Error` header:

| Value | Status | Meaning |
| --- | --- | --- |
| `waf` | `403` | A WAF rule matched the request |
| `rate-limit` | `429` | The hostname/client-IP request bucket is exhausted |
| `route-lookup-rate-limit` | `429` | Uncached route lookups from this client IP are throttled |
| `concurrency-limit` | `503` | A tunnel or server-local route has reached its in-flight cap |
| `backpressure` | `503` | The tunnel transport cannot accept the request |
| `request-size-limit` | `413` | The request body exceeds `EXPOSE_MAX_REQUEST_BYTES` |
| `response-size-limit` | `502` | The response body exceeds `EXPOSE_MAX_RESPONSE_BYTES` |
| `stream-duration-limit` | `504` | The request exceeds `EXPOSE_MAX_STREAM_DURATION` |

Rate, concurrency, and backpressure rejections send `Cache-Control: no-store`
and `Retry-After: 1`. Limit rejections send only `Cache-Control: no-store`.
They all produce structured `public request rejected` logs
with the reason, status, hostname, method, path, and resolved client IP. Query
strings, cookies, and authorization headers are omitted. Logs allow five initial
entries per reason and then one per second, server-wide, to bound overload log
volume. Every rejected request still receives its diagnostic response. Published
site request history records rate-limit reasons without sampling.

The diagnostic header is not an authentication signal. An upstream application
can also return a header with that name.

## Server-local services

Use bypass routes to expose services running on the same server without a tunnel client. Each route reserves a subdomain and proxies requests directly to an HTTP service on `127.0.0.1` at the configured port.

Add this to the server's `.env`:

```bash
EXPOSE_BYPASSES='[{"subdomain":"app","port":3000},{"subdomain":"ci","port":8080,"disable_waf":true}]'
```

With `EXPOSE_DOMAIN=example.com`, `https://app.example.com` reaches `127.0.0.1:3000`, and `https://ci.example.com` reaches `127.0.0.1:8080`. Bind those services to loopback so callers cannot reach them directly and skip expose's protections.

You can also pass the JSON array through `expose server --bypasses='[...]'`. A flag replaces the environment value; `--bypasses='[]'` disables all configured bypass routes. Restart the server to apply changes.

| Field | Default | Description |
| --- | --- | --- |
| `subdomain` | required | Subdomain relative to `EXPOSE_DOMAIN`, using the same naming rules as tunnels |
| `port` | required | Local HTTP service port, from 1 to 65535 |
| `disable_waf` | `false` | Skip WAF inspection for this route's application requests |
| `disable_rate_limit` | `false` | Skip the configured public request rate limit for this route |
| `max_in_flight` | `0` | Aggregate HTTP requests and upgrades; zero inherits `EXPOSE_MAX_PENDING_PER_TUNNEL`, default 128 |
| `max_http_requests` | `0` | Concurrent ordinary HTTP requests; zero uses the route's aggregate limit |
| `max_upgrades` | `0` | Upgrade handshakes and active upgraded connections; zero reserves one quarter of the aggregate budget for HTTP, default 96 upgrades out of 128 total |

"Bypass" means bypassing the tunnel transport, not bypassing security. Routes inherit the server's WAF settings and public rate limits unless explicitly opted out. WAF is enabled by default; public rate limiting still requires `EXPOSE_PUBLIC_RATE_LIMIT_RPS`. TLS termination, trusted client-IP resolution, forwarding-header sanitization, request deadlines, and the per-route in-flight limits remain active.

Admission has separate HTTP and upgrade caps beneath one aggregate cap. With defaults, at most 96 upgrade handshakes or active WebSockets can occupy the 128 aggregate slots, leaving 32 slots that upgrades cannot consume. Ordinary HTTP may use all 128 slots when there are no upgrades. All HTTP upgrades count, not only WebSockets. Nonnegative route overrides apply independently; the aggregate cap still constrains larger class caps. An aggregate limit of one permits one upgrade but cannot reserve HTTP capacity. These are resource limits, not authentication or per-tenant fairness. Long-running HTTP streams also consume HTTP slots. Exhaustion returns `503` immediately without an unbounded wait queue. Raising limits requires sizing upstream capacity and memory, not just file descriptors.

For explicit partitions, for example, use `{"subdomain":"control","port":7330,"max_in_flight":128,"max_http_requests":32,"max_upgrades":96}`. This is a sizing example, not a tested user-capacity guarantee. Existing routes with more than 96 upgrades need an explicit `max_upgrades` override or a larger aggregate budget before adopting the new defaults.

The private diagnostics listener's metrics include `expose_bypass_in_flight` and `expose_bypass_limit` by configured route and class, active upgrades, pending upgrade handshakes, rejections by fixed reason, upstream header duration totals, and completed upgrade lifetime totals. Existing tunnel metrics retain their tunnel-only meaning. No request paths, identities, or credentials become metric labels. Server shutdown rejects new bypass admission, closes tracked upstream upgrades and idle upstream sockets, and waits boundedly for proxy handlers, including hijacked frontend connections.

HTTP bodies stream without a total-size cap, and WebSocket upgrades are supported. `EXPOSE_REQUEST_TIMEOUT` (30 seconds by default) limits the wait for response headers. A response that stalls after its headers keeps its in-flight slot until the visitor disconnects, unless you set `EXPOSE_STREAM_IDLE_TIMEOUT`. That timeout does not apply to upgraded WebSockets. The public hostname, path, query, application credentials, and application cookies reach the service. Expose's access cookie does not. The `/_expose/v1` service namespace and health endpoint keep their existing behavior, including WAF inspection of service API requests even on a route with `disable_waf`.

Bypasses and their security opt-outs are server-only. Clients cannot create, change, or claim them. `expose http`, `expose static`, and `expose pub` receive the usual hostname-in-use conflict for a reserved name, even when the local service is offline. Unknown configuration fields and duplicate subdomains cause a startup error.

A configured bypass takes precedence over an existing client tunnel or publication at the same hostname. Existing client records remain intact, but the tunnel cannot resume or reconnect and the publication cannot be replaced while its name is reserved. Removing the bypass releases the server-side reservation on restart.

WebRTC signaling services can use a bypass for their HTTP and WebSocket endpoints without disabling WAF. SDP and ICE candidates travel over the application WebSocket; WebRTC packets flow directly between peers or through a public TURN relay. TURN/STUN listeners and relay allocation traffic need separately reachable network ports, not HTTP bypass routes. See [TURN relay](turn-relay.md) for external ICE URLs and temporary credentials.

## HTTP/3 + QUIC Behavior

For the separate optional WebRTC TURN service, see [TURN relay](turn-relay.md). TURN listeners and relay allocation ports must be reachable independently of the HTTP tunnel.

Tunneled HTTP uploads and downloads have no total-body size limit unless you [set one](#transfer-limits). Large bodies stream through bounded buffers on both WebSocket and HTTP/3 transports, including chunked requests without `Content-Length`. The upstream application can enforce its own upload limit. WAF inspection remains bounded by `EXPOSE_WAF_BODY_INSPECT_LIMIT`; registration requests keep their own size limit. `EXPOSE_PUBLISH_MAX_BYTES` applies only to server-hosted static sites, not tunneled uploads.

Transfers may outlive `EXPOSE_REQUEST_TIMEOUT`. It bounds request-body inactivity, queue waits, and tunnel worker/response-header waits. The header wait starts over whenever the local application takes more of the upload, so only an upload that it stops reading times out. The client cannot see what sits in the operating system's socket buffers, up to about 1.5 MiB. An application that reads less than roughly 50 KiB/s can therefore still time out at the default 30 seconds, and needs a longer `EXPOSE_REQUEST_TIMEOUT`. Once the response has started, it may pause for as long as `EXPOSE_STREAM_IDLE_TIMEOUT` allows, by default forever. Public writes and flushes use `EXPOSE_HTTPS_WRITE_TIMEOUT` per operation, so active SSE streams and downloads do not expire at an absolute write deadline. Upgraded WebSockets keep their existing transport deadlines. Service API endpoints retain ordinary request deadlines, with separate handling for authenticated publication uploads.

On WebSocket and HTTP/3 compatibility tunnels, the two queued-response byte settings bound retained streamed HTTP body buffers waiting for public consumers. They account for each slice's full capacity, including pooled spare capacity, and release reservations on consumption, cancellation, and disconnect. Exhausting either limit aborts the affected transfer; it does not enlarge queues or block unrelated response dispatch. Clients that support [response flow control](architecture-overview.md#response-flow-control) slow down before that happens. Budgets below 4 MiB turn flow control off. Dedicated multi-stream HTTP/3 workers use QUIC flow control instead. These budgets are not process-memory limits and do not cover inline responses, application WebSocket queues, or transport buffers. Both settings must be positive. A per-tunnel limit above the global limit is still constrained by the global limit.

Application WebSocket write queues have [separate fixed byte limits](architecture-overview.md):
8 MiB per socket, 16 MiB per tunnel, and 128 MiB across tunnels at each endpoint.
They apply to queued and in-flight writes, in addition to the message-count limits.
On shared tunnels the maximum application WebSocket payload is **8 MiB minus
64 bytes** in either direction. Larger messages receive close code 1009 at ingress.

- The server always starts HTTP/3 on the same listen address as HTTPS (`EXPOSE_LISTEN_HTTPS`).
- There is no separate QUIC listen setting in current versions.
- For clients using QUIC (`--transport=quic`), your public TCP and UDP paths must use the same authority/port.
- If UDP is unavailable, clients connect over WebSocket (the default transport).
- Browsers use HTTP/3 for public sites only when `EXPOSE_PUBLIC_HTTP3=true`. The server then sends `Alt-Svc: h3=":<port>"` on TCP responses, using the port of the requested authority (`443` when none is given). Later connections save the separate TCP and TLS round trips. Enable it only when that public UDP port reaches the server: a browser that tries an unreachable QUIC endpoint first waits before falling back to TCP. WebSockets always use TCP.
- A local upstream's own `Alt-Svc` header is removed from public responses, because it names an address public clients cannot reach.

## `.env` File Support

The server loads `.env` from the working directory on startup. Variables already present in the environment are not overwritten.

Example `.env`:

```bash
EXPOSE_DOMAIN=example.com
EXPOSE_PPROF_LISTEN=127.0.0.1:6060
EXPOSE_TLS_MODE=auto
EXPOSE_DB_PATH=./expose.db
EXPOSE_CERT_CACHE_DIR=./cert
EXPOSE_API_KEY_PEPPER=your-secret-pepper
EXPOSE_ACCESS_COOKIE_SECRET=your-access-cookie-secret
EXPOSE_LOG_LEVEL=info
EXPOSE_WAF_ENABLE=true
EXPOSE_WAF_AUDIT_ONLY=false
EXPOSE_WAF_BODY_INSPECT_LIMIT=16384
EXPOSE_WAF_MAX_URI_LENGTH=8192
EXPOSE_WAF_MAX_HEADER_COUNT=64
EXPOSE_WAF_MAX_HEADER_BYTES=32768
EXPOSE_PUBLIC_RATE_LIMIT_RPS=0
EXPOSE_PUBLIC_RATE_LIMIT_BURST=0
EXPOSE_ACME_ISSUE_RATE_PER_HOUR=10
EXPOSE_TRUSTED_PROXY_CIDRS=
EXPOSE_AUTOUPDATE=true
```

## DNS Requirements

Before clients can connect, create DNS records for your domain:

| Record   | Type | Name | Value              |
| -------- | ---- | ---- | ------------------ |
| Apex     | A    | `@`  | Server public IPv4 |
| Wildcard | A    | `*`  | Server public IPv4 |

- `@` covers the base domain (`example.com`)
- `*` covers all subdomains (`*.example.com`)
- ACME modes (`auto`/`dynamic`) require ports 80 and 443 reachable from the internet

Provider-specific guides: [Cloudflare](dns-cloudflare.md) · [GoDaddy](dns-godaddy.md) · [Namecheap](dns-namecheap.md)

## Port Forwarding

The server listens on non-privileged ports by default. If you're behind NAT or a router, forward:

| Public Port         | Internal Port       | Purpose                             |
| ------------------- | ------------------- | ----------------------------------- |
| 443                 | 10443               | HTTPS tunnel traffic                |
| same as HTTPS (UDP) | same as HTTPS (UDP) | HTTP/3 QUIC tunnel traffic (always) |
| 80                  | 10080               | ACME HTTP-01 challenges             |

See [Port Forwarding](port-forwarding.md) for router-specific instructions.
For NAT and load-balancer layouts, see [UDP Deployment Topologies](udp-deployment-topologies.md).

To listen on standard ports directly (requires capabilities or root):

```bash
export EXPOSE_LISTEN_HTTPS=:443
export EXPOSE_LISTEN_HTTP_CHALLENGE=:80
```

## TLS Modes

| Mode       | How it works                            | Best for                             |
| ---------- | --------------------------------------- | ------------------------------------ |
| `auto`     | Static wildcard cert + ACME fallback    | General use                          |
| `dynamic`  | Per-host ACME HTTP-01 only (ignores cert files) | Simple setups, low tunnel churn |
| `wildcard` | Static wildcard cert, no ACME           | Many short-lived tunnels, air-gapped |

See [TLS Modes](tls-modes.md) for the full comparison and decision guide.

## API Key Pepper

API keys are hashed with SHA-256 plus a pepper for additional security. If no pepper is configured, the server generates a random value on first use and persists it in SQLite. A configured pepper must match the persisted value. See [API Keys - Pepper](api-keys.md#pepper) for details.

Back up the SQLite database to retain the generated pepper. If you configure `EXPOSE_API_KEY_PEPPER` explicitly, keep it stable and synchronized with that database.

## Access Cookie Secret

Protected routes in `form` mode issue a signed edge-session cookie after a successful login. That cookie is now signed with `EXPOSE_ACCESS_COOKIE_SECRET`, not with the stored password hash.

- If omitted, the server generates a cryptographically random secret on first use, persists it in SQLite, and reuses it after restarts.
- Set `EXPOSE_ACCESS_COOKIE_SECRET` when you want to manage the secret explicitly instead.
- The generated secret is ephemeral only if the database cannot be read or written; in that failure case, form-login sessions are invalidated on restart.

## Health Check

The server exposes `GET /_expose/healthz` which returns `200 OK`. This endpoint is exempt from WAF inspection and is useful for load balancer or uptime monitoring probes.

To check the running build, use [`expose server version`](client-configuration.md#check-the-server-version). It calls `GET /_expose/v1/version` with an expose API key in the `Authorization: Bearer KEY` header. The response is JSON, for example `{"version":"v0.28.2"}`.

### Service API namespace and upgrades

Expose reserves `/_expose/v1` and its descendants for service APIs, including tunnel registration, WebSocket and HTTP/3 connections, publication management, and version lookups. Health probes use `/_expose/healthz`. Published-site presence continues to use `/_expose/presence` and `/_expose/presence.js`.

Application paths such as `/v1/*` and `/healthz` reach the tunnel or published site and receive normal WAF inspection. There are no legacy service aliases on these paths.

When upgrading from a version using `/v1/*`, upgrade the server and all tunnel and publishing clients together. Older clients cannot register or manage publications against the new API. Update health probes and any reverse-proxy path rules to the new namespace. Stored keys, hostnames, and published files need no migration.

## Debug Profiling

Enable Go `pprof` endpoints for live diagnosis:

```bash
EXPOSE_PPROF_LISTEN=127.0.0.1:6060 expose server
```

This exposes the standard profiles under `/debug/pprof/`. For example:

```bash
go tool pprof http://127.0.0.1:6060/debug/pprof/heap
```

The server also publishes Prometheus text metrics at `/debug/metrics` on the
same listener. Neither endpoint has application authentication, so keep this
listener on loopback or restrict it at the network boundary.

Response queue metrics include `expose_response_queue_bytes`,
`expose_response_queue_limit_bytes`, and `expose_response_queue_rejects_total`.
`expose_limit_hits_total{reason="..."}` counts transfers that hit a
[transfer limit](#transfer-limits).
The rejection counter includes both full per-request body queues and exhausted
byte budgets. `expose_rate_limiter_buckets{limiter="..."}` reports how many client
buckets each rate limiter holds (each shard is capped, so a flood of distinct
addresses cannot grow them without bound). `expose_site_visitor_queue_depth` and
`expose_site_visitor_drops_total` cover new published-site visitors waiting to be
stored; a dropped visitor is retried on its next request. See
[performance testing](performance-testing.md) for complete client/server benchmarks
and profiling commands.

## Rate Limiting

The server applies token-bucket rate limiting to tunnel registration requests (`/_expose/v1/tunnels/register`). Limits are per API key:

- **5 registrations/second** sustained rate
- **10 burst** capacity

Clients that exceed the limit receive `429 Too Many Requests`.

You can also enable an optional public traffic limit with:

- `EXPOSE_PUBLIC_RATE_LIMIT_RPS`
- `EXPOSE_PUBLIC_RATE_LIMIT_BURST`

That limiter is applied per `hostname + client IP` before the request reaches tunnel auth or proxying. Set burst to `0` to derive it automatically as `2 x RPS`.

## Active Tunnel Limit

Each API key has a configurable tunnel limit that controls how many active tunnels it can have simultaneously. New keys default to **50** active tunnels.

### Setting during key creation

```bash
expose apikey create --name mykey --tunnel-limit 10
```

### Updating an existing key

```bash
expose apikey set-limit --id <key-id> --tunnel-limit 5
```

Use `--tunnel-limit -1` to remove the limit (unlimited).

When a key with an active limit reaches its maximum concurrent tunnels, the server responds with `429 Too Many Requests` and error code `tunnel_limit`.

## Background Maintenance

The server runs a background janitor that automatically:

- Expires stale WebSocket sessions
- Releases temporary and named tunnel hostnames after 24 hours of inactivity by default. Set `--tunnel-retention` or `EXPOSE_TUNNEL_RETENTION` to a positive duration such as `168h` for seven days. Connected tunnels never expire from inactivity. Registration, public requests, connection, and disconnection renew activity. Cleanup runs every 10 minutes and removes the reservation, tunnel records, connect tokens, and cached certificates. Published sites keep their separate TTLs.
- Purges old entries from the ACME certificate cache

## See Also

- [Quick Start](quick-start.md) - up and running in 5 minutes
- [VPS Deployment](vps-deployment.md) - systemd service, firewall, and production setup
- [Architecture Overview](architecture-overview.md) - how the server works internally
