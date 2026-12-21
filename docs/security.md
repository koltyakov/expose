# Security Model

This document describes the security architecture of **expose** — how authentication, encryption, and attack mitigation work together to protect tunneled traffic.

## Threat Model

expose acts as a reverse proxy: public HTTPS traffic arrives at the server, travels through a tunnel transport to the client, and is forwarded to a local application. The security boundary exists at two layers:

1. **Server ↔ Internet** — TLS termination, WAF inspection, rate limiting
2. **Server ↔ Client** — authenticated tunnel with encrypted transport

### What expose protects against

- Unauthenticated tunnel registration (API key required)
- Common web attacks reaching local apps (WAF blocks SQLi, XSS, path traversal, etc.)
- Eavesdropping on tunnel traffic (TLS 1.2+ / QUIC encryption)
- Session hijacking on protected tunnels (HMAC-signed cookies)
- Brute-force API key guessing (peppered SHA-256 hashing, constant-time comparison)
- Scanner and bot probes (User-Agent blocklist, sensitive file path rules)

### What is out of scope

- Application-level authentication and authorization in local services
- Protection against attacks that don't traverse the tunnel (e.g., LAN-side attacks)
- DDoS mitigation beyond basic rate limiting (use an upstream CDN/firewall for volumetric attacks)

## Authentication

### API Keys

API keys authenticate tunnel registration requests. Keys are hashed before storage:

- **Hashing**: SHA-256 over `key + ":" + pepper`, hex-encoded. A fast hash is appropriate here because API keys are 256-bit cryptographically random values — brute-forcing a 2^256 key space is computationally infeasible, so the slow-hash defense needed for low-entropy human passwords (which do use bcrypt, see below) adds no value
- **Pepper**: A server-wide pepper is appended before hashing. If `EXPOSE_API_KEY_PEPPER` is not configured, a cryptographically random pepper is generated on first use and persisted in SQLite. If configured, it must match any persisted pepper
- **Comparison**: Hex hash strings are compared using `crypto/subtle.ConstantTimeCompare` to prevent timing attacks
- **Storage**: Only SHA-256 digests are stored in SQLite; raw keys are never persisted

### Tunnel Connect Tokens

After successful registration the server issues a short-lived connect token. The client presents this token when establishing the WebSocket or HTTP/3 tunnel connection. Tokens are single-use and expire quickly.

### Password-Protected Tunnels

Tunnels can require a password for public access. When enabled:

- Visitors see a login form served by the server
- Passwords are verified against a bcrypt hash stored with the tunnel
- On success, the server sets a signed cookie so repeat visits don't re-prompt
- Form output is rendered through `html/template`, whose contextual autoescaping prevents XSS

### Local Upstream Redirects

The tunnel client returns upstream redirects to the public caller without following them. An application's redirect endpoint therefore cannot make the client fetch a redirect destination inside its private network.

### Delegated form authentication

`--protect=upstream-basic` is opt-in and uses the application's Basic Auth rather than an expose password hash. A bodyless GET through the configured tunnel checks the submitted credentials. Expose intercepts upstream `401` responses, revokes the visitor's session, and renders its form without a browser Basic Auth challenge.

Delegated cookies contain only 256 random bits. The server stores the credentials in recoverable form in memory for a fixed 15-minute session, never in SQLite or in the cookie. Sessions are bound to the hostname, tunnel, API key, and live tunnel connection. They do not survive reconnection, re-registration, or restart. The store is capped at 4096 sessions, at most 512 per tunnel connection, and removes expired entries at least once a minute. A new login evicts the oldest session of its own tunnel when that tunnel is at its share, and the oldest session overall when the store is full, so one busy tunnel cannot lock visitors of other tunnels out.

These cookies use the same host-only `__Host-` name, `Secure`, `HttpOnly`, and `SameSite=Lax` attributes as edge form cookies. Browser cross-origin login submissions, unsafe requests, and WebSocket handshakes are rejected. Application requests receive the session's Basic credentials, not a caller-supplied `Authorization` header. Expose strips its cookie before forwarding and prevents upstream responses from overwriting it. Delegated HTTP responses use `Cache-Control: no-store`.

The application remains responsible for authentication and authorization on every resource. The expose server must be trusted with the active credentials. Delegation does not protect an upstream that accepts unauthenticated requests.

## Cookie Security

Edge form cookies for password-protected tunnels use:

| Property | Value |
|----------|-------|
| **Signature** | HMAC-SHA256 with a server-configured secret (`EXPOSE_ACCESS_COOKIE_SECRET`) |
| **TTL** | 24 hours |
| **HttpOnly** | Yes |
| **Secure** | Yes |
| **SameSite** | Lax |
| **Scope** | Signature includes the tunnel's password hash, preventing lateral use across tunnels |

If `EXPOSE_ACCESS_COOKIE_SECRET` is not configured, a cryptographically random secret is generated on first use and persisted in SQLite, so protected-route sessions survive normal restarts. The server uses an ephemeral random secret only when the database cannot be read or written; sessions then reset on restart.

## Transport Encryption

### HTTPS (WebSocket Transport)

- TLS 1.2 minimum for HTTPS connections
- Supports static certificates or dynamic per-host ACME (Let's Encrypt)
- Wildcard mode uses a pre-provisioned wildcard certificate
- Dynamic mode provisions individual certificates on demand via ACME HTTP-01 challenges

### HTTP/3 (QUIC Transport)

- TLS 1.3 enforced (required by QUIC specification)
- Same certificate infrastructure as HTTPS
- Two modes: `h3_compat` (single stream) and `h3_multistream` (dedicated streams per request)

### SNI Validation

The server checks the SNI hostname in the TLS ClientHello and refuses handshakes for unknown subdomains, so browsers show their own connection error:

- With a static wildcard certificate, unknown subdomains and disconnected temporary tunnels get a TLS `unrecognized_name` alert.
- With per-host ACME, unknown hosts are rejected before certificate provisioning.

With a wildcard certificate, offline named tunnels still complete the handshake and return `503`. Browsers can reuse an HTTP/2 or HTTP/3 connection opened for another subdomain, which skips this check. The server then resets only the stream that asked for the unknown host, without a response. Other requests on the connection continue.

Unknown hosts still get an HTTP `404` when the client resumes an earlier TLS session for the same name, uses HTTP/1.1 on a connection opened for another name, or connects from an address in `EXPOSE_TRUSTED_PROXY_CIDRS`. If the lookup is rate limited or fails, the handshake completes and the HTTP response reports that error.

## Web Application Firewall (WAF)

The built-in WAF inspects every proxied request before it reaches the tunnel. See the [dedicated WAF documentation](waf.md) for the full ruleset.

Key design decisions:

- **Defense in depth**: The WAF is a supplementary layer, not a replacement for application-level validation
- **Double-decode detection**: Query strings are decoded twice to catch `%25XX`-style encoding evasion
- **Sensitive field privacy**: Password-like form/JSON fields are inspected like any other input, but request-body values are not written to WAF logs. Query parameter names are retained for diagnostics while their values are redacted. Excluding password-like fields from scanning was previously used to reduce false positives, but it was trivially bypassed by naming an attack parameter `password`. The trade-off is that a password containing rule-matching text (`' OR 1=1`, `<script`) can now cause the login request to be blocked
- **Body inspection limits**: Only the first N bytes (configurable via `EXPOSE_WAF_BODY_INSPECT_LIMIT`, default 16 KiB) are scanned. Form keys and values are normalized and inspected. JSON object keys plus string and numeric values are inspected, with encoded variants of string values normalized. Multipart bodies are parsed and each field name, filename, form value, and UTF-8 file content is scanned. UTF-8 `application/octet-stream` payloads are also scanned; non-text binary content is skipped. Use `EXPOSE_WAF_IGNORE_PATHS` on the client to bypass the Sensitive File Probe rule for selected path prefixes; all other WAF rules still apply
- **Audit mode**: `EXPOSE_WAF_AUDIT_ONLY=true` logs matches without blocking, for safe rollout

## Rate Limiting

- Tunnel registration is rate-limited (5 requests/second with burst allowance)
- Rate limiter uses 16 shards with FNV hashing to minimize lock contention
- Idle rate limiter entries are cleaned up after 5 minutes to prevent unbounded memory growth
- Password attempts reserve their per-hostname/IP failure budget before verification and return the reservation on success. At most four expensive public password checks run concurrently across the server; excess attempts receive HTTP 429.

## Data Storage

- **SQLite with WAL mode**: Enables concurrent reads while maintaining write serialization
- **Owner-only database permissions**: Disk-backed database files are created and tightened to `0600`; newly created parent directories use `0700`
- **Parameterized queries throughout**: No string concatenation for SQL construction
- **Transaction timeouts**: 30-second default to prevent deadlocks
- **Domain allocation**: Protected by database unique constraints to prevent race conditions

## Random Number Generation

All security-sensitive random values (API key generation, token creation, ephemeral secrets) use `crypto/rand`, never `math/rand`.

## Forwarded Headers

The server injects standard reverse-proxy headers (`X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-Port`) and `X-Real-IP`. Client-supplied `X-Forwarded-For` and `X-Real-IP` values are replaced with one client address resolved under the trusted-proxy policy. Client-supplied RFC `Forwarded` headers are removed so frameworks cannot prefer an untrusted alternative identity.

**Trust rule**: when expose sits behind a known reverse proxy or CDN, set `EXPOSE_TRUSTED_PROXY_CIDRS` to a comma-separated list of trusted proxy CIDRs (e.g. `10.0.0.0/8,203.0.113.10/32`). When the immediate peer matches a trusted CIDR, the client IP is derived from the rightmost XFF hop that is NOT in a trusted CIDR. The default is empty, which means no XFF hop is trusted and the forwarded client IP is always the connection's `RemoteAddr`.

## Release integrity

GoReleaser signs the final `checksums.txt` bytes with a dedicated Ed25519 key,
publishing `checksums.txt.sig`. The signature binds the manifest to
`koltyakov/expose`, the exact release tag, and the signing key ID. Each archive
remains protected by its SHA-256 digest in that authenticated manifest.

Self-update always verifies with build-pinned public keys using Go's standard
library. Missing or invalid signatures, unknown keys, and unconfigured trust
fail closed before archive download. HTTPS and GitHub asset-host restrictions,
archive integrity checks, executable validation, and replacement locks remain in place.

The release-attached Unix and PowerShell installers carry the same public pins
and always verify before archive download or installation. They require OpenSSL
3 or newer; Unix also requires `jq`. An unavailable verifier is an error, never
a checksum-only fallback. Source installer files are templates, not ready-to-run installers.

This replaces Sigstore, not TLS certificates. There is no workflow-identity,
transparency-log, or trusted signing-time proof. Protecting and recovering the
long-lived release private key is now the maintainer's responsibility. Signatures
do not prove a build is benign or provide complete replay/freeze protection.
The downloaded bootstrap script still relies on HTTPS and GitHub, so independently
review or obtain it through a trusted channel when first-install authenticity matters.

See [release signing](release-signing.md) for manual verification, GitHub
configuration, key rotation, recovery, and the clean-cutover procedure.

## Recommendations for Operators

1. **Back up SQLite server settings** so automatically generated API-key and access-cookie secrets survive restores
2. **Keep `EXPOSE_API_KEY_PEPPER` stable if configured** - it must match the value persisted in SQLite
3. **Use wildcard TLS mode** with a pre-provisioned certificate for production deployments to avoid ACME rate limits
4. **Enable WAF** (on by default) and start with audit mode if concerned about false positives
5. **Deploy behind a CDN or L4 firewall** for volumetric DDoS protection, which is outside expose's scope
6. **Rotate API keys periodically** and revoke unused keys with `expose apikey revoke`
