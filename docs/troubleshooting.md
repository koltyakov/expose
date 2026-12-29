# Troubleshooting

Common issues and how to resolve them.

## Connection refused

**Symptom**: Client shows `connection refused` or `dial tcp: connect: connection refused`.

**Causes & fixes**:

| Check                                 | Fix                                                               |
| ------------------------------------- | ----------------------------------------------------------------- |
| Server not running                    | Start with `expose server`                                        |
| Wrong server URL                      | Verify `expose login` used the correct domain                     |
| Firewall blocking ports               | Open ports 443 and 80 - see [Port Forwarding](port-forwarding.md) |
| Server listening on non-standard port | Forward `443 → 10443` and `80 → 10080`                            |

## Certificate errors

**Symptom**: Browser shows `NET::ERR_CERT_AUTHORITY_INVALID` or client logs TLS handshake failures.

```mermaid
flowchart TD
    Err["TLS cert error"] --> Mode{"TLS mode?"}
    Mode -- "auto / dynamic" --> ACME["Check ACME"]
    Mode -- "wildcard" --> Cert["Check cert files"]
    ACME --> Port80{"Port 80<br/>reachable?"}
    Port80 -- No --> Fix1["Open port 80 for<br/>HTTP-01 challenges"]
    Port80 -- Yes --> DNS{"DNS correct?"}
    DNS -- No --> Fix2["Fix A records:<br/>@ and * → server IP"]
    DNS -- Yes --> Rate["ACME rate limit?<br/>Use provider reset time"]
    Cert --> Files{"Cert files<br/>exist & readable?"}
    Files -- No --> Fix3["Check EXPOSE_TLS_CERT_FILE<br/>and EXPOSE_TLS_KEY_FILE paths"]
    Files -- Yes --> SANs["Cert covers<br/>*.domain?"]
    SANs -- No --> Fix4["Re-issue cert with<br/>wildcard SAN"]
```

### Secure connection error on one subdomain

**Symptom**: Safari says it can't establish a secure connection, Chrome shows `ERR_SSL_UNRECOGNIZED_NAME_ALERT`, or curl reports `unrecognized name`, while the base domain works.

The browser may instead report a lost connection or an HTTP/2 or HTTP/3 protocol error if it already had another subdomain open.

With a wildcard certificate, this means nothing is available at that subdomain. Check the spelling, then run `expose list` to confirm the tunnel is connected or the site is still published.

## 401 Unauthorized

**Symptom**: Client gets `401` during tunnel registration.

- API key is invalid or revoked - run `expose apikey list` on the server to check
- Key was created with a different pepper - if `EXPOSE_API_KEY_PEPPER` changed, all old keys are invalid
- Credentials file is stale - re-run `expose login`

## Protected route testing

**Symptom**: You want to script requests against a `--protect` route without manually posting the access form.

Use:

```bash
expose auth curl --url https://myapp.example.com --password "$EXPOSE_PASSWORD"
```

To inject the access cookie into your own curl command:

```bash
curl -H "$(expose auth curl --url https://myapp.example.com --password "$EXPOSE_PASSWORD" --format header)" \
  https://myapp.example.com
```

Add `--insecure` when testing against local self-signed TLS, such as `127.0.0.1.sslip.io`.

## Tunnel registers but no traffic arrives

**Checks**:

1. Is the local app actually running on the expected port?
   ```bash
   curl http://127.0.0.1:3000
   ```
2. Is the DNS wildcard record set? `dig +short yoursubdomain.example.com` should return the server IP.
3. Is the client still connected? Check client logs for `client disconnected; reconnecting`.

## 409 Conflict - Hostname in use

**Symptom**: Client gets `409 Conflict` with error code `hostname_in_use`.

- Another client is already using the requested subdomain (`--domain=myapp`). Named subdomains are exclusive.
- Wait for the other client to disconnect, or choose a different subdomain name.
- If you control both clients and want to swap, disconnect the first client before starting the second.

## 429 Too Many Requests - Active tunnel limit

**Symptom**: Client gets `429 Too Many Requests` with error code `tunnel_limit`.

- Active tunnel limits are configured per API key. New API keys default to **50 concurrent tunnels**; `-1` is explicitly unlimited.
- If a limit has been set for the key in use, the client cannot open more than that number of simultaneous active tunnels.
- List active tunnels or disconnect unused ones.
- Increase the key's tunnel limit or create additional API keys if you need more concurrent tunnels.

## HTTP/3 fallback / QUIC issues

- **Symptom**: `--transport=quic` fails to connect.
- **Check mode semantics**:
  - `--transport=quic` tries HTTP/3 only and never falls back to WebSocket.
  - The default transport is `ws` (WebSocket). Switch to `--transport=quic` only when QUIC benefits apply (lossy networks, mobile).
- **Check UDP reachability**: Open or forward UDP on the same public port as HTTPS (for example `10443/udp` when HTTPS is `:10443`).
- **Check local listener**: Confirm server binds UDP on the HTTPS port (example: `lsof -nP -iUDP:10443`).
- **Check topology limits**: Mixed public ports such as `443/tcp` + `8443/udp` are not supported for QUIC in current versions.
- **Check server advertising**: `--transport=quic` requires `h3_url` in registration. Current servers return it by default.
- **Check edge path**: For reverse proxies, cloud firewalls, or pass-through issues, review [UDP Deployment Topologies](udp-deployment-topologies.md).

## WebSocket disconnects / frequent reconnects

- **Network instability**: Client auto-reconnects with backoff - occasional reconnects are normal.
- **Server ping timeout**: If the client's keepalive pings don't reach the server within 3 minutes, the session is expired. Check for network middleboxes dropping idle connections.
- **Client silence timeout**: If nothing at all arrives from the server for three ping intervals (90 seconds by default), the client treats the tunnel as dead and reconnects, instead of waiting for TCP to give up on a path that dropped without closing.
- **Server restart**: Clients reconnect automatically after a server restart.

## Event streams or slow uploads stop after 30 seconds

- **Update both sides**: up to v0.34.0, the client and the server each cut a response that sends nothing for `EXPOSE_REQUEST_TIMEOUT` (30 seconds by default), and fail large uploads that the application reads slowly. One old side is enough. See [Upgrading](upgrading.md#some-fixes-need-both-sides) for workarounds.
- **Check the server's limits**: `EXPOSE_STREAM_IDLE_TIMEOUT` and `EXPOSE_MAX_STREAM_DURATION` also end streams. The server log then contains `stream-idle-limit` or `stream-duration-limit`.
- **Check the application**: a request that gets no response at all still times out with `504`. Servers up to v0.34.0 usually answer `502` instead on QUIC tunnels.

## ACME rate limits

If your ACME provider reports a rate limit while using `auto` or `dynamic` mode:

- Switch to `EXPOSE_TLS_MODE=wildcard` with a pre-obtained wildcard cert
- Use `--domain` to reuse named subdomains instead of generating temporary ones
- Wait until the reset time reported by the ACME provider; do not assume a fixed one-hour or weekly wait

## Debug logging

Enable verbose logs on the server:

```bash
export EXPOSE_LOG_LEVEL=debug
expose server
```

This shows detailed request routing, tunnel transport lifecycle, and ACME events.
