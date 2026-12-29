# Architecture Overview

How **expose** routes public HTTPS traffic to your local machine through a tunnel transport. The client-server tunnel can run over WebSocket or HTTP/3, but both transports now use the same versioned binary frame codec and shared write-path semantics.

## High-Level Flow

```mermaid
flowchart TB
    App["💻 Local app<br/>127.0.0.1:PORT"]

    subgraph client["expose client"]
        Fwd["Forward"] --> Conn["Connect"] --> Reg["Register"]
    end

    subgraph server["expose server"]
        Hub{{"Session hub"}}
        Route["Route by hostname"]
        TLS["TLS · WAF"]
        DB[("SQLite")]

        Hub --> Route --> TLS
        Route -. resolve .-> DB
    end

    Browser["🌐 Browser"]

    App -- "HTTP" --> Fwd
    Hub <-- "WebSocket or HTTP/3 tunnel" --> Conn
    Conn -- "token" --> Hub
    Reg -- "API key" --> Route
    TLS -- "HTTPS *.domain" --> Browser
```

## Request Lifecycle

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as expose server
    participant C as expose client
    participant A as Local app

    C->>S: POST /_expose/v1/tunnels/register (API key)
    S-->>C: tunnel_id + ws_url + h3_url + capabilities
    C->>S: WebSocket connect /_expose/v1/tunnels/connect
    C->>S: or HTTP/3 POST /_expose/v1/tunnels/connect-h3 (h3_compat)
    C->>S: or HTTP/3 POST /_expose/v1/tunnels/connect-h3 (h3_multistream_v2/h3_multistream control)
    C->>S: HTTP/3 POST /_expose/v1/tunnels/connect-h3/stream (worker, X-Expose-H3-Session)

    B->>S: HTTPS GET myapp.example.com/path
    S->>S: Match hostname → tunnel session
    S->>C: Forward request over active tunnel
    C->>A: HTTP GET 127.0.0.1:3000/path
    A-->>C: HTTP response
    C-->>S: Forward response over active tunnel
    S-->>B: HTTPS response
```

## Components

| Component          | Role                                                                          |
| ------------------ | ----------------------------------------------------------------------------- |
| **Server**         | Terminates TLS, manages ACME certs, authenticates clients, routes by hostname |
| **Client**         | Registers tunnel, holds a WebSocket or HTTP/3 tunnel, proxies requests to local port |
| **Store (SQLite)** | Persists API keys, domains, tunnel state                                      |
| **Hub**            | In-memory map of active tunnel sessions (WebSocket, HTTP/3 compatibility, HTTP/3 multi-stream) |
| **WAF**            | Blocks SQL injection, XSS, path traversal, and other attacks before proxying ([details](waf.md)) |

## Tunnel Framing

- All runtime tunnel traffic is encoded as versioned binary frames.
- Control frames and data frames share the same codec on both WebSocket and HTTP/3.
- Small inline request and response bodies travel as raw frame payload bytes instead of base64-encoded JSON fields.
- HTTP/3 compatibility mode keeps an outer length prefix so one H3 stream can carry many frames, but the inner frame format is the same as WebSocket.
- WebSocket text frames are no longer used by the built-in client and server during normal runtime traffic.

Public HTTP request and response bodies have no total-size cap unless the operator sets [transfer limits](server-configuration.md#transfer-limits). Known-small requests up to 256 KiB are sent inline. Known-large requests and requests without a known `Content-Length` send their tunnel headers before reading the body, then forward each bounded read immediately. This happens after bounded WAF inspection, when enabled. WebSocket and HTTP/3 share the upload framing implementation.

For streamed requests, the app can respond before the upload finishes. An app that rejects a large upload with HTTP `413` can return that status while the caller is still sending. When rolling out this change on QUIC tunnels, update clients first: older clients can reset the worker and lose the app's response, producing `502`. Older servers wait for the upload to finish before forwarding the response.

A response body is sent inline with its headers only when it completes within 25 ms of the headers and fits in 256 KiB. Otherwise the client forwards the headers and streams the body as it arrives. The server flushes streamed response headers immediately. Active uploads, downloads, and server-sent events can outlive the request timeout. Queue waits, response-header waits, and public writes still have deadlines. A response may stay quiet for as long as the application likes, unless the operator sets `EXPOSE_STREAM_IDLE_TIMEOUT`. If the client or the server is [v0.34.0 or older](upgrading.md#some-fixes-need-both-sides), that side still cuts it after `EXPOSE_REQUEST_TIMEOUT`. A quiet response keeps its request slot until the visitor disconnects. Public response write deadlines apply to each write or flush, not the entire connection lifetime.

Multiplexed streamed HTTP response-body queues also have retained-buffer budgets, defaulting to 32 MiB per tunnel and 128 MiB across the server. Accounting uses buffer capacity, not just payload length. A full queue or exhausted budget cancels only that request without blocking the shared reader. [Flow control](#response-flow-control) keeps slow visitors from filling these queues. These limits do not cover inline responses, all process memory, WebSocket message queues, or QUIC's internal buffers. Dedicated HTTP/3 worker streams instead use transport flow control without these application response queues. Upstream applications remain responsible for their own upload limits. Registration requests and server-hosted publications have separate limits.

### Response flow control

On WebSocket and HTTP/3 compatibility tunnels, all responses share one connection, so the server cannot stop reading it for one slow visitor. Instead, the client stops sending. The server offers a window with each request (`response_window`). A client that supports it answers a streamed response with `flow_control`, and the server then sends `resp_ack` frames as the visitor receives chunks. Acknowledgements that cannot be sent yet are merged, so a stalled tunnel does not fill its control queue with them.

The client counts unacknowledged chunks at the buffer capacity they occupy on the server. The window limits data in transit, never the size of a response. Active responses share it evenly, and a single one may use all of it. Every response may have up to 1 MiB in flight even when others hold the whole window. Responses with less than 64 KiB in flight, such as quiet event streams, take no share.

Each tunnel starts with a 2 MiB window. It doubles while a visitor keeps up with the tunnel and empties a window within a second, up to half the per-tunnel or half the global response budget, whichever is smaller: 16 MiB by default. It shrinks again when visitors slow down or the download ends. Whatever exceeds 2 MiB is borrowed from a pool of half the global budget (64 MiB by default). Fast downloads on one tunnel therefore cannot use up the budget of the others. When the pool is empty, further tunnels keep their 2 MiB until something is returned.

A download cannot go faster than the window divided by the round trip between client and server: 16 MiB allows about 100 MB/s at 150 ms, and 2 MiB about 13 MB/s. For many fast downloads over long distances, raise `EXPOSE_MAX_QUEUED_RESPONSE_BYTES` and `EXPOSE_MAX_QUEUED_RESPONSE_BYTES_PER_TUNNEL`.

Slow downloads still take up capacity:

- Each may keep about 1 MiB queued, or 2 MiB when it is alone on its tunnel. More than about 16 stalled downloads beyond a full window on one tunnel, or several dozen slow ones across the server, can exhaust a default budget and get cancelled.
- Each occupies one of the tunnel's request slots until the visitor is done (`EXPOSE_MAX_PENDING_PER_TUNNEL` on the server and `EXPOSE_MAX_CONCURRENT_FORWARDS` on the client, both 128). When all are taken, new requests to that tunnel wait or are rejected.

Both ends must support flow control. With an older client or server, or a per-tunnel or global response budget below 4 MiB, a download is cancelled once the visitor falls behind by the queue budget. Dedicated HTTP/3 worker streams avoid that on older versions, because they use QUIC flow control. `--transport=quic` uses them when the server supports them and falls back to compatibility mode otherwise.

### Upload flow control

Uploads on these tunnels have the same problem in the other direction: the client cannot stop reading the shared connection because one local application reads its upload slowly. When a client connects, it offers a 16 MiB window for all uploads together in the `X-Expose-Upload-Window` header. The server marks each streamed request with `flow_control`, counts what is in flight, and waits for the client's `req_ack` frames before it sends more. The visitor then slows down to the speed of the application. Uploads share the window as responses do, with up to 1 MiB for each even when others hold all of it.

An application may answer without reading its upload. The client then discards the rest, and the visitor receives the full response.

The acknowledgements also show that the application is still reading. The client sends one at least every 500 ms while the application takes data, even if it has not finished a chunk. Each one restarts the response-header timeout and the idle limit. Dedicated HTTP/3 worker streams are paced by QUIC flow control and need no window, but they carry the same acknowledgements for this purpose.

Both ends must support this. Otherwise an upload on a shared connection fails once the application falls more than 64 chunks behind, and on any transport the header timeout counts from the last data sent, not from the last data read.

### WebSocket messages

Application WebSockets on shared tunnels accept text and binary messages up to **8 MiB minus 64 bytes** (8,388,544 payload bytes). Both the visitor and local-app ingress reject larger messages with WebSocket close code 1009 before forwarding. The 64 bytes cover one queue entry. If decoder slack or a shared frame ID would push an otherwise legal message over the socket budget, the queue copies just the payload.

Dedicated HTTP/3 streams accept messages up to 32 MiB from the visitor and 64 MiB from the local app. These limits are fixed, because a message travels in one tunnel frame. They apply to single messages, not to the connection: a WebSocket may transfer any amount of data for any length of time.

Queued and in-flight writes share limits of 8 MiB per socket, 16 MiB per tunnel, and 128 MiB across the server or across tunnel clients in one process. Each reservation includes retained capacity, retained strings and the 64-byte entry allowance. The count caps are 64 queued writes toward a visitor and 256 toward a local app.

The last 64 KiB per tunnel and 512 KiB per process are reserved for sockets whose queued and in-flight writes, including the new write, fit within 64 KiB. A socket with an empty queue can still forward a 5 KiB message when other sockets hold the entire ordinary budget and enough reserve remains. If a write cannot fit its applicable shared budget, the relay sends close code 1013 (try again later) to the tunnel peer and attempts the same close on the local socket before disconnecting it. A per-socket queue overflow uses 1008 (slow consumer). HTTP budgets and dedicated HTTP/3 multistream WebSockets are unaffected.

## HTTP/3 Protocol Versions

- `h3_compat`: single HTTP/3 stream carrying the same binary frame protocol used by WebSocket compatibility mode, wrapped in a length-prefixed stream record.
- `h3_multistream_v2`: preferred multi-stream mode using the v2 stream codec.
- `h3_multistream`: legacy variant of the multi-stream protocol.
- Both multi-stream modes use one long-lived control stream for keepalive/lifecycle and short-lived worker streams for individual forwarded HTTP requests or proxied WebSockets.
- The client opens four worker streams up front. A worker that carries a WebSocket leaves the pool and is replaced at once, and the server asks for another worker whenever handing one out leaves none idle, so requests rarely wait a tunnel round trip for a worker.
- Registration currently advertises `ws_v1`, `h3_compat`, `h3_multistream_v2`, `h3_multistream`, `waf_ignore_paths_v1` (per-tunnel WAF paths), and `connect_token_header_v1` (bearer authentication for tunnel connect) capabilities.
- Client transport selection:
  - `--transport=ws` (default): `ws_v1`
  - `--transport=quic`: `h3_multistream_v2` when advertised, otherwise legacy `h3_multistream`; if the selected multi-stream connection fails, try `h3_compat` (no WebSocket fallback)

The server accepts HTTP/3 `POST` and `CONNECT` on H3 endpoints for compatibility. The built-in client uses `POST`.

## Tunnel Types

The optional [TURN relay](turn-relay.md) runs directly on the public server. It carries WebRTC packets between peers independently of the HTTP/WebSocket tunnel protocol. HTTP/3 support alone does not provide UDP forwarding or a WebRTC relay.

| Type          | Hostname                                               | Lifetime                                       |
| ------------- | ------------------------------------------------------ | ---------------------------------------------- |
| **Temporary** | Auto-generated 6-char slug (e.g. `k3xnz3.example.com`) | Cleaned up after disconnect + retention period |
| **Named**     | User-chosen (e.g. `myapp.example.com`)                 | Persists across reconnects                     |

## Forwarded Headers

The server injects standard reverse-proxy headers before forwarding requests through the tunnel, so your local app can see the real client information:

| Header              | Value                                                        |
| ------------------- | ------------------------------------------------------------ |
| `X-Forwarded-For`   | Client IP resolved using the configured trusted-proxy policy  |
| `X-Forwarded-Proto` | Public request protocol (`http` or `https`)                   |
| `X-Forwarded-Host`  | Public request host, including an explicit port when present  |
| `X-Forwarded-Port`  | Explicit public port, or the protocol default (`80`/`443`)    |
| `Host`              | Rewritten to the public request host                          |

Pre-existing `Host`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-Port`, and `X-Forwarded-For` values are replaced. This prevents direct callers from spoofing proxy-derived identity headers.

Apps behind an `expose up` route receive the same public client address and scheme as apps behind `expose http`. The local router preserves these headers when it forwards the request to the selected port.

## Security

- Built-in **Web Application Firewall** blocks common attack patterns (enabled by default)
- WAF-blocked request counts are streamed to the client dashboard in real time
- See the dedicated [WAF documentation](waf.md) for the full ruleset and configuration

## Reliability

Server-local bypass routes have separate bounded HTTP and upgrade admission under an aggregate cap. Upgrades cannot consume the HTTP reservation at default limits. The proxy tracks upgraded upstream bodies explicitly because ordinary HTTP server shutdown does not own hijacked WebSockets. Shutdown closes those bodies, rejects late upgrades, closes idle upstream transports, and waits boundedly for the handlers. See [server-local services](server-configuration.md#server-local-services) for defaults, overrides, and route metrics.

- Client sends periodic **keepalive pings** over WebSocket
- Server **expires stale sessions** via background janitor
- Client **auto-reconnects** with exponential backoff on disconnect
- Temporary domains and stale cert cache entries are **purged automatically**
