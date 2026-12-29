# Local Testing

Validate end-to-end behavior on a single machine using `127.0.0.1.sslip.io`.

This guide covers:
- local HTTPS server in wildcard mode
- tunnel client connection to local server on `:10443`
- password-protected tunnel verification
- optional HTTP/3 tunnel verification on UDP

## Prerequisites

- macOS/Linux shell
- Go 1.26+
- `mkcert` installed

## 1) Start local app

```bash
python3 -m http.server 3000
```

## 2) Generate local wildcard certs

```bash
brew install mkcert nss
mkcert -install
mkdir -p cert
mkcert -cert-file cert/wildcard.crt -key-file cert/wildcard.key "*.127.0.0.1.sslip.io" "127.0.0.1.sslip.io"
```

## 3) Start expose server (wildcard mode)

```bash
export EXPOSE_DOMAIN=127.0.0.1.sslip.io
export EXPOSE_TLS_MODE=wildcard
export EXPOSE_TLS_CERT_FILE=./cert/wildcard.crt
export EXPOSE_TLS_KEY_FILE=./cert/wildcard.key
./bin/expose server
```

## 4) Create API key

```bash
./bin/expose apikey create --name local
```

Copy the `api_key` value from output.

## 5) Start protected client tunnel

```bash
export EXPOSE_DOMAIN=https://127.0.0.1.sslip.io:10443
export EXPOSE_API_KEY=<YOUR_API_KEY>
export EXPOSE_USER=admin
export EXPOSE_PASSWORD=123
./bin/expose http 3000 --domain=myapp --protect
```

Notes:
- `EXPOSE_USER` is optional; default is `admin`.
- If `--protect` is set and `EXPOSE_PASSWORD` is missing, CLI prompts interactively.
- Client reads `.env` automatically when present.

## 6) Verify protected access behavior

```bash
curl -k -i https://myapp.127.0.0.1.sslip.io:10443/
./bin/expose auth curl --url https://myapp.127.0.0.1.sslip.io:10443/ --password 123 --insecure
curl -k -i -H "$(./bin/expose auth curl --url https://myapp.127.0.0.1.sslip.io:10443/ --password 123 --insecure --format header)" \
  https://myapp.127.0.0.1.sslip.io:10443/
```

Expected:
- first request: `401 Unauthorized` with the HTML access form
- `expose auth curl`: prints a ready-to-run `curl` command with the access cookie
- curl with helper-provided header: upstream `200` response

## 7) Verify HTTP/3 tunnel availability

```bash
curl -k -I --http3-only https://127.0.0.1.sslip.io:10443/_expose/healthz
lsof -nP -iUDP:10443
./bin/expose http 3000 --domain=myapp --transport=quic
```

Expected:
- `curl --http3-only` succeeds against `/_expose/healthz`
- `lsof` shows the server listening on UDP `:10443`
- the client connects without falling back to WebSocket

## Streaming regression tests

```bash
go test -race ./internal/server -run '^TestPublicHTTPStreamsBeyondFormerBodyLimit$'
```

These tests send 16 MiB bodies over WebSocket and both HTTP/3 multi-stream codecs, with known and unknown content lengths. They verify checksums, bounded body chunks, and delivery of the first chunk before the producer generates the remaining body. Registration and static-site publication limit tests remain part of the full suite.

```bash
go test ./internal/client -run '^TestTunnelEndToEnd(SlowUpload|SteadySlowUpload|UploadIsNotIdle|SizeLimits|DurationLimit|QuietStream|UnreadUpload)'
```

These start a real server and client for each transport. They cover uploads that the application reads slowly, each [transfer limit](server-configuration.md#transfer-limits), and event streams that stay quiet beyond the request timeout.
