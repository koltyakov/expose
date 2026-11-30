# Split-process Linux download benchmark

On Tallinn, WebSocket delivered **1.76 times the QUIC payload throughput** for
1 MiB downloads at both concurrency levels. The server and client together used
about **6 CPU seconds per GiB on WebSocket and 12 on QUIC**. The large-download
gap seen on macOS persists here, but its size differs. At concurrency 8, QUIC
delivered the first byte sooner for **1 MiB** downloads, even though the complete
response took longer. For **8 KiB** downloads at that concurrency, WebSocket
was faster to first byte at all three reported percentiles.

The [endpoint CPU and allocation profiles](linux-download-profiles.md) examine
the 1 MiB cases on the same machine.

## Results

November 30, 2026 UTC. Each value is the median of five independent runs; the
brackets give the slowest and fastest run for throughput. WS denotes the
WebSocket tunnel. The visitor used HTTP/2 over TLS for both tunnel transports.

| Download | Concurrent GETs | Tunnel | Payload MiB/s [min, max] | Server CPU s/GiB | Client CPU s/GiB | Server peak RSS MiB | Client peak RSS MiB |
|---|---:|---|---:|---:|---:|---:|---:|
| 8 KiB | 1 | WS | 7.68 [7.03, 7.93] | 53.76 | 43.52 | 26.58 | 22.31 |
| 8 KiB | 1 | QUIC | 6.08 [5.80, 6.28] | 70.40 | 56.32 | 26.85 | 23.70 |
| 8 KiB | 8 | WS | 13.04 [12.38, 13.66] | 32.00 | 25.60 | 26.76 | 22.48 |
| 8 KiB | 8 | QUIC | 9.38 [8.70, 9.71] | 47.36 | 38.40 | 27.74 | 23.89 |
| 1 MiB | 1 | WS | 120.51 [115.65, 124.30] | 3.63 | 2.42 | 28.44 | 22.64 |
| 1 MiB | 1 | QUIC | 68.40 [66.57, 68.77] | 7.00 | 5.31 | 30.98 | 25.25 |
| 1 MiB | 8 | WS | 119.91 [116.12, 125.26] | 3.54 | 2.47 | 38.49 | 30.36 |
| 1 MiB | 8 | QUIC | 68.15 [64.31, 70.49] | 7.14 | 5.16 | 35.20 | 34.28 |

Times below are **individual request latency in milliseconds**, reported as
p50 / p95 / p99. First byte is the first response-header byte observed by Go's
HTTP client; last byte includes draining the body to EOF.

| Download | Concurrent GETs | Tunnel | First byte, ms | Last byte, ms |
|---|---:|---|---:|---:|
| 8 KiB | 1 | WS | 0.90 / 1.12 / 2.00 | 0.97 / 1.20 / 2.09 |
| 8 KiB | 1 | QUIC | 1.14 / 1.48 / 2.54 | 1.23 / 1.59 / 2.76 |
| 8 KiB | 8 | WS | 4.00 / 6.40 / 7.50 | 4.25 / 7.32 / 9.02 |
| 8 KiB | 8 | QUIC | 5.40 / 9.48 / 11.41 | 6.05 / 10.66 / 13.19 |
| 1 MiB | 1 | WS | 2.99 / 4.75 / 5.65 | 8.00 / 9.55 / 11.75 |
| 1 MiB | 1 | QUIC | 3.23 / 5.37 / 6.60 | 14.08 / 17.76 / 20.45 |
| 1 MiB | 8 | WS | 27.53 / 49.80 / 59.75 | 65.75 / 90.54 / 102.48 |
| 1 MiB | 8 | QUIC | 13.16 / 21.93 / 25.70 | 116.63 / 133.97 / 143.82 |

## Workload and reproduction

Tallinn reported Ubuntu 24.04, Linux 6.8.0-149-generic, one x86-64 vCPU on
an Intel Xeon E5-2699 v4, and 961 MiB RAM. The executable used Go 1.27.4,
CGO disabled, with product sources at `96603567e693` and the
[benchmark fixture](../internal/client/split_download_linux_test.go) added.
The benchmark preceded the application WebSocket write-queue change. These
downloads use HTTP body queues; they do not upgrade the application connection.

The fixture starts a fresh production server and client runtime in separate
processes per case, with a disposable SQLite database and TLS certificate.
The requester and fixed-length HTTP origin share a third process. All three
use loopback and `GOMAXPROCS=1`. The client registers one tunnel and checks
which runtime opened, so a QUIC compatibility fallback cannot pass as a
multistream measurement. The server's WAF is enabled.

Each case warms up with 32 GETs, then times 1,024. The driver verifies HTTP/2,
status, byte count and payload contents. Transport order reverses each round.
All 40 cases passed: **40,960 timed downloads, zero errors**, in 274 seconds
including setup. CPU is the delta in process user plus system ticks from
`/proc/PID/stat`, converted with `getconf CLK_TCK` and divided by delivered
payload GiB. Peak RSS is the endpoint's `VmHWM` through the end of that case,
including setup and warm-up. It is neither allocated bytes nor RSS per tunnel.

Run from the repository root on Linux with Go 1.27.4, `getconf` and `/proc`:

```bash
work=$(mktemp -d)
CGO_ENABLED=0 go test -mod=readonly -trimpath -ldflags='-s -w' \
  -c -o "$work/split.test" ./internal/client
env -i PATH=/usr/bin:/bin HOME="$work" TMPDIR="$work" GOMAXPROCS=1 \
  EXPOSE_SPLIT_BENCH=1 "$work/split.test" \
  -test.run='^TestSplitDownloadMatrix$' -test.v -test.timeout=19m
```

`RESULT` rows contain round, transport, payload bytes, concurrency, completions,
MiB/s, server and client CPU s/GiB, server and client peak RSS MiB, then first-
and last-byte p50/p95/p99 in ms. To cross-compile, add `GOOS=linux GOARCH=amd64`
to the build command and run the binary on the matching Linux host.

The earlier [single-process benchmark on macOS](../internal/client/tunnel_end_to_end_test.go)
found a 3.36× large-transfer throughput ratio at concurrency 2 with all
components in one process. These runs differ in hardware, CPU scheduling,
process layout and concurrency; they do not isolate an OS effect. Tallinn's
8 KiB throughput ranges also separated, unlike the macOS timings. Neither
experiment measured WAN RTT, packet loss or independent endpoint CPU capacity.
The results support retaining the current default.
