# Where 1 MiB downloads spend CPU and allocate memory

On Tallinn's single vCPU, QUIC needed **6.74 more endpoint CPU seconds per
delivered GiB** than WebSocket at concurrency 1, and **6.81 more** at concurrency
8. The corresponding increases in elapsed time were **7.01 and 7.06 seconds**.
These measurements are consistent with extra endpoint CPU explaining most of
the throughput gap on this host. The client spends CPU building and sending
QUIC packets; the server spends it receiving and processing them while also
serving HTTP/2 to the visitor. Increasing concurrency did little to change
those costs.

## Matched measurements

November 30, 2026 UTC. Two runs per cell, 1 GiB of verified payload per run.
Throughput and CPU are means from the **unprofiled** pass on the profiling
build; allocation counters come from a separate pass. Within each pair the
**server is first, tunnel client second**. At this payload size, allocated
KiB/request is numerically equal to allocated MiB/delivered GiB.

| Concurrent GETs | Tunnel | MiB/s | CPU s/GiB (S / C) | Allocated KiB/request (S / C) | Allocated objects/request (S / C) |
|---:|---|---:|---:|---:|---:|
| 1 | WebSocket | 120.50 | 3.52 / 2.42 | 13.8 / 10.3 | 181 / 143 |
| 1 | QUIC | 66.01 | 7.26 / 5.42 | 100.2 / 49.9 | 2,577 / 1,038 |
| 8 | WebSocket | 118.81 | 3.50 / 2.55 | 18.6 / 15.3 | 179 / 142 |
| 8 | QUIC | 65.31 | 7.47 / 5.39 | 110.0 / 65.4 | 2,700 / 1,039 |

The [five-round reference](linux-download-benchmark.md) measured 120 vs 68
MiB/s at both concurrency levels. The new binary includes the working tree's
application WebSocket queue changes; these HTTP downloads do not upgrade the
application connection. All 24,576 timed requests across the three passes
passed. CPU sampling lowered mean throughput by 0.7–3.8% relative to this
build's clean pass; allocation sampling lowered it by 1.0–3.3%.

## CPU: follow the bytes in each direction

Values below are **sampled CPU s/GiB**, with concurrency 1 and 8 shown in
that order. A cumulative stack includes its callees; rows can overlap and
must not be added together. `/proc` above is the measure of total endpoint CPU.

| Endpoint and stack | WebSocket (c1 / c8) | QUIC (c1 / c8) |
|---|---:|---:|
| Client: all samples | 2.21 / 2.38 | 5.11 / 5.10 |
| Client: Linux `Syscall6`, flat | 0.99 / 1.04 | 2.08 / 1.98 |
| Client: QUIC `Conn.sendPacketsWithGSO`, cumulative | — | 2.04 / 2.17 |
| Client: QUIC `sendQueue.Run`, cumulative | — | 1.84 / 1.60 |
| Server: all samples | 3.32 / 3.32 | 6.92 / 7.17 |
| Server: Linux `Syscall6`, flat | 1.26 / 1.17 | 2.49 / 2.16 |
| Server: QUIC `Transport.listen`, cumulative | — | 1.22 / 1.22 |
| Server: QUIC `Conn.handleShortHeaderPacket`, cumulative | — | 1.53 / 1.65 |

* **Tunnel client (payload sender).** QUIC's send loop spent 1.79 / 1.91
  s/GiB in `packetPacker.AppendPacket`; the separate send queue spent
  1.68 / 1.49 in `sendmsg`. The GSO path was active, so the gap persisted
  even with UDP segmentation support. WebSocket's Gorilla stacks instead
  accounted for 1.64 / 1.81 s/GiB, including TLS and TCP writes. Masking
  itself cost only 0.13 / 0.11 flat. The AES-GCM encryption leaf was similar
  on the two clients (about 0.5 s/GiB); encryption alone does not explain
  the roughly 3 extra client CPU seconds.
* **Server (tunnel receiver, public HTTP/2 sender).** QUIC's UDP listener
  spent 0.97 / 0.96 s/GiB in batched receive, including about 0.81 in
  `recvmmsg`. The connection loop separately decrypts short-header packets
  and handles frames. Both transports must encrypt and write the public
  response: stacks passing through Go's HTTP/2 package cost 2.32 / 2.07 on
  WebSocket and 3.07 / 3.31 on QUIC. Some include the handler reading the
  tunnel, so this difference cannot all be charged to the HTTP/2 writer.

## Allocations: different sites on sender and receiver

* **QUIC server:** The Linux batch receive stack ends in
  `mmsghdrs.unpack → parseInetAddr`, which builds a Go address for each
  received UDP message. This site accounted for an estimated **38 / 37
  KiB** and **954 / 892 objects per request** (c1 / c8). Receiving stream
  frames in `ReceiveStream.handleStreamFrameImpl` added **12 / 12 KiB**
  and **756 / 770 objects**. A separate, application-level cost appears in
  [`writeH3StreamedResponseBody`](../internal/server/server_h3_multistream_proxy.go):
  it creates a 32 KiB buffered reader per streamed response; the profile
  attributes **32 / 34 KiB per request** to `bufio.NewReaderSize`. One
  sizeable allocation and many small packet allocations have different causes.
* **QUIC client:** `framer.AppendStreamFrames` accounted for **18 / 18
  KiB** and **751 / 757 objects per request**, mainly at the append of a
  stream frame to the packet's frame slice. `sentPacketHistory.SentPacket`
  added **12 / 11 KiB** maintaining the packet history. The Linux receive
  address site was much smaller on this endpoint, which sends the payload.
* **WebSocket:** No site approached those per-packet object counts. On the
  server the tunnel chunk pool allocated about **1.9 / 7.0 KiB per request**;
  the client profile spread allocations across the upstream HTTP path, buffer
  pools and framing. Concurrency increased bytes per request on both
  transports, even though WebSocket's total object count barely moved.

**Limits of attribution.** Allocation counts show extra work, but do not
measure how many CPU seconds it caused. Background GC marking sampled at most
0.06 s/GiB on any endpoint. The profiles do not support blaming GC, the
32 KiB reader, or the socket address allocator alone for the throughput gap.
In particular, the Linux stack was **batched** `recvMsgs → parseInetAddr`,
not the single-message `recvMsg` site from the earlier macOS profile. Small
object counts are sampled estimates: on the QUIC server the sites sum to
about 2.0–2.1k objects/request versus 2.6–2.7k from `MemStats.Mallocs`,
which also counts tiny allocations individually.

Go's syscall samples locate the calling path, not the work inside the kernel.
We did not measure CPU idle time, steal time, or CPU used by the requester and
origin. These runs did not count packets, syscalls or retransmissions, measure
batching efficiency, or isolate pacing and scheduling. They also do not
explain QUIC's first-byte latency advantage for 1 MiB downloads at concurrency 8.
Loopback on one shared vCPU establishes the cost here; it does not predict
the gap between independent machines or on a lossy network.

## How to reproduce the profiles

Tallinn ran the Linux/amd64 binary built from `96603567e693` plus the working
tree changes, Go 1.27.4, quic-go v0.66.0, `CGO_ENABLED=0`; executable SHA-256
`b65420cbeaff5780778a3263a4eb30fe2e17cc6d7c02e8bb554191c12cefba02`.
Control task `split-download-profiles-b65420cb` holds the run log and the
48 raw profiles. The `split-profiles.tar.gz` artifact ID and SHA-256 are
`2fa8229a5d6bde76f8f5e4109d2bf725e2cab41c53ccf12a138c50a04b2c47dc`.

Use the [split-process Linux fixture](../internal/client/split_download_linux_test.go)
and a Go 1.27.4 toolchain. Build once, retaining symbols, then run the following
on Linux with `/proc` and `getconf` available:

```sh
work=$(mktemp -d)
work=$(cd "$work" && pwd)
CGO_ENABLED=0 go test -mod=readonly -trimpath -c -o "$work/split.test" ./internal/client
run() {
  env -i PATH=/usr/bin:/bin HOME="$work" TMPDIR="$work" GOMAXPROCS=1 \
    EXPOSE_SPLIT_BENCH=1 "$@" "$work/split.test" -test.v -test.timeout=5m \
    -test.run='^TestSplitDownloadMatrix$/^[12]$/^1024KiB$/^c(1|8)$/^(ws|quic)$'
}
run
for mode in cpu allocs; do
  run EXPOSE_BENCH_PROFILE="$mode" EXPOSE_BENCH_PROFILE_DIR="$work/profiles/$mode"
done
```

Each pass runs two rounds in opposite transport order. Each case starts fresh
client and server processes, warms up with 32 requests, then verifies 1,024
1 MiB responses byte for byte. The origin and HTTP/2 requester run in a third
process. The [profile controller](../internal/client/split_profile_linux_test.go)
uses a private inherited socket to start both endpoint captures after warm-up
and waits for the files to finish before stopping the processes.

The clean pass measures payload throughput and process user plus system CPU
from `/proc`. The CPU pass collects Go's 100 Hz stack samples. The allocation
pass separately records `TotalAlloc` and `Mallocs` deltas and samples allocation
stacks at `MemProfileRate=65536`. It takes a GC-flushed `allocs` snapshot at
both boundaries. Subtract the **same endpoint's** before snapshot from its
after snapshot within each round. The sampled site totals estimate where
allocations occurred; use the runtime counter deltas for total bytes and
objects. Neither measure is retained heap or RSS. Allow for a small amount
of capture bookkeeping at the boundaries.

For example, inspect the server handling QUIC at concurrency 8:

```sh
casepath=1024KiB/c8/quic/server
cpu="$work/profiles/cpu/TestSplitDownloadMatrix"
mem="$work/profiles/allocs/TestSplitDownloadMatrix"
go tool pprof -top -cum "$work/split.test" \
  "$cpu/1/$casepath/cpu.pprof" "$cpu/2/$casepath/cpu.pprof"
for round in 1 2; do
  dir="$mem/$round/$casepath"
  go tool pprof -proto -output="$work/delta-$round.pb.gz" \
    -base="$dir/allocs-before.pprof" "$work/split.test" "$dir/allocs-after.pprof"
done
for sample in alloc_space alloc_objects; do
  go tool pprof -top -sample_index="$sample" "$work/split.test" \
    "$work/delta-1.pb.gz" "$work/delta-2.pb.gz"
done
```

Use `quic/quic` instead of `quic/server` for the sending client; use `ws/server`
and `ws/ws` for the WebSocket endpoints. The two merged profiles cover 2 GiB
and 2,048 requests. Divide CPU seconds by two for CPU s/GiB, or bytes and objects
by 2,048 for cost per request.
