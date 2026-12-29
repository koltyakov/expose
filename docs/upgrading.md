# Upgrading

What to check before you update an existing server or client. The page starts with the changes after v0.34.0.

## From v0.34.0 or earlier

Update the server and its clients together. One default got less strict, so check that first if other people have API keys for your server.

### Breaking change: published sites have no size limit by default

| | v0.34.0 | Now |
| --- | --- | --- |
| Site size when `EXPOSE_PUBLISH_MAX_BYTES` is not set | 10 MiB | Unlimited |
| `EXPOSE_PUBLISH_MAX_BYTES=0` | The server refuses to start | Unlimited |
| Files per site | 20,000, fixed | 20,000, or what you set in `EXPOSE_PUBLISH_MAX_FILES` (`0` means unlimited) |
| File list of an incremental update | 8 MiB, fixed | No separate limit |

Without a size limit, anyone with an API key can fill the disk with one site. To keep the old limit, set it **before** you update. v0.34.0 accepts the same setting:

```bash
EXPOSE_PUBLISH_MAX_BYTES=10485760
```

If you have already set `EXPOSE_PUBLISH_MAX_BYTES`, your value stays in force and you don't need to do anything.

A server with `EXPOSE_AUTOUPDATE=true` installs the release by itself, and the new default applies as soon as it restarts. Nobody is asked first. The server does log a warning at every start while a publishing limit is off:

```
published sites have no size limit; one API key can fill the disk
```

Before going back to v0.34.0, remove `EXPOSE_PUBLISH_MAX_BYTES=0` if you set it. That version does not start with it.

See [publishing limits](publishing.md#publishing-limits) for how sizes and files are counted.

### Stalled responses keep their request slot

v0.34.0 aborted a response when the application sent nothing for `EXPOSE_REQUEST_TIMEOUT`, 30 seconds by default. That cut quiet event streams, but it also cleaned up after applications that hang. Now a response may stay quiet forever, and a hanging one occupies a request slot until the visitor disconnects.

Each tunnel has 128 slots on the server (`EXPOSE_MAX_PENDING_PER_TUNNEL`). Once they are taken, new requests to that tunnel fail with `503`. If you lowered the client's own limit (`EXPOSE_MAX_CONCURRENT_FORWARDS`, also 128) and only that one is reached, requests wait for a slot and time out. [Server-local services](server-configuration.md#server-local-services) keep their in-flight slots in the same way.

To get the old cleanup back, set an idle limit on the server. It cuts quiet event streams too, so choose a value longer than their pauses:

```bash
EXPOSE_STREAM_IDLE_TIMEOUT=30s
```

### Some fixes need both sides

Older and newer versions work together, but a tunnel gets these only when its client and the server are both newer than v0.34.0. This holds for WebSocket and QUIC tunnels alike.

| | Both updated | Client or server is v0.34.0 or earlier |
| --- | --- | --- |
| Event stream or download that goes quiet | Stays open | Cut after `EXPOSE_REQUEST_TIMEOUT` |
| Large upload that the application reads slowly | Completes | Fails with `502` or `504` |
| Site with more than 20,000 files | Allowed if `EXPOSE_PUBLISH_MAX_FILES` permits it | Refused |

Until everyone has updated:

- **Quiet streams:** have the application send something, such as a server-sent event comment (`: ping`), more often than the timeout. You can also raise `EXPOSE_REQUEST_TIMEOUT` on the server. Old clients take the value from there.
- **More than 20,000 files:** the old CLI checks this itself before it uploads, so changing the server does not help. It reports `site exceeds maximum entry count (20000 entries)`. Update the CLI with `expose update`.
