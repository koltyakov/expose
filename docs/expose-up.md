# `expose up`

Run multiple HTTP routes and static directories from a single project config (`expose.yml`).

Use `expose up` when you want to:
- expose more than one local service at once
- mount multiple services under one subdomain (for example `/` + `/api`)
- publish a local static site alongside app/API routes
- keep a reusable project config in version control

## Commands

Start routes from the default config file:

```bash
expose up
```

Start routes from a custom file:

```bash
expose up -f ./expose.yml
```

Start all routes for one subdomain, or repeat `--only-host` to select several:

```bash
expose up --only-host app
expose up --only-host app --only-host docs
```

Use the configured `subdomain`, not a route name. The whole file must be valid,
but only selected hosts need their static directories present. An unknown host
stops startup before any listeners or tunnels open. Without the flag, all hosts start.

Create a config interactively:

```bash
expose up init
```

## Example `expose.yml`

```yaml
version: 1

protect:
  protect: true
  user: admin

tunnels:
  - name: frontend
    subdomain: myapp
    port: 3000
    path_prefix: /
    strip_prefix: false

  - name: api
    subdomain: myapp
    port: 8080
    path_prefix: /api
    strip_prefix: true
```

With no `password` field, this mapping reads the password from `EXPOSE_PASSWORD`. It publishes:
- `https://myapp.<base-domain>/` -> `http://127.0.0.1:3000/`
- `https://myapp.<base-domain>/api/*` -> `http://127.0.0.1:8080/*` (prefix stripped)

Static directories can be mixed into the same file:

```yaml
version: 1
tunnels:
  - name: app
    subdomain: myapp
    port: 3000

  - name: docs
    subdomain: myapp
    dir: ./docs
    path_prefix: /docs
    strip_prefix: true
```

This publishes `https://myapp.<base-domain>/docs/*` from files in `./docs`.

Redirects can be mixed in too. A redirect route answers with a 3xx itself and needs no local service:

```yaml
version: 1
tunnels:
  - name: app
    subdomain: myapp
    port: 3000

  - name: old-docs
    subdomain: myapp
    path_prefix: /old-docs
    redirect: /docs
    status: 301

  - name: legacy-host
    subdomain: legacy
    redirect: https://myapp.example.com
```

This sends `https://myapp.<base-domain>/old-docs/intro?x=1` to `/docs/intro?x=1` and every `https://legacy.<base-domain>/...` URL to the same path on `https://myapp.example.com`. See [Redirects](#redirects) for details.

## Config Reference

Top-level fields:

- `version` (optional, defaults to `1`; only `1` is supported)
- `server` (optional) - explicit server URL, e.g. `https://example.com`
- `api_key` (optional) - client API key
- `protect` (optional) - shared access-form protection for all routes in this file (`access` is also accepted for compatibility)
- `tunnels` (required) - one or more routes

### `protect`

Applies the same built-in access form and edge session cookie to every tunnel started by this config.

- `user` (optional, default `admin`)
- `protect` (optional, default `false`) - enable protection when no literal password is stored in YAML
- `password` (optional) - literal password or env var name
- `mode` (optional) - `form`, `basic`, or `upstream-basic`; setting a mode enables protection

Notes:
- If `password` is uppercase (for example `EXPOSE_PASSWORD`) and an environment variable with that name exists, `expose up` uses the env var value.
- If no environment variable exists with that name, the `password` value is used as the literal password.
- To supply the password only through `EXPOSE_PASSWORD`, set `protect: true` and omit `password`; `expose up` then uses `EXPOSE_PASSWORD`.
- Legacy `password_env` is still accepted for older configs, but `password` is the canonical field.
- In interactive terminals, `expose up` prompts for a password if protection is enabled and none is available.
- With `mode: upstream-basic`, expose delegates to the local application's Basic Auth. No operator credentials are used or prompted for. See [delegated form authentication](client-configuration.md#delegate-to-the-applications-basic-auth).

For an application that already requires Basic Auth:

```yaml
version: 1
protect:
  mode: upstream-basic
tunnels:
  - subdomain: app
    port: 3000
```

In delegated mode, every service mounted on the same subdomain receives that visitor's Basic credentials. Only combine services you trust with those credentials. Each application must enforce its own authentication. Static directory routes are not supported in this mode; use `form` protection for configs that include them.

### `tunnels[]`

Each entry defines one public host/path route to a local HTTP port, a static directory, or a redirect.

- `name` (optional) - label used in summaries/logs
- `subdomain` (required) - hostname label under your base domain (example: `myapp`)
- `port` (required for HTTP routes) - local HTTP port on `127.0.0.1`
- `dir` (required for static routes) - local directory to serve; relative paths are resolved from the `expose.yml` directory
- `spa` (optional, static only, default `false`) - fall back to `index.html` for missing routes
- `folders` (optional, static only, default `false`) - allow directory listings when no default file exists
- `redirect` (required for redirect routes) - absolute `http://` or `https://` URL, or a same-host path starting with `/`
- `status` (optional, redirect only, default `302`) - `301`, `302`, `303`, `307`, or `308`
- `preserve_path` (optional, redirect only, default `true`) - append the request path below `path_prefix` and the query string to the target
- `path_prefix` (optional, default `/`) - public path mount
- `strip_prefix` (optional, default `false`) - remove `path_prefix` before forwarding; `strip_prefix: true` is rejected on redirect routes, which already drop `path_prefix` when appending the request path

Validation / behavior:
- `subdomain` is normalized (lowercased, scheme/path removed); prefer a hostname label like `myapp`
- each tunnel must set exactly one of `port`, `dir`, or `redirect`
- an explicit `port: 0` or `status: 0` is rejected rather than treated as omitted
- `path_prefix` is normalized (`/api/` becomes `/api`)
- `path_prefix` cannot include query strings or fragments
- duplicate `(subdomain, path_prefix)` routes are rejected
- static routes use the same conservative public-file policy as `expose static` when protection is off

### Redirects

A redirect route matches like any other route (longest `path_prefix` wins) and responds with `Location` instead of forwarding the request. Protection, WAF, and rate limits apply before the redirect, the same as for other routes.

With `preserve_path: true` (the default), the part of the request path below `path_prefix` is appended to the target, and the query string is added to any query already in the target:

| Route | Request | `Location` |
| --- | --- | --- |
| `path_prefix: /`, `redirect: https://new.example.com` | `/a/b?x=1` | `https://new.example.com/a/b?x=1` |
| `path_prefix: /old`, `redirect: /new` | `/old` | `/new` |
| `path_prefix: /old`, `redirect: /new` | `/old/page` | `/new/page` |
| `path_prefix: /find`, `redirect: /search?src=old` | `/find?q=go` | `/search?src=old&q=go` |

Set `preserve_path: false` to send every matching request to exactly the `redirect` URL.

Notes:
- `302` is the default because it is not cached unless the response says so. `301` and `308` are cacheable by default, and expose sends no `Cache-Control` header on redirects, so browsers may keep following a cached permanent redirect after you change or remove it. Switch to a permanent status once the target is final.
- `301`, `302`, and `303` let browsers turn a `POST` into a `GET`. Use `307` or `308` to keep the method and body.
- Rejected targets:
  - protocol-relative targets (`//host`) and same-host paths starting with an encoded slash (`/%2Fhost`)
  - backslashes
  - relative paths without a leading `/`
  - absolute URLs with an empty hostname, a port outside `1`-`65535`, or user credentials
- Every same-host `Location` is serialized with exactly one leading slash, whether the request hits the exact prefix, carries a path below it, or uses `preserve_path: false`. A request path therefore cannot turn a same-host target into a redirect to another host.
- Redirect routes are not supported with `protect.mode: upstream-basic`. Delegated login accepts any `2xx`/`3xx` probe response, so a redirect would accept any credentials.

#### Loop detection

Loop detection at load time is best-effort. For each redirect route, expose follows a request for that route's exact `path_prefix` through same-host redirects, carrying the path below each prefix the same way serving does. It rejects the config if the chain returns to a route with the same path, or does not settle within 20 redirects, the usual browser limit.

These loops can be missed:
- loops that only happen for some paths below a prefix. Only one request per redirect route is followed, the one for its exact `path_prefix`. A loop that needs a particular deeper path, and is never reached from any redirect's exact prefix, passes the check.
- targets that rely on browser path normalization, such as `/other/../old`. Dot segments are not resolved during the check, so the target is matched as written.
- absolute URLs that point back at the same public hostname, because the server's base domain is not known when the file is loaded.

Check redirects like these by hand, for example with `curl -sI`.

## Routing Behavior

- Routes are grouped by `subdomain`.
- `expose up` starts one public tunnel per subdomain.
- Requests are matched by path prefix within that subdomain.
- Longest `path_prefix` wins.
- Prefix matching is segment-aware: `/api` matches `/api` and `/api/users`, but not `/apiv2`.
- If no route matches, the local router returns `404`.

## Credentials and `.env`

`expose up` loads `.env` from the current directory and uses `EXPOSE_*` variables that are not already set in the environment.

Credential sources:

1. `server` / `api_key` in `expose.yml` (if set)
2. `EXPOSE_DOMAIN` / `EXPOSE_API_KEY` from environment or `.env`
3. Saved credentials from `expose login` (`~/.expose/settings.json`)

This means you can keep `expose.yml` non-secret and rely on `expose login` or `.env`.

## Aggregate Dashboard

In an interactive terminal, `expose up` renders one dashboard for all managed subdomains and routes. Session state, server metadata, forwarding targets, visitors, open WebSockets, WAF blocks, request history, and latency percentiles are combined in one view. The Traffic line aggregates inbound and outbound totals and current 1-second rates across every managed route.

## Common Patterns

### Single service (stable subdomain)

```yaml
version: 1
tunnels:
  - subdomain: app
    port: 3000
```

Run:

```bash
expose login --server https://example.com --api-key <key>
expose up
```

### Frontend + API on one host

```yaml
version: 1
tunnels:
  - name: web
    subdomain: myapp
    port: 3000
    path_prefix: /
  - name: api
    subdomain: myapp
    port: 8080
    path_prefix: /api
    strip_prefix: true
```

### App + static docs on one host

```yaml
version: 1
tunnels:
  - name: web
    subdomain: myapp
    port: 3000
    path_prefix: /
  - name: docs
    subdomain: myapp
    dir: ./docs
    path_prefix: /docs
    strip_prefix: true
```

### Move a subdomain

```yaml
version: 1
tunnels:
  - subdomain: old
    redirect: https://new.example.com
```

### Multiple apps on different subdomains

```yaml
version: 1
tunnels:
  - subdomain: app
    port: 3000
  - subdomain: admin
    port: 4000
  - subdomain: docs
    port: 4321
```

## Notes

- `expose up init` requires an interactive terminal.
- `expose up` is project-oriented; `expose http` is still the fastest path for one-off tunnels.
- Tunnel protection here is per-config (shared across all routes), not per-route.
