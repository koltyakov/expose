---
name: expose
description: Give local work a public HTTPS URL with the expose CLI, a self-hosted tunnel. Use it to share a dev server or local port, receive webhooks or OAuth callbacks on localhost, open a local app on a phone, let a client or reviewer open a local page behind a password, publish a folder, build output, report or HTML page as a hosted site, or put several local services behind one hostname with expose.yml. Also use it when the user mentions expose, `expose http`, `expose static`, `expose pub`, `expose up` or an expose.yml file, or asks for an ngrok or Cloudflare Tunnel alternative and expose is installed. Not for Docker EXPOSE, opening firewall ports, or deploying to a cloud host.
---

# expose

`expose` connects a local port or folder to a public HTTPS hostname on the user's own server.

## Pick a command

| Goal | Command | Lifetime |
| --- | --- | --- |
| Share a running local HTTP app | `expose http 3000` | While the process runs |
| Serve a folder from this machine | `expose static ./dist` | While the process runs |
| Host a finished static site on the server | `expose pub ./dist` | 7 days by default, no process needed |
| Several services or paths together | `expose up` with `expose.yml` | While the process runs |

To hand someone a finished report or build, prefer `pub`. It exits when the upload finishes, and the link keeps working after your session ends. Use `static` when the user wants the folder served from this machine, is still editing it, or needs a password (`--protect`), which `pub` doesn't have.

## Before you start

- Everything here is reachable from the internet, and bots find new hostnames quickly. Only expose what the user asked to share. If it is an admin panel, has real data, or has no login of its own, add a password or ask first.
- Check access with `expose list --json`. It confirms that the login works and shows names already in use.
- Before `static`, request the URL of each `connected` tunnel in that list. If one already returns the page or listing of this folder, give the user that URL and start nothing. A second `static` for the same folder takes over its hostname and interrupts it.
- If credentials are missing, ask the user to run plain `expose login` in their own terminal. It prompts for the server and the key. Some CLI errors and docs suggest `--api-key <key>`, but don't pass that on, because it leaves the key in shell history. Don't ask for the key in chat, and don't read it from `~/.expose` or `.env`.
- `expose profile list --json` shows saved servers without keys. Select one with `--profile NAME`, placed after the command.

## Start a tunnel

`http`, `static` and `up` run until stopped, so a foreground call blocks you forever. The ready timeout limits only the wait for the first connection. Run the tunnel in the background, log to a file, and wait for the `tunnel ready` record:

```bash
export EXPOSE_LOG_FORMAT=json EXPOSE_LOG_REQUESTS=false EXPOSE_READY_TIMEOUT=30s
log=$(mktemp)
nohup expose http 3000 >"$log" 2>&1 </dev/null &
pid=$!
while kill -0 "$pid" 2>/dev/null && ! grep -q '"tunnel ready"' "$log"; do sleep 0.5; done
url=$(sed -n 's/.*"public_url":"\([^"]*\)".*/\1/p' "$log" | head -1)
if [ -n "$url" ]; then echo "url=$url pid=$pid log=$log password=$EXPOSE_PASSWORD"; else cat "$log"; fi
```

Keep each command on its own line. If you join them with `&&` in bash, the final `&` runs the whole chain in a subshell, so `$log` and a generated password are lost and `$pid` is the subshell, not the tunnel.

The same variables work for `static` and `up`, and need v0.32.4 or newer. Prefer them to the `--json`, `--log-requests` and `--ready-timeout` flags, which `expose http` ignores together with `--protect` in releases up to v0.34.1. If your shell tool has its own background mode, use that instead of `nohup ... &`.

`tunnel ready` does not mean the local app works, because the tunnel connects even when nothing listens on the port. Request the URL with `curl -sS -i "$url"` before you share it.

Useful options:

- `--domain=myapp` gives a stable name, `myapp.<server domain>`. Use it for webhooks and OAuth callbacks, where the URL must survive a restart. Pass the label, not a full hostname.
- Set `EXPOSE_LOG_REQUESTS=true` when you want to watch webhooks arrive. Each request is logged with method, path and status, without bodies.

For `static`:

- It reads files from disk on each request, so edits show up on reload. It renders `.md` files as HTML pages, so don't convert them yourself.
- Add `--folders` to list files when there is no `index.html` or `README.md`, and `--spa` for client-side routing.
- Without a password, it returns `404` for file types outside a web and document list, such as `.dmg`, `.apk` or `.exe`, and hides them from listings. Allow the ones the user wants to share, for example `--allow='**/*.dmg'`. With `--protect`, all types are served. Hidden files such as `.env` stay blocked either way.
- Each folder keeps one hostname on this machine, so the URL survives a restart without `--domain`.

Tell the user the URL, whether it has a password, and how to stop it. Stop it with `kill <pid>` when the work is done, unless they want it kept. Never use `pkill expose`, which would also stop tunnels the user started.

## Add a password

Pass the password in the environment. For `http` and `static`, add `--protect` so the command fails instead of opening an unprotected tunnel if the password is missing. `up` has no such flag and uses the `protect:` block shown below.

```bash
export EXPOSE_PASSWORD=$(openssl rand -hex 12)
# next, run the startup lines above with: expose http 3000 --protect
```

The username is `admin` unless `EXPOSE_USER` is set. Give both to the user. A plain `curl` must now return `401`. The protection is a login form, so `curl -u` fails too. To get past it, run this where `EXPOSE_PASSWORD` is still set, since a new shell call may have lost it:

```bash
curl -sS -i -H "$(expose auth curl --url "$url" --format header)" "$url"
```

If the app already uses Basic Auth, `expose.yml` with `protect:` and `mode: upstream-basic` shows a login form that accepts the app's own credentials.

## Publish a site

```bash
expose pub ./dist --domain=docs --ttl=24h --json
```

This prints one JSON object with `url` and `expires_at`, then exits.

- The folder needs a root `index.html`. Publish the build output, not the project root.
- Publishing the same folder again keeps its URL, uploads only changes, and restarts the expiry. It also deletes remote files that are gone locally.
- Hidden files, `node_modules` and common secret filenames are skipped. Secrets inside JavaScript or HTML are not detected, so check for them.
- Unknown paths return the root `index.html` with status 200. To check a page, look at its content, not only the status.
- `--ttl=0` and `--root` need a service admin key.
- `expose pub delete --domain=docs --json` removes the site permanently. Do it only when the user asks or for a site you published as a test.
- `--watch` and `pub connect` keep running. Skip them unless the user wants live updates or stats.

## Run several services

Write `expose.yml` yourself. `expose up init` needs a terminal. Use block style, because the parser rejects inline `{...}` entries. Keep `server`, `api_key` and passwords out of the file.

```yaml
version: 1
# Uncomment for a password on all routes, read from EXPOSE_PASSWORD:
# protect:
#   protect: true
tunnels:
  - name: web
    subdomain: myapp
    port: 3000
  - name: api
    subdomain: myapp
    port: 8080
    path_prefix: /api
    strip_prefix: true
```

Each route sets exactly one of `port`, `dir` or `redirect`. `strip_prefix: true` sends `/api/users` to the service as `/users`.

Start it with the same background pattern, replacing `expose http 3000` with `expose up`. It logs one `tunnel ready` record per subdomain, not per route, with the subdomain in `group`. The example above has one subdomain, so the startup lines work unchanged. With more, wait for that many records.

## Fix problems

| Symptom | Cause and fix |
| --- | --- |
| `502` with `local upstream unavailable` | Nothing answers on `127.0.0.1:<port>`. Start the app, or bind it to `127.0.0.1` if it listens only on IPv6 `::1`. |
| The app itself rejects the host | The app receives the public hostname in `Host`. Allow it, for example in Vite `server.allowedHosts` or Django `ALLOWED_HOSTS`. |
| `403` with `X-Expose-Error: waf` | The server's firewall blocked the request. For dot-prefixed paths the app serves on purpose, set `EXPOSE_WAF_IGNORE_PATHS=/path`. Other rules can't be changed from the client. |
| `401` on a tunnel you didn't protect | `EXPOSE_PASSWORD` is set in the environment or `.env`, which turns protection on. |
| `client disconnected; reconnecting` every few seconds | Another client on this machine uses the same `--domain` or the same `static` folder. They keep replacing each other, and both report `tunnel ready`. Stop yours or pick another name. |
| `hostname already in use` | A published site or another machine holds the name. Pick another one. Don't delete a site to free its name without asking. |
| `refusing to send the API key` | The `.env` or `expose.yml` in this folder names a different server than the saved login. Ask the user which one is right, then pass `--profile`. Don't override it with `--server` on your own. |
| `unauthorized` | The key is wrong or revoked. The user must log in again. |

Client commands load `EXPOSE_*` variables from `.env` in the current directory, so check there when settings look wrong. Look at names only, for example `grep -o '^EXPOSE_[A-Z_]*' .env`.

Ignore `update available` records. Don't run `expose update`, `expose server` or `expose apikey` unless the user asks.

For anything else, run `expose <command> --help` or read the [documentation](https://github.com/koltyakov/expose/tree/main/docs).
