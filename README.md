# access-gate

Repo: https://github.com/Rizz404/access-gate

A small IP allowlist gate for websites behind nginx. Every site has its own allowlist of IPs and
CIDRs, optionally per path and with an expiry, managed from a web panel, a token API, or a CLI.
Changes take effect on the next request; nginx is never reloaded.

It runs in production in front of my own services, behind Cloudflare and an nftables-restricted
origin. One Go binary, SQLite, no external services.

## How it works

Two interchangeable modes. Use `auth_request` where nginx has the module; use proxy mode where
it does not (e.g. some Plesk builds).

```mermaid
flowchart LR
    subgraph auth_request mode
        C1[Client] --> N1[nginx]
        N1 -- "subrequest /auth<br/>X-Site, X-Real-IP, X-Original-URI" --> G1[access-gate :9181]
        G1 -- "204 allow / 403 deny" --> N1
        N1 -- allowed only --> B1[Backend]
    end
```

```mermaid
flowchart LR
    subgraph proxy mode
        C2[Client] --> N2[nginx]
        N2 --> G2[access-gate :9182]
        G2 -- allowed --> B2[Site upstream]
        G2 -. "denied: 444, nginx closes the connection" .-> N2
    end
```

A request is allowed only if all of these hold:

1. `X-Site` names a site that exists and is enabled.
2. The client IP is valid.
3. Among the site's entries, take those with the **longest path prefix** covering the request
   path (`/admin` covers `/admin/x`, not `/administrator`).
4. One of those entries is unexpired and contains the IP.

An expired `/admin` entry still claims `/admin`, so `/admin` never silently falls back to the
broader `/` rule.

## Design decisions

- **Fail closed.** Unknown or disabled site, empty allowlist, bad IP, DB error, or a gate that is
  down: all mean "denied". nginx treats a failed `auth_request` subrequest as a denial as well.
- **The client IP is not taken from headers it controls.** `X-Real-IP` is honored only from
  peers in `GATE_TRUSTED_PROXIES` (the local nginx). Cloudflare headers are ignored by Go; nginx
  `real_ip` resolves them from Cloudflare's ranges only.
- **Denied clients get no hint (proxy mode).** The gate answers `444` with no body, and nginx
  turns that into a closed connection. Behind Cloudflare a blocked visitor sees a generic origin
  error, not "forbidden". `auth_request` must answer 401/403, so it says 403.
- **Path matching cannot be bypassed by encoding.** Paths are matched case-insensitively after
  decoding. Anything a backend might resolve differently (`%2F`, `%5C`, `..`, `;` parameters,
  NUL) is treated as unknown. An unknown path is denied on any site that has path rules.
- **Decisions come from memory.** Each decision reads an in-memory snapshot. Every write through
  the gate drops the snapshot, and the next request rebuilds it under a lock, so a write is never
  hidden behind a stale copy. Expiry is checked per request.
- **Bounded blast radius for automation.** API tokens can only list, add, and remove entries on
  existing sites. Creating, deleting, or disabling sites stays in the panel. Tokens are stored
  as SHA-256 hashes and shown once.
- **Self-update is authenticated twice.** GitHub's webhook HMAC is verified first. The binary is
  then checked against its SHA-256 and, if `GATE_UPDATE_PUBKEY` is set, an ed25519 signature
  made in CI.

### Benchmark

`go test -bench Allowed -benchmem` checks one decision on a site with 50 entries (dev laptop):

| | ns/op | allocs/op |
|---|---|---|
| SQLite query per request | ~89,000 | 329 |
| In-memory snapshot | ~790 | 1 |

## Threat model

Protects against:

- Visitors whose IP is not allowlisted, including via header spoofing or path tricks.
- Brute-forcing the panel: bcrypt, 5 failures lock that IP for 15 minutes, optional TOTP, and
  single-use codes.
- CSRF on the panel: per-session token, `SameSite=Strict`, and `HttpOnly` cookies.
- A tampered release asset or leaked release token, once signatures are enabled.

Does **not** protect against:

- A backend reachable without going through nginx. Close those ports with a firewall.
- Shared IPs (CGNAT, office or public Wi-Fi). An IP is not a person. For human users, put an
  identity-aware proxy in front (Cloudflare Access, Authelia) and keep the gate as a second
  layer, or for machines that cannot log in.
- Someone who can change this repo's workflows, because the CI holds the signing key.
- The panel itself, which is not behind the allowlist (so you cannot lock yourself out). Keep it
  on loopback or Tailscale.

### When to use something else

| Need | Better fit |
|---|---|
| Only you, from your own devices | Tailscale / WireGuard: do not expose the service at all |
| Login per person, SSO, 2FA for visitors | Cloudflare Access, Authelia, Authentik, oauth2-proxy |
| Static allowlist that rarely changes | nginx `allow`/`deny` |
| Dynamic per-site allowlists for machines, webhooks, or as a second layer | access-gate |

## Try it

Requires Docker. Runs nginx + gate + a whoami backend, then checks real nginx decisions:

```
docker compose -f demo/docker-compose.yml up -d --build
bash demo/smoke.sh
```

Panel: http://127.0.0.1:9180 (password `demo`). Site: http://127.0.0.1:8080.
CI runs the same demo on every push.

## Run

```
echo -n 'yourpassword' | go run . hash      # output goes into GATE_ADMIN_HASH
export GATE_ADMIN_HASH='$2a$10$...'
go run .
```

Admin panel `http://127.0.0.1:9180` · nginx endpoint `http://127.0.0.1:9181/auth` ·
Prometheus `http://127.0.0.1:9181/metrics` · proxy mode `http://127.0.0.1:9182`

| Env | Default | Purpose |
|---|---|---|
| `GATE_ADMIN_HASH` | (required) | bcrypt hash of the admin password |
| `GATE_TOTP_SECRET` | empty | TOTP 2FA for the panel; create with `access-gate totp`; empty = off |
| `GATE_DB` | `access-gate.db` | SQLite file |
| `GATE_ADDR_ADMIN` | `127.0.0.1:9180` | panel and token API |
| `GATE_ADDR_AUTH` | `127.0.0.1:9181` | `/auth` and `/metrics` (keep on loopback) |
| `GATE_ADDR_PROXY` | `127.0.0.1:9182` | proxy mode |
| `GATE_TRUSTED_PROXIES` | `127.0.0.1/32,::1/128` | peers allowed to send `X-Real-IP` |
| `GATE_COOKIE_SECURE` | empty | `1` when the panel is served over HTTPS |
| `GATE_WEBHOOK_SECRET` | empty | GitHub webhook secret; empty = auto-update off |
| `GATE_UPDATE_REPO` | (required with webhook) | `owner/name` the binary is pulled from |
| `GATE_UPDATE_PUBKEY` | empty | ed25519 public key; set = updates must be signed |
| `GATE_STAGE_DIR` | dir of `GATE_DB` | where the new binary is staged |

Subcommands: `hash`, `totp`, `keygen`, `sign FILE`, and the API client `allow`/`list`/`revoke`.

### TOTP

Run `access-gate totp`. Add the printed `otpauth://` URL to your authenticator app. Check that it
shows codes, then set `GATE_TOTP_SECRET` and restart. One step of clock skew (±30 s) is accepted.
A code is accepted at most once.

## nginx

See `deploy/nginx-snippet.conf`. `X-Site` must match the site name in the panel. Send
`X-Original-URI $request_uri` in `auth_request` mode, otherwise only sites without path rules
work. Proxy mode reads the path from the request itself.

## Token API and CLI

Create a token in the panel ("API token"). It is shown once.

```
export GATE_URL=http://127.0.0.1:9180 GATE_TOKEN=ag_...
access-gate allow 1.2.3.4 --site lrc --ttl 2h [--path /admin] [--label phone]
access-gate list --site lrc
access-gate revoke <id> --site lrc
```

| Method | Path | Body / result |
|---|---|---|
| `GET` | `/api/v1/sites/{site}/entries` | list of `{id, cidr, path, label, expires_at}` |
| `POST` | `/api/v1/sites/{site}/entries` | `{cidr, path?, label?, ttl?}` → 201 |
| `DELETE` | `/api/v1/sites/{site}/entries/{id}` | 204; 404 if the entry is not on that site |

All requests take `Authorization: Bearer <token>`. Every change made through the panel or the
API is written to the audit log shown in the panel. The last 5000 changes are kept.

## Metrics

- `gate_decisions_total{site, mode, result}`: `mode` is `auth` or `proxy`, and `result` is
  `allow`, `deny`, or `error`. Unknown sites are labeled `_unknown`, so arbitrary `X-Site`
  values cannot create unbounded series.
- `gate_decision_duration_seconds{mode}`: a histogram of decision time. It excludes the
  upstream call.

## Auto-update from GitHub

A push to `main` triggers GitHub Actions (`.github/workflows/build.yml`). It vets, tests with
`-race`, builds, optionally signs, and uploads the binary to the rolling release `latest`. A
`workflow_run` webhook then calls `POST /hooks/github`. The server downloads the binary from a
fixed release URL, verifies it, and stages it. The process then exits, and systemd
(`deploy/access-gate.service`) installs and starts the new binary.

- Webhook: content type `application/json`, event **Workflow runs**, secret =
  `GATE_WEBHOOK_SECRET`.
- Only `completed` + `success` runs on `main` of `GATE_UPDATE_REPO` are acted on. An identical
  binary is skipped.
- Enable signatures **in this order**, or updates stop:
  1. Run `access-gate keygen` and store `GATE_SIGNING_KEY` as a repo secret.
  2. Push, then confirm the release `latest` contains `access-gate-linux-amd64.sig`.
  3. Set `GATE_UPDATE_PUBKEY` in `/etc/access-gate.env` and restart.

## Limits

- Sessions and login-failure counters live in memory. They are lost on restart, and the gate
  runs as a single instance only.
- Writes made to the SQLite file outside the process are seen only after a restart.
- The denied log keeps the last 200 requests; the audit log keeps the last 5000 changes.

## Development

`go test ./...` runs everything except the race detector, which needs cgo (CI runs `-race`).
The UI uses htmx 2.0.11 and a Tailwind v4 build. Both are embedded in `static/` (no CDN).
After changing classes in `templates/*.html`, rebuild the CSS (Node is needed only for this):

```
mkdir -p /tmp/tw && cd /tmp/tw && npm i tailwindcss @tailwindcss/cli
printf '@import "tailwindcss";\n@source "%s/templates";\n' "$OLDPWD" > input.css
npx @tailwindcss/cli -i input.css -o "$OLDPWD/static/app.css" --minify
```
