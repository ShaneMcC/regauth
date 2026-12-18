# regauth

A small auth server and web UI for a self-hosted Docker registry, built to
replace [Portus](http://port.us.org/). It sits beside a stock `registry:2`
(or `registry:3`), issues its bearer tokens, receives its notifications,
and delivers webhooks.

- **Users, teams, namespaces, repositories**, with the same permission
  model as Portus. Namespaces belong to a team. Visibility is *private*
  (team members only), *protected* (any logged-in user) or *public*
  (everyone). Team roles: *viewer* can pull, *contributor* can also push,
  *owner* can also delete and manage the namespace. Admins can do
  everything. Bot accounts can't use the web UI.
- **Webhooks per namespace**, sent the same way Portus sent them: the raw
  registry event JSON, GET or POST, custom headers and optional basic
  auth. Existing receivers keep working.
- **Webhook deliveries you can debug.** Webhooks fire as soon as the
  registry notifies regauth. Deliveries go through a persistent queue with
  retries and backoff, and each attempt is its own row recording the exact
  request and response. The list is newest first. Redelivering creates a
  new delivery instead of overwriting the old one.
- **Browsing filtered by access.** Anonymous visitors see public
  namespaces, logged-in users see what they can pull. Tag detail shows
  platforms, sizes, labels and config read from the registry. Ctrl+K (or
  `/`) opens a quick search over the repositories, namespaces and pages
  you can see.
  Namespaces and repositories can be marked *unlisted*: they still work
  by direct link and `docker pull`, as their visibility allows, but are
  left out of browsing and search for anyone outside the owning team.
  Outsiders also don't see team names, who pushed what, or empty
  namespaces.
- **App tokens** for `docker login`. Portus app tokens and passwords
  migrate unchanged, since both are bcrypt.
- **OIDC login** (e.g. authentik). Users can link their identity from
  their profile, or it can be linked automatically by email (never by
  username, which anyone with a matching IdP account could claim).
  It can also create accounts on first login, and grant admin from an
  entitlement or group claim. Docker still logs in with a password or app
  token.
- **Brute-force protection.** Failed logins are counted per client IP, and
  an IP that fails too often is locked out, for longer each time it happens
  again. Credential checks are also rate limited per IP. Admins can see and
  clear lockouts.
- **Catalog sync**: a periodic reconcile against `/v2/_catalog` catches
  anything missed while regauth was down.
- **Portus migration**: `regauth migrate-portus`, idempotent, with
  `--dry-run`.

It's a single Go binary with a SQLite database and server-rendered HTML (no JS
build).

## Layout

```
cmd/regauth         entrypoint + CLI subcommands
internal/auth       credentials, rate limiting, permission policy, JWT issuer, /v2/token
internal/hooks      /v2/webhooks/events ingest, webhook dispatcher
internal/registry   registry API client, catalog sync
internal/store      SQLite schema and queries
internal/web        UI handlers, templates, static assets
internal/portus     Portus → regauth migration
```

## Development

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up
```

This builds the `dev` image stage, bind-mounts the source and rebuilds on
change with [air](https://github.com/air-verse/air). Templates and static
files are embedded, so editing them triggers a rebuild too. It starts a
`registry:2` wired to regauth.

- UI: <http://localhost:8471>
- Registry: `localhost:8472`. Docker allows plain HTTP to localhost, so
  `docker login localhost:8472` works.

Create the first admin:

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml exec regauth \
  ./data/air/regauth create-user --username admin --admin
```

State lives in `./data/` (gitignored). Tests run with `go test ./...`.

## Images

`ghcr.io/shanemcc/regauth`, for linux/amd64:

| Tag | Built from |
|---|---|
| `latest`, `vX.Y.Z` | release tags |
| `dev-latest` | every push to `master` |

## Deploying

[`docker-compose.yml`](docker-compose.yml) is a working reference for
regauth plus `registry:2`. In production, put a TLS reverse proxy in front
and serve both from one hostname:

| Path | Goes to |
|---|---|
| `/v2/token` | regauth |
| `/v2/webhooks/events` | **block it publicly**. The registry posts to regauth directly. |
| `/v2/*` | registry (no body size limit, long timeouts, no buffering) |
| everything else | regauth (the UI) |

For example, with Caddy:

```
registry.example.com {
	handle /v2/webhooks/events {
		respond 404
	}
	handle /v2/token {
		reverse_proxy regauth:8080
	}
	handle /v2/* {
		request_body {
			max_size 0
		}
		reverse_proxy registry:5000 {
			flush_interval -1
		}
	}
	handle {
		reverse_proxy regauth:8080
	}
}
```

regauth needs to know the real client IP for rate limiting, so the proxy must
set `X-Forwarded-For` (Caddy does by default), and its address must be in
`REGAUTH_TRUSTED_PROXIES`. Nothing is trusted by default, so set it, e.g. to
`172.16.0.0/12` for a proxy on a default docker network. Only list addresses
that are proxies: anything listed can claim to be any client.

On first start, regauth generates `token.key`/`token.crt` in its data
directory if they don't exist. Give the certificate to the registry as
`auth.token.rootcertbundle`. The registry also needs its notification
endpoint pointed at regauth, with the shared secret:

```
REGISTRY_AUTH_TOKEN_REALM=https://registry.example.com/v2/token
REGISTRY_AUTH_TOKEN_SERVICE=registry.example.com
REGISTRY_AUTH_TOKEN_ISSUER=registry.example.com
REGISTRY_AUTH_TOKEN_ROOTCERTBUNDLE=/certs/token.crt
REGISTRY_NOTIFICATIONS_ENDPOINTS: [{name: regauth, url: http://regauth:8080/v2/webhooks/events,
                                    headers: {Authorization: [Bearer <REGAUTH_NOTIFY_SECRET>]}}]
```

### Migrating from Portus

1. Point `REGAUTH_TOKEN_KEY`/`REGAUTH_TOKEN_CERT` at Portus' existing
   signing key and certificate. The registry's `rootcertbundle` then doesn't
   change, and tokens from either server verify during the switch.
2. With Portus still running, import its data. Re-running is safe, so run
   it again just before cutting over:
   ```sh
   docker compose run --rm regauth migrate-portus \
     --dsn 'root:PASSWORD@tcp(portus-db:3306)/portus_production?parseTime=true' --dry-run
   docker compose run --rm regauth migrate-portus --dsn '...'
   ```
3. Switch the registry's token realm and notification endpoint to regauth,
   and route `/v2/token` to it.
4. If Portus stays up for reference and still receives notifications,
   disable its webhooks first, or every push is delivered twice.

### Configuration

| Variable | Default | |
|---|---|---|
| `REGAUTH_LISTEN` | `:8080` | |
| `REGAUTH_BASE_URL` | `http://localhost:8080` | Public URL of the UI. Cookies are `Secure` when it's https. |
| `REGAUTH_REGISTRY_HOST` | host of base URL | Hostname shown in pull commands |
| `REGAUTH_SITE_NAME` | `Registry` | Name in the page header and titles |
| `REGAUTH_SERVICE` / `REGAUTH_ISSUER` | registry host | Must match the registry's token `service`/`issuer` |
| `REGAUTH_DATA_DIR` | `./data` (`/data` in the image) | SQLite DB and generated key pair |
| `REGAUTH_DB` | `$DATA_DIR/regauth.db` | |
| `REGAUTH_TOKEN_KEY` / `REGAUTH_TOKEN_CERT` | `$DATA_DIR/token.{key,crt}` | RSA or EC (P-256/P-384) |
| `REGAUTH_TOKEN_TTL` | `15m` | |
| `REGAUTH_REGISTRY_URL` | `http://registry:5000` | Direct registry URL, used for sync and inspection |
| `REGAUTH_SYNC_INTERVAL` | `15m` | `0` disables periodic sync |
| `REGAUTH_NOTIFY_SECRET` | unset | Bearer token the registry must send with notifications. Set it. |
| `REGAUTH_DELIVERY_WORKERS` | `4` | |
| `REGAUTH_DELIVERY_RETENTION` | `4320h` (180d) | Finished deliveries older than this are purged |
| `REGAUTH_TRUSTED_PROXIES` | none | CIDRs allowed to set `X-Forwarded-For` (your reverse proxy) |
| `REGAUTH_AUTH_MAX_FAILURES` | `10` | Failed logins from one IP (IPv6: one /64) before it's locked out. `0` disables lockout. |
| `REGAUTH_AUTH_FAILURE_WINDOW` | `15m` | Window those failures are counted over |
| `REGAUTH_AUTH_LOCKOUT` | `15m` | First lockout. Each repeat within a day doubles it. |
| `REGAUTH_AUTH_MAX_LOCKOUT` | `24h` | Cap on lockout length |
| `REGAUTH_AUTH_RATE` / `REGAUTH_AUTH_BURST` | `5` / `30` | Credential checks per second per IP, and burst size. `0` rate disables it. |
| `REGAUTH_AUTH_ALLOWLIST` | unset | CIDRs that are never rate limited or locked out |
| `REGAUTH_AUTH_CACHE_TTL` | `5m` | How long a successful credential check is remembered. `0` disables the cache. |
| `REGAUTH_LOG_LEVEL` / `REGAUTH_LOG_FORMAT` | `info` / text | `debug`; `json` |
| `REGAUTH_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET` | unset | Enables OIDC. Redirect URI is `$BASE_URL/auth/oidc/callback`. |
| `REGAUTH_OIDC_NAME` | `SSO` | Login button label |
| `REGAUTH_OIDC_SCOPES` | `openid profile email` | |
| `REGAUTH_OIDC_LINK_BY_EMAIL` | `true` | Link to the existing, not yet linked user with the same email. If more than one user has it, nothing is linked. |
| `REGAUTH_OIDC_REQUIRE_VERIFIED_EMAIL` | `true` | Only link by email when the provider says it's verified (`email_verified`) |
| `REGAUTH_OIDC_AUTO_CREATE` | `false` | Create unknown users on first login |
| `REGAUTH_OIDC_ADMIN_VALUE` | unset | Grant admin when the admin claim contains this value, revoke it otherwise (checked at each login) |
| `REGAUTH_OIDC_ADMIN_CLAIM` | `entitlements` | Claim to look in. With `entitlements` (authentik's application entitlements), that scope is requested automatically. |

### CLI

```
regauth serve
regauth create-user --username NAME [--email E] [--admin] [--bot]   # password from $REGAUTH_PASSWORD or stdin
regauth set-password --username NAME
regauth migrate-portus --dsn 'user:pass@tcp(db:3306)/portus_production?parseTime=true' [--deliveries 100] [--dry-run]
regauth version
```

In a container, run them as `docker compose exec regauth regauth <command>`.

## Behaviour notes

- Usernames are case-insensitive, as in Portus.
- The global namespace (repositories with no `/`, e.g. `registry.example.com/foo`)
  follows its visibility like any other. Portus let every logged-in user pull
  from it whatever its visibility said; regauth doesn't.
- Webhooks fire for tagged manifest pushes and for deletes, as in Portus.
  Untagged pushes (the per-platform and attestation manifests under a tagged
  image index) are skipped unless you turn off *tagged only* on the webhook.
- Webhooks can't point at the registry (the host in `REGAUTH_REGISTRY_URL`),
  by name or address. Namespace owners can read delivery responses, and the
  registry's debug listener answers without a token.
- A failed delivery is retried on connection errors, 5xx, 408 and 429,
  after 30s, 2m, 8m and so on, up to the webhook's attempt limit (default 3).
  A 4xx response is not retried.
- Deleting a tag in the UI deletes its manifest, which removes every tag
  pointing at that digest. The UI lists those tags before you confirm. Blobs
  are only reclaimed when you run the registry's garbage collector.
- Pushing requires the namespace to exist already, as in Portus. Create it
  in the UI first. Team owners can create namespaces for their teams, but
  only admins can create one the registry already has repositories under,
  since the namespace's team would get access to them.
- **Registry health.** regauth checks the registry every 30 seconds. If it
  doesn't answer, browsing shows an error page. If it answers but looks
  wrong, regauth treats it as *faulty*. That means an empty catalog while
  repositories are known, most known repositories missing, or a sync that
  would remove more than max(5, 20%) of them; usually the registry is on
  the wrong storage. While faulty, the sync changes nothing, tokens only
  grant pull, browsing shows an error page, and tag deletion is refused.
  It clears by itself once the registry looks right again. If the change
  is real, an admin can accept it from the Admin page.
- **Monitoring.** Every page includes `<!-- registry status: okay -->` when
  the registry is healthy and the database answers, so an external monitor
  can watch for that string on `/`. `/healthz` checks only the database:
  it's what Docker's healthcheck uses, and the registry container waits for
  it.
