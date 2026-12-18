# regauth

> [!CAUTION]
> This code was written entirely by an LLM (Claude) and hasn't been reviewed by a human. It runs my
> own registry instance and works for how I use it, but I offer no guarantees beyond that. It is
> provided as-is, without warranty of any kind (see [LICENSE](LICENSE)).

An auth server and web UI for a self-hosted Docker registry, built to
replace [Portus](http://port.us.org/). It sits beside a stock `registry:2`
(or `registry:3`), issues its bearer tokens, receives its notifications and
delivers webhooks.

- **Users, teams and namespaces** with Portus' permission model. Each
  namespace belongs to a team and is *private* (team members), *protected*
  (any logged-in user) or *public* (everyone). Team members are *viewers*
  (pull), *contributors* (push) or *owners* (delete, manage). Bot accounts
  can't use the web UI.
- **Webhooks** per namespace, with the same payload Portus sent: the
  registry's event JSON, by GET or POST, with custom headers and optional
  basic auth. Deliveries are queued and retried, and every attempt is kept
  with its request and response. You can redeliver any of them.
- **Browsing** shows each user what they can pull: tags with platforms,
  sizes and labels, plus a quick search (Ctrl+K). Namespaces and
  repositories can be *unlisted*: they work by direct link but stay out of
  browsing for anyone outside the team.
- **App tokens** for `docker login`.
- **OIDC login**. Users can link an identity provider login from their
  profile, accounts can be created on first login, logins can be matched
  to existing users by email, and admin can be granted from a claim.
- **Brute-force protection**: per-IP rate limiting and lockouts, which
  admins can clear.
- **Catalog sync** picks up anything pushed while regauth was down.
- **Portus migration**: users (passwords and app tokens carry over),
  teams, namespaces, webhooks and recent deliveries. It can be re-run.

It's a single Go binary with a SQLite database and server-rendered pages.

## Quick start

To try it on one machine, copy [`docker-compose.yml`](docker-compose.yml)
(or clone the repo) and run:

```sh
mkdir -p data/regauth && sudo chown 10001 data/regauth
docker compose up -d
docker compose exec regauth regauth create-user --username admin --admin
```

regauth runs as uid 10001, so it needs to own its data directory. Without
the `chown`, Docker creates the directory as root and regauth can't start.

Open <http://localhost:8080> and log in. Pushing needs a namespace, and a
namespace needs a team, so create a team under **Teams**, then a namespace
for it. Then:

```sh
docker login localhost:5000
docker pull alpine
docker tag alpine localhost:5000/<namespace>/alpine
docker push localhost:5000/<namespace>/alpine
```

## Production

regauth and the registry share one hostname behind a TLS reverse proxy.
These steps use `registry.example.com`.

1. **Configure the compose file.** Set these, in a `.env` file next to it or
   in your environment:

   ```sh
   REGAUTH_URL=https://registry.example.com
   REGISTRY_HOST=registry.example.com
   REGAUTH_NOTIFY_SECRET=...   # e.g. openssl rand -hex 32
   ```

   The notify secret stops anyone who can reach regauth from faking push
   events.

2. **Add the reverse proxy.** Put it on the same Docker network as
   regauth and the registry, and remove the `ports:` sections from the
   compose file so traffic only comes in through the proxy. Route by path:

   | Path | Goes to |
   |---|---|
   | `/v2/token` | regauth |
   | `/v2/webhooks/events` | nothing: block it. The registry reaches regauth directly. |
   | `/v2/*` | registry, with no body size limit and no buffering |
   | everything else | regauth |

   With Caddy:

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

3. **Trust the proxy.** Set `REGAUTH_TRUSTED_PROXIES` on regauth to the
   proxy's address or network, e.g. `172.16.0.0/12` for a proxy on a
   default Docker network. regauth then takes the client IP from
   `X-Forwarded-For`, so only list proxies. Without it, every client
   appears to come from the proxy, so one client failing to log in locks
   out everyone.

4. **Start it.** Create the data directory, start the stack and create
   an admin, team and namespace, as in the quick start.

5. **Optionally, set up OIDC.** Register regauth with your identity
   provider, using `https://registry.example.com/auth/oidc/callback` as
   the redirect URI. Then set `REGAUTH_OIDC_ISSUER`, `_CLIENT_ID` and
   `_CLIENT_SECRET`. See [Configuration](#configuration) for account
   creation and admin mapping. Docker still logs in with a password or an
   app token.

`data/regauth` holds the database and the token signing key, so back it
up. To upgrade, run `docker compose pull && docker compose up -d`. Schema
changes are applied on start.

### Using an existing registry

On first start, regauth generates `token.key` and `token.crt` in its data
directory. The registry needs that certificate, the token settings, and a
notification endpoint that sends the secret. In compose form:

```yaml
REGISTRY_AUTH_TOKEN_REALM: https://registry.example.com/v2/token
REGISTRY_AUTH_TOKEN_SERVICE: registry.example.com
REGISTRY_AUTH_TOKEN_ISSUER: registry.example.com
REGISTRY_AUTH_TOKEN_ROOTCERTBUNDLE: /certs/token.crt
REGISTRY_NOTIFICATIONS_ENDPOINTS: |
  - name: regauth
    url: http://regauth:8080/v2/webhooks/events
    headers:
      Authorization: [Bearer <REGAUTH_NOTIFY_SECRET>]
```

Deletes from the UI also need `REGISTRY_STORAGE_DELETE_ENABLED: "true"`.

### Migrating from Portus

1. Point `REGAUTH_TOKEN_KEY` and `REGAUTH_TOKEN_CERT` at Portus' signing
   key and certificate. The registry's `rootcertbundle` then stays the
   same, and tokens from either server are accepted during the switch.
2. With Portus still running, import its data. It's safe to re-run, so
   run it again just before cutting over:
   ```sh
   docker compose run --rm regauth migrate-portus \
     --dsn 'root:PASSWORD@tcp(portus-db:3306)/portus_production?parseTime=true' --dry-run
   docker compose run --rm regauth migrate-portus --dsn '...'
   ```
3. Point the registry's token realm and notification endpoint at regauth,
   and route `/v2/token` to it.
4. If Portus keeps running and still receives notifications, disable its
   webhooks, or every push will be delivered twice.

Repositories without a namespace (`registry.example.com/foo`) live in
Portus' global namespace, which is migrated with the rest. regauth
enforces that namespace's visibility, which Portus didn't.

## Configuration

All configuration is through environment variables.

| Variable | Default | |
|---|---|---|
| `REGAUTH_BASE_URL` | `http://localhost:8080` | Public URL of the UI. Cookies are `Secure` when it's https. |
| `REGAUTH_REGISTRY_HOST` | host of the base URL | Hostname shown in pull commands |
| `REGAUTH_SERVICE` / `REGAUTH_ISSUER` | registry host | Must match the registry's token `service`/`issuer` |
| `REGAUTH_REGISTRY_URL` | `http://registry:5000` | How regauth reaches the registry directly |
| `REGAUTH_NOTIFY_SECRET` | unset | Bearer token the registry sends with notifications |
| `REGAUTH_TRUSTED_PROXIES` | none | CIDRs allowed to set `X-Forwarded-For` |
| `REGAUTH_SITE_NAME` | `Registry` | Shown in the header and page titles |
| `REGAUTH_LISTEN` | `:8080` | |
| `REGAUTH_DATA_DIR` | `./data` (`/data` in the image) | |
| `REGAUTH_DB` | `$DATA_DIR/regauth.db` | |
| `REGAUTH_TOKEN_KEY` / `REGAUTH_TOKEN_CERT` | `$DATA_DIR/token.{key,crt}` | RSA or EC (P-256/P-384). Generated if missing. |
| `REGAUTH_TOKEN_TTL` | `15m` | |
| `REGAUTH_SYNC_INTERVAL` | `15m` | `0` disables catalog sync |
| `REGAUTH_DELIVERY_WORKERS` | `4` | |
| `REGAUTH_DELIVERY_RETENTION` | `4320h` (180 days) | Finished deliveries older than this are deleted |
| `REGAUTH_AUTH_MAX_FAILURES` | `10` | Failed logins from one IP (or IPv6 /64) before lockout. `0` disables lockout. |
| `REGAUTH_AUTH_FAILURE_WINDOW` | `15m` | |
| `REGAUTH_AUTH_LOCKOUT` / `REGAUTH_AUTH_MAX_LOCKOUT` | `15m` / `24h` | Lockouts double on each repeat within a day, up to the max. |
| `REGAUTH_AUTH_RATE` / `REGAUTH_AUTH_BURST` | `5` / `30` | Credential checks per second per IP. `0` disables. |
| `REGAUTH_AUTH_ALLOWLIST` | unset | CIDRs exempt from rate limiting and lockout |
| `REGAUTH_AUTH_CACHE_TTL` | `5m` | How long a successful credential check is cached. `0` disables. |
| `REGAUTH_LOG_LEVEL` / `REGAUTH_LOG_FORMAT` | `info` / text | Also `debug` / `json` |
| `REGAUTH_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET` | unset | Enables OIDC |
| `REGAUTH_OIDC_NAME` | `SSO` | Login button label |
| `REGAUTH_OIDC_SCOPES` | `openid profile email` | |
| `REGAUTH_OIDC_AUTO_CREATE` | `false` | Create an account on first login |
| `REGAUTH_OIDC_LINK_BY_EMAIL` | `true` | Match a first login to an existing user by email |
| `REGAUTH_OIDC_REQUIRE_VERIFIED_EMAIL` | `true` | Only match emails the provider marks verified |
| `REGAUTH_OIDC_ADMIN_VALUE` | unset | Grant admin when the admin claim contains this value, and revoke it when it doesn't. Checked at each login. |
| `REGAUTH_OIDC_ADMIN_CLAIM` | `entitlements` | Claim to check. The `entitlements` scope (used by authentik) is requested automatically. |

## CLI

```
regauth serve
regauth create-user --username NAME [--email E] [--admin] [--bot]   # password from $REGAUTH_PASSWORD or stdin
regauth set-password --username NAME
regauth migrate-portus --dsn DSN [--deliveries 100] [--dry-run]
regauth version
```

In the container: `docker compose exec regauth regauth <command>`.

## Behaviour notes

- Usernames are case-insensitive.
- Webhooks fire for tagged pushes and deletes. Untagged manifests, such as
  the per-platform and attestation manifests under a multi-arch image,
  only fire if you turn off *tagged only* on the webhook.
- Webhooks can't point at the registry's own host.
- Failed deliveries are retried on connection errors, 5xx, 408 and 429,
  after 30s, 2m, 8m and so on, up to the webhook's attempt limit (3 by
  default).
- Deleting a tag deletes its manifest, which removes every tag that points
  at the same digest. The UI lists those tags before you confirm. Disk
  space is only reclaimed when you run the registry's garbage collector.
- Team owners can create namespaces for their teams. Only admins can
  create a namespace that already has repositories in the registry.
- If the registry looks wrong (an empty catalog when repositories are
  known, or most of them missing, which usually means it's on the wrong
  storage), regauth stops syncing, only grants pull, and refuses deletes
  until it recovers. If the change is real, an admin can accept it from
  the Admin page.
- For monitoring, every page includes `<!-- registry status: okay -->`
  while the registry and database are healthy. `/healthz` checks only the
  database.

## Development

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up
```

This builds the `dev` image stage, bind-mounts the source and rebuilds on
change with [air](https://github.com/air-verse/air). The UI is at
<http://localhost:8471> and the registry at `localhost:8472`. Create an
admin with:

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml exec regauth \
  ./data/air/regauth create-user --username admin --admin
```

State lives in `./data/`. Run the tests with `go test ./...`.

```
cmd/regauth         entrypoint and CLI subcommands
internal/auth       credentials, rate limiting, permission policy, token issuer
internal/hooks      registry notification ingest, webhook dispatcher
internal/registry   registry API client, catalog sync, health checks
internal/store      SQLite schema and queries
internal/web        UI handlers, templates, static assets
internal/portus     Portus migration
```

Images are published to `ghcr.io/shanemcc/regauth`: `latest` and `vX.Y.Z`
from release tags, and `dev-latest` from `master`.

## Licence

[MIT No Attribution](LICENSE). The licences of the Go modules compiled
into regauth are in `/notices/CREDITS` in the image. The bundled fonts are
under the [SIL Open Font License](internal/web/static/fonts/OFL.txt).
