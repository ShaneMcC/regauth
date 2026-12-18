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
  platforms, sizes, labels and config read from the registry.
- **App tokens** for `docker login`. Portus app tokens and passwords
  migrate unchanged, since both are bcrypt.
- **OIDC login** (e.g. authentik). It can link to existing accounts by
  username or verified email, create accounts on first login, and grant
  admin from a group claim. Docker still logs in with a password or app
  token.
- **Catalog sync**: a periodic reconcile against `/v2/_catalog` catches
  anything missed while regauth was down.
- **Portus migration**: `regauth migrate-portus`, idempotent, with
  `--dry-run`.

It's a single Go binary with a SQLite database and server-rendered HTML (no JS
build).

## Layout

```
cmd/regauth         entrypoint + CLI subcommands
internal/auth       credentials, permission policy, JWT issuer, /v2/token
internal/hooks      /v2/webhooks/events ingest, webhook dispatcher
internal/registry   registry API client, catalog sync
internal/store      SQLite schema and queries
internal/web        UI handlers, templates, static assets
internal/portus     Portus → regauth migration
deploy/             reference Caddy + registry + regauth deployment and cutover runbook
```

## Running

```sh
go build ./cmd/regauth
REGAUTH_BASE_URL=http://localhost:8080 ./regauth create-user --username admin --admin
REGAUTH_BASE_URL=http://localhost:8080 ./regauth serve
```

On first start, regauth generates `token.key`/`token.crt` in the data
directory if they don't exist. Give the certificate to the registry as
`auth.token.rootcertbundle`. To take over from Portus, point
`REGAUTH_TOKEN_KEY`/`REGAUTH_TOKEN_CERT` at Portus' existing key pair
instead, so the registry config doesn't change.

Registry configuration (env form):

```
REGISTRY_AUTH_TOKEN_REALM=https://registry.example.com/v2/token
REGISTRY_AUTH_TOKEN_SERVICE=registry.example.com
REGISTRY_AUTH_TOKEN_ISSUER=registry.example.com
REGISTRY_AUTH_TOKEN_ROOTCERTBUNDLE=/certs/token.crt
REGISTRY_NOTIFICATIONS_ENDPOINTS: [{name: regauth, url: http://regauth:8080/v2/webhooks/events,
                                    headers: {Authorization: [Bearer <REGAUTH_NOTIFY_SECRET>]}}]
```

See [deploy/](deploy/) for a full compose setup and the cutover runbook.

### Configuration

| Variable | Default | |
|---|---|---|
| `REGAUTH_LISTEN` | `:8080` | |
| `REGAUTH_BASE_URL` | `http://localhost:8080` | Public URL of the UI. Cookies are `Secure` when it's https. |
| `REGAUTH_REGISTRY_HOST` | host of base URL | Hostname shown in pull commands |
| `REGAUTH_SERVICE` / `REGAUTH_ISSUER` | registry host | Must match the registry's token `service`/`issuer` |
| `REGAUTH_DATA_DIR` | `./data` | SQLite DB and generated key pair |
| `REGAUTH_DB` | `$DATA_DIR/regauth.db` | |
| `REGAUTH_TOKEN_KEY` / `REGAUTH_TOKEN_CERT` | `$DATA_DIR/token.{key,crt}` | RSA or EC (P-256/P-384) |
| `REGAUTH_TOKEN_TTL` | `15m` | |
| `REGAUTH_REGISTRY_URL` | `http://registry:5000` | Direct registry URL, used for sync and inspection |
| `REGAUTH_SYNC_INTERVAL` | `15m` | `0` disables periodic sync |
| `REGAUTH_NOTIFY_SECRET` | unset | Bearer token the registry must send with notifications. Set it. |
| `REGAUTH_DELIVERY_WORKERS` | `4` | |
| `REGAUTH_DELIVERY_RETENTION` | `4320h` (180d) | Finished deliveries older than this are purged |
| `REGAUTH_LOG_LEVEL` / `REGAUTH_LOG_FORMAT` | `info` / text | `debug`; `json` |
| `REGAUTH_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET` | unset | Enables OIDC. Redirect URI is `$BASE_URL/auth/oidc/callback`. |
| `REGAUTH_OIDC_NAME` | `SSO` | Login button label |
| `REGAUTH_OIDC_LINK_BY_USERNAME` | `true` | Link to an existing user with the same `preferred_username` |
| `REGAUTH_OIDC_LINK_BY_EMAIL` | `false` | Link by verified email |
| `REGAUTH_OIDC_AUTO_CREATE` | `false` | Create unknown users on first login |
| `REGAUTH_OIDC_ADMIN_GROUP` | unset | Group claim value that grants admin (synced each login) |
| `REGAUTH_OIDC_GROUPS_CLAIM` | `groups` | |

### CLI

```
regauth serve
regauth create-user --username NAME [--email E] [--admin] [--bot]   # password from $REGAUTH_PASSWORD or stdin
regauth set-password --username NAME
regauth migrate-portus --dsn 'user:pass@tcp(db:3306)/portus_production?parseTime=true' [--deliveries 100] [--dry-run]
```

## Images

CI publishes `ghcr.io/shanemcc/regauth` (amd64 and arm64). This is the
image to run in production. regauth is the auth server for the registry, so
pulling regauth from that same registry would leave you stuck if it ever
broke. The same images are mirrored to `registry.shanemcc.net/shanemcc/regauth`
when credentials are configured, on a best-effort basis.

## Behaviour notes

- Usernames are case-insensitive, as in Portus.
- Webhooks fire for manifest pushes, both tagged and untagged (the
  per-platform manifests of a multi-arch push have no tag), and for deletes,
  as in Portus. Set *tagged only* on a webhook to skip untagged pushes.
- A failed delivery is retried on connection errors, 5xx, 408 and 429,
  after 30s, 2m, 8m and so on, up to the webhook's attempt limit (default 3).
  A 4xx response is not retried.
- Deleting a tag in the UI deletes its manifest, which removes every tag
  pointing at that digest. The UI lists those tags before you confirm. Blobs
  are only reclaimed when you run the registry's garbage collector.
- Pushing requires the namespace to exist already, as in Portus. Create it
  in the UI first.
