CREATE TABLE IF NOT EXISTS users (
	id            INTEGER PRIMARY KEY,
	username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
	email         TEXT NOT NULL DEFAULT '',
	display_name  TEXT NOT NULL DEFAULT '',
	password_hash TEXT NOT NULL DEFAULT '',
	admin         INTEGER NOT NULL DEFAULT 0,
	enabled       INTEGER NOT NULL DEFAULT 1,
	bot           INTEGER NOT NULL DEFAULT 0,
	oidc_subject  TEXT UNIQUE,
	created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	last_login_at TIMESTAMP
);

CREATE TABLE IF NOT EXISTS teams (
	id          INTEGER PRIMARY KEY,
	name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
	description TEXT NOT NULL DEFAULT '',
	created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS team_members (
	team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
	user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	role    TEXT NOT NULL CHECK (role IN ('viewer', 'contributor', 'owner')),
	PRIMARY KEY (team_id, user_id)
);

-- A namespace is owned by exactly one team. The global namespace (at most one)
-- holds repositories with no "/" in their name and has an empty name.
CREATE TABLE IF NOT EXISTS namespaces (
	id          INTEGER PRIMARY KEY,
	name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
	team_id     INTEGER NOT NULL REFERENCES teams(id),
	visibility  TEXT NOT NULL DEFAULT 'private' CHECK (visibility IN ('private', 'protected', 'public')),
	global      INTEGER NOT NULL DEFAULT 0,
	description TEXT NOT NULL DEFAULT '',
	created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	-- Hidden from browsing for non-members; access is unaffected.
	unlisted    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS repositories (
	id           INTEGER PRIMARY KEY,
	namespace_id INTEGER NOT NULL REFERENCES namespaces(id) ON DELETE CASCADE,
	-- Full repository path as the registry knows it, e.g. "public/fwcontrol".
	name         TEXT NOT NULL UNIQUE,
	description  TEXT NOT NULL DEFAULT '',
	created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	unlisted     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS tags (
	id            INTEGER PRIMARY KEY,
	repository_id INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
	name          TEXT NOT NULL,
	digest        TEXT NOT NULL DEFAULT '',
	media_type    TEXT NOT NULL DEFAULT '',
	size          INTEGER NOT NULL DEFAULT 0,
	pushed_by     TEXT NOT NULL DEFAULT '',
	pushed_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	UNIQUE (repository_id, name)
);

CREATE TABLE IF NOT EXISTS app_tokens (
	id           INTEGER PRIMARY KEY,
	user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	name         TEXT NOT NULL,
	token_hash   TEXT NOT NULL,
	created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	last_used_at TIMESTAMP,
	UNIQUE (user_id, name)
);

CREATE TABLE IF NOT EXISTS webhooks (
	id           INTEGER PRIMARY KEY,
	namespace_id INTEGER NOT NULL REFERENCES namespaces(id) ON DELETE CASCADE,
	name         TEXT NOT NULL,
	url          TEXT NOT NULL,
	method       TEXT NOT NULL DEFAULT 'POST' CHECK (method IN ('GET', 'POST')),
	content_type TEXT NOT NULL DEFAULT 'application/json',
	username     TEXT NOT NULL DEFAULT '',
	password     TEXT NOT NULL DEFAULT '',
	enabled      INTEGER NOT NULL DEFAULT 1,
	-- Skip push events for manifests pushed without a tag (e.g. the per-platform
	-- and attestation manifests under an image index). Portus didn't send these.
	tagged_only  INTEGER NOT NULL DEFAULT 1,
	max_attempts INTEGER NOT NULL DEFAULT 3,
	created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS webhook_headers (
	id         INTEGER PRIMARY KEY,
	webhook_id INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
	name       TEXT NOT NULL,
	value      TEXT NOT NULL,
	UNIQUE (webhook_id, name)
);

-- Every relevant notification received from the registry, verbatim.
CREATE TABLE IF NOT EXISTS registry_events (
	id          INTEGER PRIMARY KEY,
	event_id    TEXT NOT NULL UNIQUE,
	action      TEXT NOT NULL,
	repository  TEXT NOT NULL,
	tag         TEXT NOT NULL DEFAULT '',
	digest      TEXT NOT NULL DEFAULT '',
	media_type  TEXT NOT NULL DEFAULT '',
	actor       TEXT NOT NULL DEFAULT '',
	occurred_at TIMESTAMP NOT NULL,
	received_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	raw         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS registry_events_repo ON registry_events (repository, id);

-- One row per delivery attempt. Retries and manual redeliveries create new rows
-- so history is never overwritten.
CREATE TABLE IF NOT EXISTS webhook_deliveries (
	id               INTEGER PRIMARY KEY,
	webhook_id       INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
	event_id         INTEGER REFERENCES registry_events(id) ON DELETE SET NULL,
	attempt          INTEGER NOT NULL DEFAULT 1,
	redelivery_of    INTEGER REFERENCES webhook_deliveries(id) ON DELETE SET NULL,
	state            TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'sending', 'success', 'failed')),
	created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	scheduled_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	started_at       TIMESTAMP,
	finished_at      TIMESTAMP,
	duration_ms      INTEGER,
	request_url      TEXT NOT NULL DEFAULT '',
	request_method   TEXT NOT NULL DEFAULT '',
	request_headers  TEXT NOT NULL DEFAULT '',
	request_body     TEXT NOT NULL,
	response_status  INTEGER,
	response_headers TEXT NOT NULL DEFAULT '',
	response_body    TEXT NOT NULL DEFAULT '',
	error            TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS webhook_deliveries_hook ON webhook_deliveries (webhook_id, created_at);
CREATE INDEX IF NOT EXISTS webhook_deliveries_pending ON webhook_deliveries (state, scheduled_at);
CREATE INDEX IF NOT EXISTS webhook_deliveries_created ON webhook_deliveries (created_at);

CREATE TABLE IF NOT EXISTS sessions (
	token_hash TEXT PRIMARY KEY,
	user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	expires_at TIMESTAMP NOT NULL
);

-- Audit log of administrative changes.
CREATE TABLE IF NOT EXISTS audit_log (
	id      INTEGER PRIMARY KEY,
	at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
	actor   TEXT NOT NULL,
	action  TEXT NOT NULL,
	target  TEXT NOT NULL DEFAULT '',
	details TEXT NOT NULL DEFAULT ''
);
