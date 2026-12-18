package store

import (
	"context"
	"database/sql"
	"time"
)

type Webhook struct {
	ID          int64
	NamespaceID int64
	Name        string
	URL         string
	Method      string
	ContentType string
	Username    string
	Password    string
	Enabled     bool
	TaggedOnly  bool
	MaxAttempts int
	CreatedAt   time.Time
	Headers     []WebhookHeader

	// Populated by ListWebhooks.
	LastState  sql.NullString
	LastStatus sql.NullInt64
	LastAt     sql.NullTime
}

type WebhookHeader struct {
	ID    int64
	Name  string
	Value string
}

const hookCols = `id, namespace_id, name, url, method, content_type, username, password, enabled, tagged_only, max_attempts, created_at`

func scanHook(r interface{ Scan(...any) error }, extra ...any) (*Webhook, error) {
	h := &Webhook{}
	dest := append([]any{&h.ID, &h.NamespaceID, &h.Name, &h.URL, &h.Method, &h.ContentType, &h.Username, &h.Password, &h.Enabled, &h.TaggedOnly, &h.MaxAttempts, &h.CreatedAt}, extra...)
	return h, notFound(r.Scan(dest...))
}

func (s *Store) GetWebhook(ctx context.Context, id int64) (*Webhook, error) {
	h, err := scanHook(s.DB.QueryRowContext(ctx, `SELECT `+hookCols+` FROM webhooks WHERE id = ?`, id))
	if err != nil {
		return nil, err
	}
	h.Headers, err = s.webhookHeaders(ctx, id)
	return h, err
}

func (s *Store) ListWebhooks(ctx context.Context, namespaceID int64) ([]*Webhook, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+prefixed("w.", hookCols)+`, d.state, d.response_status, d.created_at FROM webhooks w
		LEFT JOIN webhook_deliveries d ON d.id = (SELECT MAX(id) FROM webhook_deliveries WHERE webhook_id = w.id)
		WHERE w.namespace_id = ? ORDER BY w.name, w.id`, namespaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Webhook
	for rows.Next() {
		var (
			lastState  sql.NullString
			lastStatus sql.NullInt64
			lastAt     sql.NullTime
		)
		h, err := scanHook(rows, &lastState, &lastStatus, &lastAt)
		if err != nil {
			return nil, err
		}
		h.LastState, h.LastStatus, h.LastAt = lastState, lastStatus, lastAt
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, h := range out {
		if h.Headers, err = s.webhookHeaders(ctx, h.ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// EnabledWebhooks returns the enabled webhooks for a namespace with headers.
func (s *Store) EnabledWebhooks(ctx context.Context, namespaceID int64) ([]*Webhook, error) {
	all, err := s.ListWebhooks(ctx, namespaceID)
	if err != nil {
		return nil, err
	}
	var out []*Webhook
	for _, h := range all {
		if h.Enabled {
			out = append(out, h)
		}
	}
	return out, nil
}

func (s *Store) webhookHeaders(ctx context.Context, hookID int64) ([]WebhookHeader, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, name, value FROM webhook_headers WHERE webhook_id = ? ORDER BY name`, hookID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WebhookHeader
	for rows.Next() {
		var h WebhookHeader
		if err := rows.Scan(&h.ID, &h.Name, &h.Value); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// SaveWebhook inserts or updates a webhook and replaces its headers.
func (s *Store) SaveWebhook(ctx context.Context, h *Webhook) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if h.MaxAttempts < 1 {
		h.MaxAttempts = 1
	}
	if h.ID == 0 {
		if h.CreatedAt.IsZero() {
			h.CreatedAt = Now()
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO webhooks (namespace_id, name, url, method, content_type, username, password, enabled, tagged_only, max_attempts, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			h.NamespaceID, h.Name, h.URL, h.Method, h.ContentType, h.Username, h.Password, h.Enabled, h.TaggedOnly, h.MaxAttempts, h.CreatedAt)
		if err != nil {
			return err
		}
		if h.ID, err = res.LastInsertId(); err != nil {
			return err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `UPDATE webhooks SET name = ?, url = ?, method = ?, content_type = ?, username = ?, password = ?, enabled = ?, tagged_only = ?, max_attempts = ? WHERE id = ?`,
			h.Name, h.URL, h.Method, h.ContentType, h.Username, h.Password, h.Enabled, h.TaggedOnly, h.MaxAttempts, h.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM webhook_headers WHERE webhook_id = ?`, h.ID); err != nil {
			return err
		}
	}
	for _, hdr := range h.Headers {
		if _, err := tx.ExecContext(ctx, `INSERT INTO webhook_headers (webhook_id, name, value) VALUES (?, ?, ?) ON CONFLICT (webhook_id, name) DO UPDATE SET value = excluded.value`, h.ID, hdr.Name, hdr.Value); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteWebhook(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM webhooks WHERE id = ?`, id)
	return err
}

// Registry events.

type RegistryEvent struct {
	ID         int64
	EventID    string
	Action     string
	Repository string
	Tag        string
	Digest     string
	MediaType  string
	Actor      string
	OccurredAt time.Time
	ReceivedAt time.Time
	Raw        string
}

// InsertEvent stores an event. It returns false if the event was already
// recorded (the registry retries notifications it thinks failed).
func (s *Store) InsertEvent(ctx context.Context, e *RegistryEvent) (bool, error) {
	if e.ReceivedAt.IsZero() {
		e.ReceivedAt = Now()
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO registry_events (event_id, action, repository, tag, digest, media_type, actor, occurred_at, received_at, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (event_id) DO NOTHING`,
		e.EventID, e.Action, e.Repository, e.Tag, e.Digest, e.MediaType, e.Actor, e.OccurredAt.UTC(), e.ReceivedAt, e.Raw)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false, nil
	}
	e.ID, err = res.LastInsertId()
	return true, err
}

const eventCols = `id, event_id, action, repository, tag, digest, media_type, actor, occurred_at, received_at, raw`

func scanEvent(r interface{ Scan(...any) error }) (*RegistryEvent, error) {
	e := &RegistryEvent{}
	err := r.Scan(&e.ID, &e.EventID, &e.Action, &e.Repository, &e.Tag, &e.Digest, &e.MediaType, &e.Actor, &e.OccurredAt, &e.ReceivedAt, &e.Raw)
	return e, notFound(err)
}

func (s *Store) GetEvent(ctx context.Context, id int64) (*RegistryEvent, error) {
	return scanEvent(s.DB.QueryRowContext(ctx, `SELECT `+eventCols+` FROM registry_events WHERE id = ?`, id))
}

// ListEvents lists recent events, optionally for repositories under a prefix
// (e.g. "public/") or exactly matching a repository.
func (s *Store) ListEvents(ctx context.Context, repoPrefix, repo string, limit int) ([]*RegistryEvent, error) {
	q := `SELECT ` + eventCols + ` FROM registry_events WHERE 1=1`
	var args []any
	if repoPrefix != "" {
		q += ` AND substr(repository, 1, ?) = ?`
		args = append(args, len(repoPrefix), repoPrefix)
	}
	if repo != "" {
		q += ` AND repository = ?`
		args = append(args, repo)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*RegistryEvent
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
