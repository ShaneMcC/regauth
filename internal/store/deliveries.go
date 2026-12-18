package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

type DeliveryState string

const (
	DeliveryPending DeliveryState = "pending"
	DeliverySending DeliveryState = "sending"
	DeliverySuccess DeliveryState = "success"
	DeliveryFailed  DeliveryState = "failed"
)

type Delivery struct {
	ID              int64
	WebhookID       int64
	EventID         sql.NullInt64
	Attempt         int
	RedeliveryOf    sql.NullInt64
	State           DeliveryState
	CreatedAt       time.Time
	ScheduledAt     time.Time
	StartedAt       sql.NullTime
	FinishedAt      sql.NullTime
	DurationMS      sql.NullInt64
	RequestURL      string
	RequestMethod   string
	RequestHeaders  string
	RequestBody     string
	ResponseStatus  sql.NullInt64
	ResponseHeaders string
	ResponseBody    string
	Error           string

	// Populated by list queries.
	WebhookName string
	Repository  string
	Tag         string
	Action      string
}

const deliveryCols = `d.id, d.webhook_id, d.event_id, d.attempt, d.redelivery_of, d.state, d.created_at, d.scheduled_at, d.started_at, d.finished_at, d.duration_ms,
	d.request_url, d.request_method, d.request_headers, d.request_body, d.response_status, d.response_headers, d.response_body, d.error,
	w.name, COALESCE(e.repository, ''), COALESCE(e.tag, ''), COALESCE(e.action, '')`

const deliveryFrom = ` FROM webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id LEFT JOIN registry_events e ON e.id = d.event_id`

func scanDelivery(r interface{ Scan(...any) error }) (*Delivery, error) {
	d := &Delivery{}
	var state string
	err := r.Scan(&d.ID, &d.WebhookID, &d.EventID, &d.Attempt, &d.RedeliveryOf, &state, &d.CreatedAt, &d.ScheduledAt, &d.StartedAt, &d.FinishedAt, &d.DurationMS,
		&d.RequestURL, &d.RequestMethod, &d.RequestHeaders, &d.RequestBody, &d.ResponseStatus, &d.ResponseHeaders, &d.ResponseBody, &d.Error,
		&d.WebhookName, &d.Repository, &d.Tag, &d.Action)
	d.State = DeliveryState(state)
	if err == nil && d.Action == "" {
		d.fillEventFromBody()
	}
	return d, notFound(err)
}

// fillEventFromBody describes deliveries with no linked event (imported from
// Portus, or tests) from the registry event in their payload.
func (d *Delivery) fillEventFromBody() {
	var ev struct {
		Action string `json:"action"`
		Target struct {
			Repository string `json:"repository"`
			Tag        string `json:"tag"`
		} `json:"target"`
	}
	if json.Unmarshal([]byte(d.RequestBody), &ev) == nil {
		d.Action, d.Repository, d.Tag = ev.Action, ev.Target.Repository, ev.Target.Tag
	}
}

// QueueDelivery creates a pending delivery.
func (s *Store) QueueDelivery(ctx context.Context, d *Delivery) error {
	now := Now()
	if d.ScheduledAt.IsZero() {
		d.ScheduledAt = now
	}
	if d.Attempt == 0 {
		d.Attempt = 1
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO webhook_deliveries (webhook_id, event_id, attempt, redelivery_of, state, created_at, scheduled_at, request_body) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)`,
		d.WebhookID, d.EventID, d.Attempt, d.RedeliveryOf, now, d.ScheduledAt.UTC(), d.RequestBody)
	if err != nil {
		return err
	}
	d.ID, err = res.LastInsertId()
	return err
}

// ClaimDue marks up to limit due pending deliveries as sending and returns them.
func (s *Store) ClaimDue(ctx context.Context, limit int) ([]*Delivery, error) {
	now := Now()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT `+deliveryCols+deliveryFrom+` WHERE d.state = 'pending' AND d.scheduled_at <= ? ORDER BY d.scheduled_at, d.id LIMIT ?`, now, limit)
	if err != nil {
		return nil, err
	}
	var out []*Delivery
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, d)
	}
	rows.Close()
	for _, d := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE webhook_deliveries SET state = 'sending', started_at = ? WHERE id = ?`, now, d.ID); err != nil {
			return nil, err
		}
		d.State = DeliverySending
		d.StartedAt = sql.NullTime{Time: now, Valid: true}
	}
	return out, tx.Commit()
}

// FinishDelivery records the outcome of an attempt.
func (s *Store) FinishDelivery(ctx context.Context, d *Delivery) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE webhook_deliveries SET state = ?, finished_at = ?, duration_ms = ?, request_url = ?, request_method = ?, request_headers = ?,
		response_status = ?, response_headers = ?, response_body = ?, error = ? WHERE id = ?`,
		string(d.State), Now(), d.DurationMS, d.RequestURL, d.RequestMethod, d.RequestHeaders, d.ResponseStatus, d.ResponseHeaders, d.ResponseBody, d.Error, d.ID)
	return err
}

// ResetStuckDeliveries returns deliveries left in "sending" (e.g. by a crash)
// to pending so they are retried.
func (s *Store) ResetStuckDeliveries(ctx context.Context) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `UPDATE webhook_deliveries SET state = 'pending' WHERE state = 'sending'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) GetDelivery(ctx context.Context, id int64) (*Delivery, error) {
	return scanDelivery(s.DB.QueryRowContext(ctx, `SELECT `+deliveryCols+deliveryFrom+` WHERE d.id = ?`, id))
}

type DeliveryFilter struct {
	NamespaceID int64
	WebhookID   int64
	State       string
	Before      int64 // id cursor for paging
	Limit       int
}

// ListDeliveries lists deliveries newest first.
func (s *Store) ListDeliveries(ctx context.Context, f DeliveryFilter) ([]*Delivery, error) {
	q := `SELECT ` + deliveryCols + deliveryFrom + ` WHERE 1=1`
	var args []any
	if f.NamespaceID > 0 {
		q += ` AND w.namespace_id = ?`
		args = append(args, f.NamespaceID)
	}
	if f.WebhookID > 0 {
		q += ` AND d.webhook_id = ?`
		args = append(args, f.WebhookID)
	}
	if f.State != "" {
		q += ` AND d.state = ?`
		args = append(args, f.State)
	}
	if f.Before > 0 {
		// Page by (created_at, id): ids aren't chronological for imported history.
		q += ` AND (d.created_at, d.id) < (SELECT created_at, id FROM webhook_deliveries WHERE id = ?)`
		args = append(args, f.Before)
	}
	if f.Limit <= 0 {
		f.Limit = 50
	}
	q += ` ORDER BY d.created_at DESC, d.id DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Delivery
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RelatedDeliveries lists all attempts for the same webhook and event.
func (s *Store) RelatedDeliveries(ctx context.Context, d *Delivery) ([]*Delivery, error) {
	if !d.EventID.Valid {
		return nil, nil
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT `+deliveryCols+deliveryFrom+` WHERE d.webhook_id = ? AND d.event_id = ? ORDER BY d.id`, d.WebhookID, d.EventID.Int64)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Delivery
	for rows.Next() {
		x, err := scanDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *Store) PurgeDeliveries(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM webhook_deliveries WHERE created_at < ? AND state IN ('success', 'failed')`, olderThan.UTC())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// InsertHistoricalDelivery imports a finished delivery (used by the Portus
// migration).
func (s *Store) InsertHistoricalDelivery(ctx context.Context, d *Delivery) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO webhook_deliveries (webhook_id, attempt, state, created_at, scheduled_at, started_at, finished_at, request_url, request_method, request_headers, request_body, response_status, response_headers, response_body, error)
		VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.WebhookID, string(d.State), d.CreatedAt.UTC(), d.CreatedAt.UTC(), d.CreatedAt.UTC(), d.FinishedAt, d.RequestURL, d.RequestMethod, d.RequestHeaders, d.RequestBody, d.ResponseStatus, d.ResponseHeaders, d.ResponseBody, d.Error)
	return err
}
