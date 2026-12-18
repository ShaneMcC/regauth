// Package hooks receives registry notifications, keeps the repository/tag
// index current, and delivers outgoing webhooks.
package hooks

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ShaneMcC/regauth/internal/store"
)

// Event is the subset of a registry notification event that regauth uses.
type Event struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Action    string    `json:"action"`
	Target    struct {
		MediaType  string `json:"mediaType"`
		Size       int64  `json:"size"`
		Digest     string `json:"digest"`
		Repository string `json:"repository"`
		Tag        string `json:"tag"`
	} `json:"target"`
	Actor struct {
		Name string `json:"name"`
	} `json:"actor"`
}

var manifestTypes = []string{
	"application/vnd.docker.distribution.manifest",
	"application/vnd.oci.image.manifest",
	"application/vnd.oci.image.index",
}

// Relevant reports whether an event should be recorded and forwarded:
// manifest pushes (tagged or not) and deletes. Untagged pushes only go to
// webhooks that aren't tagged-only.
func (e *Event) Relevant() bool {
	if e.Target.Repository == "" || e.ID == "" {
		return false
	}
	switch e.Action {
	case "delete":
		return true
	case "push":
		for _, p := range manifestTypes {
			if strings.HasPrefix(e.Target.MediaType, p) {
				return true
			}
		}
	}
	return false
}

// Processor turns registry events into index updates and queued deliveries.
type Processor struct {
	Store      *store.Store
	Dispatcher *Dispatcher
	// Secret, if non-empty, is required as a bearer token on notifications.
	Secret string
}

// ServeHTTP handles POST /v2/webhooks/events from the registry.
func (p *Processor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if p.Secret != "" {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(p.Secret)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	n, err := p.HandleEnvelope(r.Context(), body)
	if err != nil {
		slog.Error("processing registry notification", "err", err)
		// A 5xx makes the registry retry the envelope; events are deduplicated
		// by ID so that's safe.
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if n > 0 {
		p.Dispatcher.Wake()
	}
	w.WriteHeader(http.StatusOK)
}

// HandleEnvelope processes a notification envelope and returns the number of
// deliveries queued.
func (p *Processor) HandleEnvelope(ctx context.Context, body []byte) (int, error) {
	var env struct {
		Events []json.RawMessage `json:"events"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return 0, nil // not something we can ever process; don't make the registry retry
	}
	queued := 0
	for _, raw := range env.Events {
		var e Event
		if err := json.Unmarshal(raw, &e); err != nil || !e.Relevant() {
			continue
		}
		n, err := p.handleEvent(ctx, &e, raw)
		if err != nil {
			return queued, err
		}
		queued += n
	}
	return queued, nil
}

func (p *Processor) handleEvent(ctx context.Context, e *Event, raw json.RawMessage) (int, error) {
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return 0, nil
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = store.Now()
	}
	rec := &store.RegistryEvent{
		EventID:    e.ID,
		Action:     e.Action,
		Repository: e.Target.Repository,
		Tag:        e.Target.Tag,
		Digest:     e.Target.Digest,
		MediaType:  e.Target.MediaType,
		Actor:      e.Actor.Name,
		OccurredAt: e.Timestamp,
		Raw:        compact.String(),
	}
	isNew, err := p.Store.InsertEvent(ctx, rec)
	if err != nil || !isNew {
		return 0, err
	}
	slog.Info("registry event", "action", e.Action, "repository", e.Target.Repository, "tag", e.Target.Tag, "digest", e.Target.Digest, "actor", e.Actor.Name)

	ns, err := p.Store.NamespaceForRepo(ctx, e.Target.Repository)
	if errors.Is(err, store.ErrNotFound) {
		slog.Warn("event for repository in unknown namespace", "repository", e.Target.Repository)
		return 0, nil
	} else if err != nil {
		return 0, err
	}

	if err := p.updateIndex(ctx, ns, e); err != nil {
		return 0, err
	}

	hooks, err := p.Store.EnabledWebhooks(ctx, ns.ID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, h := range hooks {
		if h.TaggedOnly && e.Action == "push" && e.Target.Tag == "" {
			continue
		}
		d := &store.Delivery{
			WebhookID:   h.ID,
			EventID:     sql.NullInt64{Int64: rec.ID, Valid: true},
			RequestBody: rec.Raw,
		}
		if err := p.Store.QueueDelivery(ctx, d); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (p *Processor) updateIndex(ctx context.Context, ns *store.Namespace, e *Event) error {
	switch e.Action {
	case "push":
		repo, err := p.Store.EnsureRepository(ctx, ns.ID, e.Target.Repository)
		if err != nil {
			return err
		}
		if err := p.Store.TouchRepository(ctx, repo.ID, e.Timestamp); err != nil {
			return err
		}
		if e.Target.Tag == "" {
			return nil
		}
		return p.Store.UpsertTag(ctx, &store.Tag{
			RepositoryID: repo.ID,
			Name:         e.Target.Tag,
			Digest:       e.Target.Digest,
			MediaType:    e.Target.MediaType,
			Size:         e.Target.Size,
			PushedBy:     e.Actor.Name,
			PushedAt:     e.Timestamp,
		})
	case "delete":
		repo, err := p.Store.GetRepository(ctx, e.Target.Repository)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if e.Target.Tag != "" {
			return p.Store.DeleteTag(ctx, repo.ID, e.Target.Tag)
		}
		if e.Target.Digest != "" {
			_, err = p.Store.DeleteTagsByDigest(ctx, repo.ID, e.Target.Digest)
		}
		return err
	}
	return nil
}
