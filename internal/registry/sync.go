package registry

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/ShaneMcC/regauth/internal/store"
)

// Syncer reconciles the repository/tag index with the registry's catalog.
// Notifications keep the index current in real time; this catches anything
// missed (registry downtime, events for namespaces created later, etc).
type Syncer struct {
	Store  *store.Store
	Client *Client

	mu      sync.Mutex
	lastRun time.Time
	lastErr error
}

type SyncResult struct {
	Repos, Tags, Added, Updated, Removed int
	Skipped                              []string
}

func (s *Syncer) Run(ctx context.Context, interval time.Duration) {
	for {
		if _, err := s.Sync(ctx); err != nil && ctx.Err() == nil {
			slog.Error("catalog sync failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func (s *Syncer) Status() (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastRun, s.lastErr
}

func (s *Syncer) Sync(ctx context.Context) (*SyncResult, error) {
	if !s.mu.TryLock() {
		return nil, errors.New("sync already running")
	}
	defer s.mu.Unlock()
	res, err := s.sync(ctx)
	s.lastRun, s.lastErr = time.Now(), err
	if err == nil {
		slog.Info("catalog sync complete", "repos", res.Repos, "tags", res.Tags, "added", res.Added, "updated", res.Updated, "removed", res.Removed, "skipped", len(res.Skipped))
	}
	return res, err
}

func (s *Syncer) sync(ctx context.Context) (*SyncResult, error) {
	res := &SyncResult{}
	catalog, err := s.Client.Catalog(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, name := range catalog {
		ns, err := s.Store.NamespaceForRepo(ctx, name)
		if errors.Is(err, store.ErrNotFound) {
			res.Skipped = append(res.Skipped, name)
			continue
		} else if err != nil {
			return nil, err
		}
		tags, err := s.Client.Tags(ctx, name)
		if err != nil {
			// Leave whatever we have for this repository alone.
			seen[name] = true
			slog.Warn("sync: listing tags", "repository", name, "err", err)
			continue
		}
		if len(tags) == 0 {
			// The registry keeps empty repositories in its catalog; don't show them.
			continue
		}
		seen[name] = true
		res.Repos++
		repo, err := s.Store.EnsureRepository(ctx, ns.ID, name)
		if err != nil {
			return nil, err
		}
		existing, err := s.Store.ListTags(ctx, repo.ID)
		if err != nil {
			return nil, err
		}
		have := map[string]*store.Tag{}
		for _, t := range existing {
			have[t.Name] = t
		}
		live := map[string]bool{}
		for _, tag := range tags {
			live[tag] = true
			res.Tags++
			head, err := s.Client.HeadManifest(ctx, name, tag)
			if err != nil {
				slog.Warn("sync: inspecting tag", "repository", name, "tag", tag, "err", err)
				continue
			}
			old := have[tag]
			if old != nil && old.Digest == head.Digest {
				continue
			}
			if old == nil {
				res.Added++
			} else {
				res.Updated++
			}
			if err := s.Store.UpsertTag(ctx, &store.Tag{
				RepositoryID: repo.ID, Name: tag, Digest: head.Digest, MediaType: head.MediaType, Size: head.Size, PushedAt: store.Now(),
			}); err != nil {
				return nil, err
			}
			_ = s.Store.TouchRepository(ctx, repo.ID, store.Now())
		}
		for _, t := range existing {
			if !live[t.Name] {
				res.Removed++
				if err := s.Store.DeleteTag(ctx, repo.ID, t.Name); err != nil {
					return nil, err
				}
			}
		}
	}
	all, err := s.Store.AllRepositories(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range all {
		if !seen[r.Name] {
			res.Removed++
			if err := s.Store.DeleteRepository(ctx, r.ID); err != nil {
				return nil, err
			}
		}
	}
	return res, nil
}
