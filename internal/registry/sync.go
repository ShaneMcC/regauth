package registry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/ShaneMcC/regauth/internal/store"
)

// ErrFaulty is returned when the registry's state looks wrong and a sync
// was refused.
var ErrFaulty = errors.New("registry looks faulty")

// Syncer reconciles the repository/tag index with the registry's catalog.
// Notifications keep the index current in real time; this catches anything
// missed (registry downtime, events for namespaces created later, etc).
// It also keeps Health current.
type Syncer struct {
	Store  *store.Store
	Client *Client
	Health *Health

	mu      sync.Mutex
	lastRun time.Time
	lastErr error
}

type SyncResult struct {
	Repos, Tags, Added, Updated, Removed int
	Skipped                              []string
}

// maxRemovals is how many known repositories one sync may remove before it
// refuses and treats the registry as faulty instead.
func maxRemovals(known int) int {
	return max(5, known/5)
}

// Run syncs every interval and checks health every checkInterval until ctx
// is cancelled.
func (s *Syncer) Run(ctx context.Context, interval, checkInterval time.Duration) {
	go func() {
		for {
			s.Check(ctx)
			select {
			case <-ctx.Done():
				return
			case <-time.After(checkInterval):
			}
		}
	}()
	if interval <= 0 {
		return
	}
	for {
		if _, err := s.Sync(ctx, false); err != nil && ctx.Err() == nil {
			slog.Error("catalog sync failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// Check updates Health: the registry must answer, and its catalog must be
// plausible given the repositories we know of.
func (s *Syncer) Check(ctx context.Context) HealthStatus {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := s.Client.Ping(ctx); err != nil {
		s.Health.set(HealthUnreachable, err.Error())
		return s.Health.Status()
	}
	catalog, err := s.Client.Catalog(ctx)
	if err != nil {
		s.Health.set(HealthUnreachable, "listing catalog: "+err.Error())
		return s.Health.Status()
	}
	known, err := s.knownRepos(ctx)
	if err != nil {
		s.Health.set(HealthUnreachable, "reading index: "+err.Error())
		return s.Health.Status()
	}
	if problem := catalogProblem(known, catalog); problem != "" {
		s.Health.set(HealthFaulty, problem)
	} else {
		s.Health.set(HealthOK, "")
	}
	return s.Health.Status()
}

func (s *Syncer) knownRepos(ctx context.Context) ([]string, error) {
	all, err := s.Store.AllRepositories(ctx)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(all))
	for i, r := range all {
		names[i] = r.Name
	}
	return names, nil
}

func (s *Syncer) Status() (time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastRun, s.lastErr
}

// Sync reconciles the index with the registry. Unless force is set, it
// refuses to touch anything when the registry looks faulty or when it would
// remove an implausible number of repositories at once; force is for an
// admin confirming that a large change is real.
func (s *Syncer) Sync(ctx context.Context, force bool) (*SyncResult, error) {
	if !s.mu.TryLock() {
		return nil, errors.New("sync already running")
	}
	defer s.mu.Unlock()
	res, err := s.sync(ctx, force)
	s.lastRun, s.lastErr = time.Now(), err
	if err == nil {
		slog.Info("catalog sync complete", "repos", res.Repos, "tags", res.Tags, "added", res.Added, "updated", res.Updated, "removed", res.Removed, "skipped", len(res.Skipped), "forced", force)
	}
	return res, err
}

func (s *Syncer) sync(ctx context.Context, force bool) (*SyncResult, error) {
	res := &SyncResult{}
	catalog, err := s.Client.Catalog(ctx)
	if err != nil {
		s.Health.set(HealthUnreachable, "listing catalog: "+err.Error())
		return nil, err
	}
	known, err := s.Store.AllRepositories(ctx)
	if err != nil {
		return nil, err
	}
	knownNames := make([]string, len(known))
	for i, r := range known {
		knownNames[i] = r.Name
	}
	if problem := catalogProblem(knownNames, catalog); problem != "" && !force {
		s.Health.set(HealthFaulty, problem)
		return nil, fmt.Errorf("%w: %s; refusing to sync", ErrFaulty, problem)
	}

	// Gather the registry's state first and apply it only if the removals it
	// implies are plausible.
	type repoState struct {
		name   string
		ns     *store.Namespace
		heads  map[string]*ManifestHead // tag -> manifest, for tags we could inspect
		listed map[string]bool          // every tag the registry listed
	}
	var states []repoState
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
		st := repoState{name: name, ns: ns, heads: map[string]*ManifestHead{}, listed: map[string]bool{}}
		for _, tag := range tags {
			st.listed[tag] = true
			head, err := s.Client.HeadManifest(ctx, name, tag)
			if err != nil {
				slog.Warn("sync: inspecting tag", "repository", name, "tag", tag, "err", err)
				continue
			}
			st.heads[tag] = head
		}
		states = append(states, st)
	}
	var gone []*store.Repository
	for _, r := range known {
		if !seen[r.Name] {
			gone = append(gone, r)
		}
	}
	if limit := maxRemovals(len(known)); len(gone) > limit && !force {
		problem := fmt.Sprintf("sync would remove %d of %d known repositories (limit %d)", len(gone), len(known), limit)
		s.Health.set(HealthFaulty, problem)
		return nil, fmt.Errorf("%w: %s; refusing to sync", ErrFaulty, problem)
	}

	for _, st := range states {
		res.Repos++
		repo, err := s.Store.EnsureRepository(ctx, st.ns.ID, st.name)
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
		for tag, head := range st.heads {
			res.Tags++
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
			if st.listed[t.Name] {
				continue
			}
			res.Removed++
			if err := s.Store.DeleteTag(ctx, repo.ID, t.Name); err != nil {
				return nil, err
			}
		}
	}
	for _, r := range gone {
		res.Removed++
		if err := s.Store.DeleteRepository(ctx, r.ID); err != nil {
			return nil, err
		}
	}
	s.Health.set(HealthOK, "")
	return res, nil
}
