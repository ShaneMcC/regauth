package registry

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShaneMcC/regauth/internal/auth"
	"github.com/ShaneMcC/regauth/internal/store"
)

// fakeRegistry serves just enough of the distribution API for the syncer.
type fakeRegistry struct {
	mu       sync.Mutex
	repos    map[string][]string // repo -> tags
	failHead map[string]bool     // "repo:tag" -> HEAD fails
	down     bool
}

func (f *fakeRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		http.Error(w, "down", http.StatusBadGateway)
		return
	}
	p := r.URL.Path
	switch {
	case p == "/v2/":
		w.WriteHeader(200)
	case p == "/v2/_catalog":
		names := []string{}
		for n := range f.repos {
			names = append(names, n)
		}
		json.NewEncoder(w).Encode(map[string]any{"repositories": names})
	case strings.HasSuffix(p, "/tags/list"):
		repo := strings.TrimSuffix(strings.TrimPrefix(p, "/v2/"), "/tags/list")
		json.NewEncoder(w).Encode(map[string]any{"name": repo, "tags": f.repos[repo]})
	case strings.Contains(p, "/manifests/"):
		i := strings.Index(p, "/manifests/")
		repo, tag := strings.TrimPrefix(p[:i], "/v2/"), p[i+len("/manifests/"):]
		if f.failHead[repo+":"+tag] {
			http.Error(w, "boom", 500)
			return
		}
		w.Header().Set("Docker-Content-Digest", "sha256:"+repo+tag)
		w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	default:
		http.NotFound(w, r)
	}
}

func setupSync(t *testing.T, repos int) (*Syncer, *fakeRegistry, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	iss, err := auth.LoadOrCreateIssuer(filepath.Join(dir, "k"), filepath.Join(dir, "c"), "reg", "reg", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	team := &store.Team{Name: "t"}
	_ = st.CreateTeam(ctx, team)
	_ = st.CreateNamespace(ctx, &store.Namespace{Name: "ns", TeamID: team.ID, Visibility: store.VisibilityPublic})
	fake := &fakeRegistry{repos: map[string][]string{}, failHead: map[string]bool{}}
	for i := range repos {
		fake.repos["ns/app"+string(rune('a'+i))] = []string{"latest", "v1"}
	}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	s := &Syncer{Store: st, Client: New(srv.URL, iss), Health: NewHealth()}
	if _, err := s.Sync(ctx, false); err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	return s, fake, st
}

func repoCount(t *testing.T, st *store.Store) int {
	all, err := st.AllRepositories(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(all)
}

func TestSyncRefusesEmptyCatalog(t *testing.T) {
	s, fake, st := setupSync(t, 12)
	ctx := context.Background()
	if !s.Health.Status().OK() {
		t.Fatalf("health after good sync: %+v", s.Health.Status())
	}
	// The registry comes back on empty storage.
	fake.mu.Lock()
	fake.repos = map[string][]string{}
	fake.mu.Unlock()

	if got := s.Check(ctx); got.State != HealthFaulty {
		t.Fatalf("Check = %+v, want faulty", got)
	}
	if _, err := s.Sync(ctx, false); !errors.Is(err, ErrFaulty) {
		t.Fatalf("Sync err = %v, want ErrFaulty", err)
	}
	if n := repoCount(t, st); n != 12 {
		t.Fatalf("index has %d repos after refused sync, want 12", n)
	}
	if faulty, why := s.Health.Faulty(); !faulty || why == "" {
		t.Fatalf("Faulty() = %v %q", faulty, why)
	}
	// An admin accepting the state lets it through.
	if _, err := s.Sync(ctx, true); err != nil {
		t.Fatalf("forced sync: %v", err)
	}
	if n := repoCount(t, st); n != 0 {
		t.Fatalf("index has %d repos after forced sync, want 0", n)
	}
	if !s.Health.Status().OK() {
		t.Fatalf("health after forced sync: %+v", s.Health.Status())
	}
}

func TestSyncRefusesMassRemovalButAllowsSmallOnes(t *testing.T) {
	s, fake, st := setupSync(t, 12)
	ctx := context.Background()

	// Removing two of twelve is normal.
	fake.mu.Lock()
	delete(fake.repos, "ns/appa")
	delete(fake.repos, "ns/appb")
	fake.mu.Unlock()
	if _, err := s.Sync(ctx, false); err != nil {
		t.Fatalf("small removal refused: %v", err)
	}
	if n := repoCount(t, st); n != 10 {
		t.Fatalf("index has %d repos, want 10", n)
	}

	// Six of ten disappearing at once isn't (limit is max(5, 10/5) = 5).
	fake.mu.Lock()
	for _, c := range "cdefgh" {
		delete(fake.repos, "ns/app"+string(c))
	}
	fake.mu.Unlock()
	if _, err := s.Sync(ctx, false); !errors.Is(err, ErrFaulty) {
		t.Fatalf("mass removal: err = %v, want ErrFaulty", err)
	}
	if n := repoCount(t, st); n != 10 {
		t.Fatalf("index changed by refused sync: %d repos", n)
	}
}

func TestSyncKeepsTagsItCouldNotInspect(t *testing.T) {
	s, fake, st := setupSync(t, 1)
	ctx := context.Background()
	fake.mu.Lock()
	fake.failHead["ns/appa:v1"] = true
	fake.mu.Unlock()
	if _, err := s.Sync(ctx, false); err != nil {
		t.Fatal(err)
	}
	repo, _ := st.GetRepository(ctx, "ns/appa")
	tags, _ := st.ListTags(ctx, repo.ID)
	if len(tags) != 2 {
		t.Fatalf("tags = %d, want 2 (a failed HEAD mustn't delete the tag)", len(tags))
	}
}

func TestCheckUnreachable(t *testing.T) {
	s, fake, _ := setupSync(t, 1)
	fake.mu.Lock()
	fake.down = true
	fake.mu.Unlock()
	if got := s.Check(context.Background()); got.State != HealthUnreachable {
		t.Fatalf("Check = %+v, want unreachable", got)
	}
	if faulty, _ := s.Health.Faulty(); faulty {
		t.Fatal("unreachable shouldn't block writes")
	}
}

func TestRefPath(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	for _, ok := range [][2]string{{"pub/app", "latest"}, {"pub/app", "v1.2_3-rc"}, {"app", digest}, {"a/b/c", "x"}} {
		if p, err := refPath(ok[0], "manifests", ok[1]); err != nil || p != "/v2/"+ok[0]+"/manifests/"+ok[1] {
			t.Errorf("refPath(%q, %q) = %q, %v", ok[0], ok[1], p, err)
		}
	}
	for _, bad := range [][2]string{
		{"pub/app", "../../priv/app/manifests/latest"}, {"pub/app", "x/y"}, {"pub/app", "x?y"}, {"pub/app", ".hidden"},
		{"pub/app", "sha256:abc"}, {"pub/../priv/app", "latest"}, {"Pub/app", "latest"}, {"pub/app", ""},
	} {
		if _, err := refPath(bad[0], "manifests", bad[1]); err == nil {
			t.Errorf("refPath(%q, %q) allowed", bad[0], bad[1])
		}
	}
}
