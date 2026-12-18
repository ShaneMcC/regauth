package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func mustUser(t *testing.T, s *Store, name string, admin bool) *User {
	t.Helper()
	u := &User{Username: name, Enabled: true, Admin: admin}
	if err := s.CreateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

func mustTeam(t *testing.T, s *Store, name string) *Team {
	t.Helper()
	tm := &Team{Name: name}
	if err := s.CreateTeam(context.Background(), tm); err != nil {
		t.Fatal(err)
	}
	return tm
}

func mustNS(t *testing.T, s *Store, name string, teamID int64, vis Visibility, global bool) *Namespace {
	t.Helper()
	n := &Namespace{Name: name, TeamID: teamID, Visibility: vis, Global: global}
	if err := s.CreateNamespace(context.Background(), n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestUserLookupCaseInsensitive(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := mustUser(t, s, "Alice", true)
	got, err := s.GetUserByName(ctx, "alice")
	if err != nil || got.ID != u.ID || got.Username != "Alice" {
		t.Fatalf("got %+v, %v", got, err)
	}
	if _, err := s.GetUserByName(ctx, "nobody"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := s.CreateUser(ctx, &User{Username: "ALICE"}); err == nil {
		t.Fatal("expected unique violation for case-variant username")
	}
}

func TestUpsertTag(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	tm := mustTeam(t, s, "team")
	ns := mustNS(t, s, "public", tm.ID, VisibilityPublic, false)
	repo, err := s.EnsureRepository(ctx, ns.ID, "public/app")
	if err != nil {
		t.Fatal(err)
	}
	// EnsureRepository is idempotent.
	if r2, err := s.EnsureRepository(ctx, ns.ID, "public/app"); err != nil || r2.ID != repo.ID {
		t.Fatalf("EnsureRepository not idempotent: %v %v", r2, err)
	}

	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if err := s.UpsertTag(ctx, &Tag{RepositoryID: repo.ID, Name: "latest", Digest: "sha256:aaa", MediaType: "m1", Size: 10, PushedBy: "alice", PushedAt: t0}); err != nil {
		t.Fatal(err)
	}
	// Sync of the same digest: no pusher, later time, no size.
	if err := s.UpsertTag(ctx, &Tag{RepositoryID: repo.ID, Name: "latest", Digest: "sha256:aaa", PushedAt: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	tags, err := s.ListTags(ctx, repo.ID)
	if err != nil || len(tags) != 1 {
		t.Fatalf("tags %v %v", tags, err)
	}
	tg := tags[0]
	if tg.PushedBy != "alice" || !tg.PushedAt.Equal(t0) || tg.Size != 10 || tg.MediaType != "m1" {
		t.Fatalf("same-digest upsert clobbered fields: %+v", tg)
	}

	// New digest replaces attribution.
	t1 := t0.Add(2 * time.Hour)
	if err := s.UpsertTag(ctx, &Tag{RepositoryID: repo.ID, Name: "latest", Digest: "sha256:bbb", MediaType: "m2", Size: 20, PushedBy: "bob", PushedAt: t1}); err != nil {
		t.Fatal(err)
	}
	tags, _ = s.ListTags(ctx, repo.ID)
	tg = tags[0]
	if tg.Digest != "sha256:bbb" || tg.PushedBy != "bob" || !tg.PushedAt.Equal(t1) || tg.Size != 20 || tg.MediaType != "m2" {
		t.Fatalf("new-digest upsert wrong: %+v", tg)
	}

	// New digest pushed by unknown (sync) clears pusher rather than keeping stale one.
	if err := s.UpsertTag(ctx, &Tag{RepositoryID: repo.ID, Name: "latest", Digest: "sha256:ccc", PushedAt: t1.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	tags, _ = s.ListTags(ctx, repo.ID)
	if tags[0].PushedBy != "" {
		t.Fatalf("stale pusher kept for new digest: %+v", tags[0])
	}

	n, err := s.DeleteTagsByDigest(ctx, repo.ID, "sha256:ccc")
	if err != nil || n != 1 {
		t.Fatalf("DeleteTagsByDigest = %d, %v", n, err)
	}
}

func TestInsertEventDedup(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	e := &RegistryEvent{EventID: "ev1", Action: "push", Repository: "public/app", OccurredAt: time.Now(), Raw: "{}"}
	ok, err := s.InsertEvent(ctx, e)
	if err != nil || !ok || e.ID == 0 {
		t.Fatalf("first insert: %v %v %d", ok, err, e.ID)
	}
	e2 := &RegistryEvent{EventID: "ev1", Action: "push", Repository: "public/app", OccurredAt: time.Now(), Raw: "{}"}
	ok, err = s.InsertEvent(ctx, e2)
	if err != nil || ok {
		t.Fatalf("duplicate insert: %v %v", ok, err)
	}
	evs, err := s.ListEvents(ctx, "public/", "", 10)
	if err != nil || len(evs) != 1 {
		t.Fatalf("ListEvents prefix: %v %v", evs, err)
	}
	evs, _ = s.ListEvents(ctx, "other/", "", 10)
	if len(evs) != 0 {
		t.Fatalf("ListEvents wrong prefix returned %d", len(evs))
	}
}

func TestDeliveryFlow(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	tm := mustTeam(t, s, "team")
	ns := mustNS(t, s, "public", tm.ID, VisibilityPublic, false)
	hook := &Webhook{NamespaceID: ns.ID, Name: "h", URL: "http://example/", Method: "POST", ContentType: "application/json", Enabled: true, MaxAttempts: 3,
		Headers: []WebhookHeader{{Name: "X-A", Value: "1"}}}
	if err := s.SaveWebhook(ctx, hook); err != nil {
		t.Fatal(err)
	}
	ev := &RegistryEvent{EventID: "ev1", Action: "push", Repository: "public/app", Tag: "latest", OccurredAt: time.Now(), Raw: "{}"}
	if _, err := s.InsertEvent(ctx, ev); err != nil {
		t.Fatal(err)
	}

	due := &Delivery{WebhookID: hook.ID, EventID: sql.NullInt64{Int64: ev.ID, Valid: true}, RequestBody: `{"a":1}`}
	if err := s.QueueDelivery(ctx, due); err != nil {
		t.Fatal(err)
	}
	future := &Delivery{WebhookID: hook.ID, RequestBody: "{}", ScheduledAt: Now().Add(time.Hour)}
	if err := s.QueueDelivery(ctx, future); err != nil {
		t.Fatal(err)
	}

	claimed, err := s.ClaimDue(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 1 || claimed[0].ID != due.ID || claimed[0].State != DeliverySending {
		t.Fatalf("claimed %+v", claimed)
	}
	if claimed[0].WebhookName != "h" || claimed[0].Repository != "public/app" || claimed[0].Tag != "latest" {
		t.Fatalf("joined fields missing: %+v", claimed[0])
	}
	// Claimed deliveries are not claimed again.
	if again, _ := s.ClaimDue(ctx, 10); len(again) != 0 {
		t.Fatalf("reclaimed %d", len(again))
	}

	// Simulate crash: reset stuck, reclaim.
	n, err := s.ResetStuckDeliveries(ctx)
	if err != nil || n != 1 {
		t.Fatalf("reset = %d, %v", n, err)
	}
	claimed, _ = s.ClaimDue(ctx, 10)
	if len(claimed) != 1 {
		t.Fatalf("after reset claimed %d", len(claimed))
	}

	d := claimed[0]
	d.State = DeliverySuccess
	d.ResponseStatus = sql.NullInt64{Int64: 200, Valid: true}
	d.DurationMS = sql.NullInt64{Int64: 12, Valid: true}
	d.RequestURL = "http://example/"
	d.RequestMethod = "POST"
	if err := s.FinishDelivery(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetDelivery(ctx, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != DeliverySuccess || got.ResponseStatus.Int64 != 200 || !got.FinishedAt.Valid || got.RequestBody != `{"a":1}` {
		t.Fatalf("finished delivery wrong: %+v", got)
	}

	list, err := s.ListDeliveries(ctx, DeliveryFilter{WebhookID: hook.ID})
	if err != nil || len(list) != 2 || list[0].ID != future.ID {
		t.Fatalf("ListDeliveries newest-first: %v %v", list, err)
	}
	list, _ = s.ListDeliveries(ctx, DeliveryFilter{State: "success"})
	if len(list) != 1 {
		t.Fatalf("state filter returned %d", len(list))
	}

	h, err := s.GetWebhook(ctx, hook.ID)
	if err != nil || len(h.Headers) != 1 || h.Headers[0].Name != "X-A" {
		t.Fatalf("GetWebhook headers: %+v %v", h, err)
	}
	hooks, err := s.ListWebhooks(ctx, ns.ID)
	if err != nil || len(hooks) != 1 || !hooks[0].LastState.Valid {
		t.Fatalf("ListWebhooks: %+v %v", hooks, err)
	}
}

func TestListNamespacesVisibility(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	tm := mustTeam(t, s, "team")
	other := mustTeam(t, s, "other")
	mustNS(t, s, "", tm.ID, VisibilityPrivate, true)
	mustNS(t, s, "pub", other.ID, VisibilityPublic, false)
	mustNS(t, s, "prot", other.ID, VisibilityProtected, false)
	mustNS(t, s, "priv-mine", tm.ID, VisibilityPrivate, false)
	mustNS(t, s, "priv-other", other.ID, VisibilityPrivate, false)

	member := mustUser(t, s, "member", false)
	if err := s.SetTeamMember(ctx, tm.ID, member.ID, RoleViewer); err != nil {
		t.Fatal(err)
	}
	outsider := mustUser(t, s, "outsider", false)
	admin := mustUser(t, s, "admin", true)

	names := func(u *User) map[string]bool {
		ns, err := s.ListNamespaces(ctx, NamespaceFilter{User: u})
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, n := range ns {
			m[n.DisplayName()] = true
		}
		return m
	}
	check := func(label string, got map[string]bool, want ...string) {
		t.Helper()
		if len(got) != len(want) {
			t.Errorf("%s: got %v want %v", label, got, want)
			return
		}
		for _, w := range want {
			if !got[w] {
				t.Errorf("%s: missing %s in %v", label, w, got)
			}
		}
	}
	check("anon", names(nil), "pub")
	check("outsider", names(outsider), "pub", "prot", "(global)")
	check("member", names(member), "pub", "prot", "(global)", "priv-mine")
	check("admin", names(admin), "pub", "prot", "(global)", "priv-mine", "priv-other")

	// NamespaceForRepo.
	n, err := s.NamespaceForRepo(ctx, "pub/a/b")
	if err != nil || n.Name != "pub" {
		t.Fatalf("NamespaceForRepo nested: %v %v", n, err)
	}
	n, err = s.NamespaceForRepo(ctx, "single")
	if err != nil || !n.Global {
		t.Fatalf("NamespaceForRepo global: %v %v", n, err)
	}
	if _, err := s.NamespaceForRepo(ctx, "nope/x"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestTeamRoleDisabledUser(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	tm := mustTeam(t, s, "team")
	u := mustUser(t, s, "u", false)
	if err := s.SetTeamMember(ctx, tm.ID, u.ID, RoleOwner); err != nil {
		t.Fatal(err)
	}
	if r, _ := s.TeamRole(ctx, tm.ID, u.ID); r != RoleOwner {
		t.Fatalf("role = %q", r)
	}
	u.Enabled = false
	if err := s.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if r, err := s.TeamRole(ctx, tm.ID, u.ID); r != RoleNone || err != nil {
		t.Fatalf("disabled role = %q, %v", r, err)
	}
}

func TestSessions(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := mustUser(t, s, "u", false)
	if err := s.CreateSession(ctx, "live", u.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, "dead", u.ID, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.SessionUser(ctx, "live"); err != nil || got.ID != u.ID {
		t.Fatalf("live session: %v %v", got, err)
	}
	if _, err := s.SessionUser(ctx, "dead"); err != ErrNotFound {
		t.Fatalf("expired session: %v", err)
	}
}

func TestDeliveriesOrderedByTimeAndPaged(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	team := &Team{Name: "t"}
	if err := s.CreateTeam(ctx, team); err != nil {
		t.Fatal(err)
	}
	ns := &Namespace{Name: "n", TeamID: team.ID, Visibility: VisibilityPrivate}
	if err := s.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	h := &Webhook{NamespaceID: ns.ID, Name: "h", URL: "http://x", Method: "POST", ContentType: "application/json", MaxAttempts: 1}
	if err := s.SaveWebhook(ctx, h); err != nil {
		t.Fatal(err)
	}
	// Inserted out of chronological order, as an import is.
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, hours := range []int{5, 1, 4, 2, 3} {
		body := `{"action":"push","target":{"repository":"n/app","tag":"v` + fmt.Sprint(hours) + `"}}`
		if err := s.InsertHistoricalDelivery(ctx, &Delivery{WebhookID: h.ID, State: DeliverySuccess, CreatedAt: base.Add(time.Duration(hours) * time.Hour), RequestBody: body}); err != nil {
			t.Fatal(err)
		}
	}
	page1, err := s.ListDeliveries(ctx, DeliveryFilter{Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	page2, _ := s.ListDeliveries(ctx, DeliveryFilter{Limit: 3, Before: page1[2].ID})
	var tags []string
	for _, d := range append(page1, page2...) {
		tags = append(tags, d.Tag)
		if d.Action != "push" || d.Repository != "n/app" {
			t.Errorf("event not derived from body: %+v", d)
		}
	}
	if got := strings.Join(tags, ","); got != "v5,v4,v3,v2,v1" {
		t.Errorf("order = %s, want newest first across pages", got)
	}
}

func TestRepositoryUpdatedIsLatestPush(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	team := &Team{Name: "t"}
	_ = s.CreateTeam(ctx, team)
	ns := &Namespace{Name: "n", TeamID: team.ID, Visibility: VisibilityPublic}
	_ = s.CreateNamespace(ctx, ns)
	old, _ := s.EnsureRepository(ctx, ns.ID, "n/old")
	recent, _ := s.EnsureRepository(ctx, ns.ID, "n/recent")
	pushed := time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC)
	_ = s.UpsertTag(ctx, &Tag{RepositoryID: old.ID, Name: "latest", Digest: "sha256:a", PushedAt: pushed})
	_ = s.UpsertTag(ctx, &Tag{RepositoryID: recent.ID, Name: "latest", Digest: "sha256:b", PushedAt: pushed.AddDate(1, 0, 0)})
	got, err := s.GetRepository(ctx, "n/old")
	if err != nil {
		t.Fatal(err)
	}
	if !got.UpdatedAt.Equal(pushed) {
		t.Errorf("UpdatedAt = %v, want the tag's push time %v", got.UpdatedAt, pushed)
	}
	list, _ := s.RecentRepositories(ctx, []int64{ns.ID}, 10)
	if len(list) != 2 || list[0].Name != "n/recent" {
		t.Errorf("recent order wrong: %v", list)
	}
}

func TestMigrateAddsColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	// A namespaces table from before "unlisted" existed.
	if _, err := db.Exec(`CREATE TABLE namespaces (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, team_id INTEGER NOT NULL,
		visibility TEXT NOT NULL DEFAULT 'private', global INTEGER NOT NULL DEFAULT 0, description TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var n int
	_ = s.DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('namespaces') WHERE name = 'unlisted'`).Scan(&n)
	if n != 1 {
		t.Fatal("unlisted column not added")
	}
}
