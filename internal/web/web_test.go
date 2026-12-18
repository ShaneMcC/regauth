package web

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShaneMcC/regauth/internal/auth"
	"github.com/ShaneMcC/regauth/internal/config"
	"github.com/ShaneMcC/regauth/internal/hooks"
	"github.com/ShaneMcC/regauth/internal/registry"
	"github.com/ShaneMcC/regauth/internal/store"
)

type fixture struct {
	srv     *httptest.Server
	st      *store.Store
	health  *registry.Health
	reg     *registry.Client
	hookID  int64
	delID   int64
	teamID  int64
	userID  int64
	adminID int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	iss, err := auth.LoadOrCreateIssuer(filepath.Join(dir, "k.pem"), filepath.Join(dir, "c.pem"), "reg.test", "reg.test", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{BaseURL: "http://reg.test", RegistryHost: "reg.test", Service: "reg.test", Issuer: "reg.test",
		RegistryURL: "http://127.0.0.1:1", TokenTTL: time.Minute, SyncInterval: time.Hour}
	authn := &auth.Authenticator{Store: st}
	pol := &auth.Policy{Store: st}
	disp := &hooks.Dispatcher{Store: st}
	reg := registry.New("http://127.0.0.1:1", iss)
	health := registry.NewHealth()
	health.Set(registry.HealthOK, "")
	reg.HTTP.Timeout = 500 * time.Millisecond
	s := &Server{
		Cfg: cfg, Store: st, Auth: authn, Policy: pol,
		Tokens:     &auth.TokenHandler{Auth: authn, Policy: pol, Issuer: iss, Store: st},
		Events:     &hooks.Processor{Store: st, Dispatcher: disp},
		Dispatcher: disp, Registry: reg, Syncer: &registry.Syncer{Store: st, Client: reg, Health: health}, Version: "test",
	}
	if err := s.Init(ctx); err != nil {
		t.Fatal(err)
	}

	f := &fixture{st: st, health: health, reg: reg}
	hash, _ := auth.HashPassword("password123")
	admin := &store.User{Username: "Admin", Email: "admin@example.com", PasswordHash: hash, Admin: true, Enabled: true}
	user := &store.User{Username: "alice", Email: "alice@example.com", PasswordHash: hash, Enabled: true}
	bot := &store.User{Username: "builder", PasswordHash: hash, Enabled: true, Bot: true}
	for _, u := range []*store.User{admin, user, bot} {
		must(t, st.CreateUser(ctx, u))
	}
	f.adminID, f.userID = admin.ID, user.ID
	team := &store.Team{Name: "Team A", Description: "the team"}
	must(t, st.CreateTeam(ctx, team))
	f.teamID = team.ID
	must(t, st.SetTeamMember(ctx, team.ID, user.ID, store.RoleOwner))
	must(t, st.SetTeamMember(ctx, team.ID, bot.ID, store.RoleContributor))
	other := &store.Team{Name: "Other"}
	must(t, st.CreateTeam(ctx, other))

	pub := &store.Namespace{Name: "pub", TeamID: team.ID, Visibility: store.VisibilityPublic, Description: "public stuff"}
	priv := &store.Namespace{Name: "priv", TeamID: team.ID, Visibility: store.VisibilityPrivate}
	secret := &store.Namespace{Name: "secret", TeamID: other.ID, Visibility: store.VisibilityPrivate}
	glob := &store.Namespace{Name: "", Global: true, TeamID: team.ID, Visibility: store.VisibilityPublic}
	for _, n := range []*store.Namespace{pub, priv, secret, glob} {
		must(t, st.CreateNamespace(ctx, n))
	}
	for _, n := range []struct {
		ns   int64
		name string
	}{{pub.ID, "pub/web"}, {priv.ID, "priv/app"}, {priv.ID, "priv/nested/thing"}, {secret.ID, "secret/x"}, {glob.ID, "rootimg"}} {
		r, err := st.EnsureRepository(ctx, n.ns, n.name)
		must(t, err)
		must(t, st.UpsertTag(ctx, &store.Tag{RepositoryID: r.ID, Name: "latest", Digest: "sha256:aaaaaaaaaaaaaaaaaaaa", Size: 1234, PushedBy: "builder", PushedAt: store.Now()}))
		must(t, st.UpsertTag(ctx, &store.Tag{RepositoryID: r.ID, Name: "v1", Digest: "sha256:aaaaaaaaaaaaaaaaaaaa", Size: 1234, PushedAt: store.Now()}))
	}
	raw := `{"id":"ev1","timestamp":"2026-01-01T00:00:00Z","action":"push","target":{"repository":"priv/app","tag":"latest","digest":"sha256:aaaa"},"actor":{"name":"builder"}}`
	ev := &store.RegistryEvent{EventID: "ev1", Action: "push", Repository: "priv/app", Tag: "latest", Digest: "sha256:aaaa", Actor: "builder", OccurredAt: store.Now(), Raw: raw}
	_, err = st.InsertEvent(ctx, ev)
	must(t, err)
	hook := &store.Webhook{NamespaceID: priv.ID, Name: "Deploy", URL: "http://hook.test/x", Method: "POST", ContentType: "application/json",
		Username: "u", Password: "p", Enabled: true, MaxAttempts: 3, Headers: []store.WebhookHeader{{Name: "X-Token", Value: "abc"}}}
	must(t, st.SaveWebhook(ctx, hook))
	f.hookID = hook.ID
	d := &store.Delivery{WebhookID: hook.ID, EventID: sql.NullInt64{Int64: ev.ID, Valid: true}, RequestBody: raw}
	must(t, st.QueueDelivery(ctx, d))
	d.State = store.DeliveryFailed
	d.RequestURL, d.RequestMethod, d.RequestHeaders = hook.URL, "POST", "Content-Type: application/json\n"
	d.ResponseStatus = sql.NullInt64{Int64: 502, Valid: true}
	d.ResponseBody = `{"error":"bad gateway"}`
	d.Error = "HTTP 502 Bad Gateway"
	d.DurationMS = sql.NullInt64{Int64: 42, Valid: true}
	must(t, st.FinishDelivery(ctx, d))
	retry := &store.Delivery{WebhookID: hook.ID, EventID: d.EventID, Attempt: 2, RequestBody: raw, ScheduledAt: store.Now().Add(time.Minute)}
	must(t, st.QueueDelivery(ctx, retry))
	f.delID = d.ID
	must(t, st.CreateAppToken(ctx, &store.AppToken{UserID: user.ID, Name: "ci", TokenHash: hash}))
	st.Audit(ctx, "Admin", "test.seed", "x", "y")

	f.srv = httptest.NewServer(s.Handler())
	t.Cleanup(f.srv.Close)
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) client(t *testing.T, username string) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if username == "" {
		return c
	}
	resp, err := c.PostForm(f.srv.URL+"/login", url.Values{"username": {username}, "password": {"password123"}})
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login %s: status %d", username, resp.StatusCode)
	}
	return c
}

func get(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	resp, err := c.Get(u)
	must(t, err)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestPagesRender(t *testing.T) {
	f := newFixture(t)
	admin, alice, anon := f.client(t, "admin"), f.client(t, "alice"), f.client(t, "")

	cases := []struct {
		who    string
		c      *http.Client
		path   string
		status int
		want   string
	}{
		{"anon", anon, "/", 200, "pub"},
		{"anon", anon, "/?q=web", 200, "pub/web"},
		{"anon", anon, "/login", 200, "Log in"},
		{"anon", anon, "/n/pub", 200, "pub/web"},
		{"anon", anon, "/n/_", 200, "rootimg"},
		{"anon", anon, "/n/priv", 404, "doesn&#39;t exist"},
		{"anon", anon, "/r/pub/web", 200, "docker pull reg.test/pub/web:latest"},
		{"anon", anon, "/r/priv/app", 404, ""},
		{"anon", anon, "/teams", 303, ""},
		{"anon", anon, "/admin", 303, ""},
		{"anon", anon, "/nope", 404, ""},

		{"alice", alice, "/", 200, "Your namespaces"},
		{"alice", alice, "/n/priv", 200, "Settings"},
		{"alice", alice, "/n/secret", 404, ""},
		{"alice", alice, "/r/priv/app", 200, "Delete"},
		{"alice", alice, "/r/priv/app?tag=latest", 200, "inspect"},
		{"alice", alice, "/r/priv/nested/thing", 200, "priv/nested/thing"},
		{"alice", alice, "/n/priv/webhooks", 200, "Deploy"},
		{"alice", alice, "/n/priv/webhooks/new", 200, "New webhook"},
		{"alice", alice, fmt.Sprintf("/webhooks/%d", f.hookID), 200, "(unchanged)"},
		{"alice", alice, fmt.Sprintf("/webhooks/%d?state=failed", f.hookID), 200, `http-bad">502</span>`},
		{"alice", alice, "/n/priv/deliveries", 200, `<td class="num">2</td>`},
		{"alice", alice, fmt.Sprintf("/deliveries/%d", f.delID), 200, "bad gateway"},
		{"alice", alice, "/teams", 200, "Team A"},
		{"alice", alice, fmt.Sprintf("/teams/%d", f.teamID), 200, "Add member"},
		{"alice", alice, "/namespaces/new", 200, "New namespace"},
		{"alice", alice, "/profile", 200, "ci"},
		{"alice", alice, "/admin", 403, ""},
		{"alice", alice, "/deliveries", 403, ""},

		{"admin", admin, "/", 200, "secret"},
		{"admin", admin, "/n/secret", 200, "Delete namespace"},
		{"admin", admin, "/admin", 200, "unauthenticated"},
		{"admin", admin, "/admin/users", 200, "alice"},
		{"admin", admin, fmt.Sprintf("/admin/users/%d", f.userID), 200, "Application tokens"},
		{"admin", admin, fmt.Sprintf("/admin/users/%d", f.adminID), 200, "own admin rights"},
		{"admin", admin, "/admin/events", 200, "priv/app"},
		{"admin", admin, "/deliveries", 200, "Deploy"},
		{"admin", admin, "/deliveries?state=pending", 200, `<td class="num">2</td>`},
		{"admin", admin, "/teams", 200, "Create team"},
		{"admin", admin, fmt.Sprintf("/teams/%d", f.teamID), 200, "Delete team"},
	}
	for _, tc := range cases {
		status, body := get(t, tc.c, f.srv.URL+tc.path)
		if status != tc.status {
			t.Errorf("%s GET %s: status %d, want %d", tc.who, tc.path, status, tc.status)
		}
		if strings.Contains(body, "template error") {
			t.Errorf("%s GET %s: template error", tc.who, tc.path)
		}
		if tc.want != "" && !strings.Contains(body, tc.want) {
			t.Errorf("%s GET %s: body missing %q", tc.who, tc.path, tc.want)
		}
	}
}

func TestBotCannotLogIn(t *testing.T) {
	f := newFixture(t)
	c := f.client(t, "")
	resp, err := c.PostForm(f.srv.URL+"/login", url.Values{"username": {"builder"}, "password": {"password123"}})
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bot login status %d", resp.StatusCode)
	}
}

func TestFormsRoundTrip(t *testing.T) {
	f := newFixture(t)
	alice := f.client(t, "alice")
	post := func(path string, v url.Values) (int, string) {
		resp, err := alice.PostForm(f.srv.URL+path, v)
		must(t, err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	// Invalid webhook re-renders the form with an error.
	if st, body := post("/n/priv/webhooks", url.Values{"name": {""}, "url": {"http://x"}, "method": {"POST"}, "content_type": {"application/json"}, "max_attempts": {"3"}}); st != 400 || !strings.Contains(body, "Name is required") {
		t.Errorf("invalid webhook: %d", st)
	}
	if st, _ := post("/n/priv/webhooks", url.Values{"name": {"New"}, "url": {"hooks.test/y"}, "method": {"GET"}, "content_type": {"application/json"}, "max_attempts": {"2"}, "enabled": {"1"}, "headers": {"A: b"}}); st != 303 {
		t.Errorf("create webhook: %d", st)
	}
	if st, body := post("/tokens", url.Values{"name": {"new-token"}}); st != 200 || !strings.Contains(body, "docker login reg.test -u alice") {
		t.Errorf("create token: %d", st)
	}
	if st, body := post("/profile/password", url.Values{"current": {"wrong"}, "new": {"x"}, "confirm": {"x"}}); st != 200 || !strings.Contains(body, "incorrect") {
		t.Errorf("bad password change: %d", st)
	}
	if st, body := post("/namespaces", url.Values{"name": {"Bad Name"}, "team_id": {fmt.Sprint(f.teamID)}, "visibility": {"private"}}); st != 400 || !strings.Contains(body, "lowercase") {
		t.Errorf("bad namespace: %d", st)
	}
	if st, _ := post("/n/priv/settings", url.Values{"visibility": {"protected"}, "team_id": {fmt.Sprint(f.teamID)}, "description": {"d"}}); st != 303 {
		t.Errorf("settings: %d", st)
	}
}

func TestStaticAssetsCacheable(t *testing.T) {
	f := newFixture(t)
	base := "/static/" + staticVersion()
	if _, home := get(t, f.client(t, ""), f.srv.URL+"/"); !strings.Contains(home, base+"/style.css") {
		t.Fatalf("home page doesn't link %s/style.css", base)
	}
	for _, p := range []string{base + "/style.css", base + "/fonts/inter.woff2", "/static/app.js"} {
		resp, err := http.Get(f.srv.URL + p)
		must(t, err)
		resp.Body.Close()
		immutable := strings.Contains(resp.Header.Get("Cache-Control"), "immutable")
		if resp.StatusCode != 200 || immutable != strings.HasPrefix(p, base) {
			t.Errorf("%s: %d, Cache-Control %q", p, resp.StatusCode, resp.Header.Get("Cache-Control"))
		}
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"":                 "/",
		"/teams":           "/teams",
		"/r/pub/app?tag=1": "/r/pub/app?tag=1",
		"//evil.com":       "/",
		"/\\evil.com":      "/",
		"/\t/evil.com":     "/",
		"/\n/evil.com":     "/",
		"/\r/evil.com":     "/",
		"/a\\..\\evil.com": "/",
		"https://evil.com": "/",
		"evil.com":         "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPasswordChangeLogsOutOtherSessions(t *testing.T) {
	f := newFixture(t)
	here, elsewhere := f.client(t, "alice"), f.client(t, "alice")
	resp, err := here.PostForm(f.srv.URL+"/profile/password", url.Values{"current": {"password123"}, "new": {"newpassword456"}, "confirm": {"newpassword456"}})
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("password change: %d", resp.StatusCode)
	}
	if st, _ := get(t, here, f.srv.URL+"/profile"); st != 200 {
		t.Errorf("changing browser was logged out: %d", st)
	}
	if st, _ := get(t, elsewhere, f.srv.URL+"/profile"); st != http.StatusSeeOther {
		t.Errorf("other session still valid: %d", st)
	}
}

// Only admins may create a namespace that would adopt existing registry
// content.
func TestNamespaceCreateRefusesExistingContent(t *testing.T) {
	f := newFixture(t)
	var down atomic.Bool
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/v2/_catalog" {
			fmt.Fprint(w, `{"repositories":["taken/app","takenother/x"]}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer fake.Close()
	f.reg.BaseURL = fake.URL

	create := func(c *http.Client, name string) (int, string) {
		t.Helper()
		resp, err := c.PostForm(f.srv.URL+"/namespaces", url.Values{"name": {name}, "team_id": {fmt.Sprint(f.teamID)}, "visibility": {"private"}})
		must(t, err)
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	alice, admin := f.client(t, "alice"), f.client(t, "admin")
	if st, body := create(alice, "taken"); st != 400 || !strings.Contains(body, "administrator") {
		t.Errorf("team owner claimed existing content: %d", st)
	}
	if st, _ := create(alice, "fresh"); st != http.StatusSeeOther {
		t.Errorf("team owner creating an empty namespace: %d", st)
	}
	if st, _ := create(admin, "taken"); st != http.StatusSeeOther {
		t.Errorf("admin claiming existing content: %d", st)
	}
	// Fail closed when the registry can't be checked.
	down.Store(true)
	if st, body := create(alice, "another"); st != 400 || !strings.Contains(body, "check the registry") {
		t.Errorf("team owner with registry down: %d", st)
	}
}
