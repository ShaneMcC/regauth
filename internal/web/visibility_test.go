package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ShaneMcC/regauth/internal/auth"
	"github.com/ShaneMcC/regauth/internal/registry"
	"github.com/ShaneMcC/regauth/internal/store"
)

func TestOutsidersDontSeeInternals(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	teamA, err := f.st.GetTeam(ctx, f.teamID)
	must(t, err)

	empty := &store.Namespace{Name: "emptyns", TeamID: teamA.ID, Visibility: store.VisibilityPublic}
	hidden := &store.Namespace{Name: "hiddenns", TeamID: teamA.ID, Visibility: store.VisibilityPublic, Unlisted: true}
	must(t, f.st.CreateNamespace(ctx, empty))
	must(t, f.st.CreateNamespace(ctx, hidden))
	r, err := f.st.EnsureRepository(ctx, hidden.ID, "hiddenns/app")
	must(t, err)
	must(t, f.st.UpsertTag(ctx, &store.Tag{RepositoryID: r.ID, Name: "latest", Digest: "sha256:bb", PushedBy: "builder", PushedAt: store.Now()}))
	pub, err := f.st.GetNamespaceByName(ctx, "pub")
	must(t, err)
	sr, err := f.st.EnsureRepository(ctx, pub.ID, "pub/unlistedrepo")
	must(t, err)
	must(t, f.st.SetRepositoryUnlisted(ctx, sr.ID, true))
	must(t, f.st.UpsertTag(ctx, &store.Tag{RepositoryID: sr.ID, Name: "latest", Digest: "sha256:cc", PushedAt: store.Now()}))

	// A logged-in user outside Team A.
	hash, _ := auth.HashPassword("password123")
	must(t, f.st.CreateUser(ctx, &store.User{Username: "outsider", PasswordHash: hash, Enabled: true}))

	anon, outsider, admin := f.client(t, ""), f.client(t, "outsider"), f.client(t, "admin")
	for _, who := range []struct {
		name string
		c    *http.Client
	}{{"anon", anon}, {"outsider", outsider}} {
		_, home := get(t, who.c, f.srv.URL+"/")
		for _, bad := range []string{"emptyns", "hiddenns", "unlistedrepo", teamA.Name} {
			if strings.Contains(home, bad) {
				t.Errorf("%s: home page shows %q", who.name, bad)
			}
		}
		if _, s := get(t, who.c, f.srv.URL+"/?q=unlisted"); strings.Contains(s, "pub/unlistedrepo") {
			t.Errorf("%s: search shows unlisted repo", who.name)
		}
		_, idx := get(t, who.c, f.srv.URL+"/search.json")
		for _, bad := range []string{"emptyns", "hiddenns", "unlistedrepo", "/admin"} {
			if strings.Contains(idx, bad) {
				t.Errorf("%s: search index shows %q", who.name, bad)
			}
		}
		if !strings.Contains(idx, `"/r/pub/web"`) {
			t.Errorf("%s: search index missing pub/web", who.name)
		}
		if _, s := get(t, who.c, f.srv.URL+"/n/pub"); strings.Contains(s, "unlistedrepo") || strings.Contains(s, teamA.Name) {
			t.Errorf("%s: namespace page shows unlisted repo or team", who.name)
		}
		// Direct links still work, without internals.
		code, s := get(t, who.c, f.srv.URL+"/r/pub/web")
		if code != 200 || strings.Contains(s, "Pushed by") || strings.Contains(s, ">builder<") {
			t.Errorf("%s: repo page %d, shows pusher=%v", who.name, code, strings.Contains(s, "Pushed by"))
		}
		if code, _ := get(t, who.c, f.srv.URL+"/n/hiddenns"); code != 200 {
			t.Errorf("%s: unlisted namespace by direct link = %d", who.name, code)
		}
		if code, _ := get(t, who.c, f.srv.URL+"/r/pub/unlistedrepo"); code != 200 {
			t.Errorf("%s: unlisted repo by direct link = %d", who.name, code)
		}
	}

	_, home := get(t, admin, f.srv.URL+"/")
	for _, want := range []string{"emptyns", "hiddenns", teamA.Name} {
		if !strings.Contains(home, want) {
			t.Errorf("admin: home page missing %q", want)
		}
	}
	_, idx := get(t, admin, f.srv.URL+"/search.json")
	for _, want := range []string{"emptyns", "hiddenns", "pub/unlistedrepo", "/admin/users"} {
		if !strings.Contains(idx, want) {
			t.Errorf("admin: search index missing %q", want)
		}
	}
	if _, s := get(t, admin, f.srv.URL+"/r/pub/web"); !strings.Contains(s, "Pushed by") {
		t.Error("admin: repo page hides pusher")
	}
}

func TestThemeToggle(t *testing.T) {
	f := newFixture(t)
	c := f.client(t, "")
	resp, err := c.PostForm(f.srv.URL+"/theme", url.Values{"theme": {"dark"}, "next": {"/login"}})
	must(t, err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("theme: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, s := get(t, c, f.srv.URL+"/login"); !strings.Contains(s, `data-theme="dark"`) {
		t.Error("dark theme not applied")
	}
}

func TestHighlightJSONEscapes(t *testing.T) {
	got := string(highlightJSON(`{"a":"</span><script>alert(1)</script>","n":-1.5e3,"t":true,"z":null}`))
	if strings.Contains(got, "<script>") || !strings.Contains(got, "&lt;script&gt;") {
		t.Errorf("not escaped: %s", got)
	}
	for _, want := range []string{`<span class="j-key">&#34;a&#34;</span>`, `<span class="j-num">-1.5e3</span>`, `<span class="j-lit">true</span>`, `<span class="j-lit">null</span>`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if got := string(highlightJSON(`<b>not json`)); got != "&lt;b&gt;not json" {
		t.Errorf("non-JSON: %s", got)
	}
}

func TestRegistryHealthGatesPagesAndMonitoringComment(t *testing.T) {
	f := newFixture(t)
	anon := f.client(t, "")
	const marker = "<!-- registry status: okay -->"

	code, body := get(t, anon, f.srv.URL+"/")
	if code != 200 || !strings.Contains(body, marker) {
		t.Fatalf("healthy home: %d, marker=%v", code, strings.Contains(body, marker))
	}

	f.health.Set(registry.HealthFaulty, "registry reports no repositories, but 5 are known")
	for _, p := range []string{"/", "/n/pub", "/r/pub/web"} {
		code, body := get(t, anon, f.srv.URL+p)
		if code != http.StatusServiceUnavailable || strings.Contains(body, marker) || strings.Contains(body, "5 are known") {
			t.Errorf("faulty %s: %d marker=%v leaksReason=%v", p, code, strings.Contains(body, marker), strings.Contains(body, "5 are known"))
		}
	}
	// Admins see why.
	if _, body := get(t, f.client(t, "admin"), f.srv.URL+"/"); !strings.Contains(body, "5 are known") {
		t.Error("admin error page doesn't say why")
	}
	// Login still works so admins can get in.
	if code, _ := get(t, anon, f.srv.URL+"/login"); code != 200 {
		t.Errorf("login page while faulty: %d", code)
	}
}
