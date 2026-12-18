package portus

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/go-sql-driver/mysql"

	"github.com/ShaneMcC/regauth/internal/store"
)

// TestMigrateRealPortus runs the migration against a real Portus database,
// e.g. a local MariaDB loaded from a mysqldump of production:
//
//	PORTUS_TEST_DSN='root:test@tcp(127.0.0.1:3306)/portus_production' go test ./internal/portus/ -run Real -v
func TestMigrateRealPortus(t *testing.T) {
	dsn := os.Getenv("PORTUS_TEST_DSN")
	if dsn == "" {
		t.Skip("PORTUS_TEST_DSN not set")
	}
	ctx := context.Background()
	src, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := store.Open(filepath.Join(t.TempDir(), "regauth.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	opts := Options{Deliveries: 50, Log: t.Logf}
	first, err := Migrate(ctx, src, dst, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("first run: %+v", *first)
	counts := func() map[string]int {
		out := map[string]int{}
		for _, tbl := range []string{"users", "teams", "team_members", "namespaces", "repositories", "tags", "webhooks", "webhook_headers", "app_tokens", "webhook_deliveries"} {
			var n int
			if err := dst.DB.QueryRow(`SELECT COUNT(*) FROM ` + tbl).Scan(&n); err != nil {
				t.Fatal(err)
			}
			out[tbl] = n
		}
		return out
	}
	before := counts()
	second, err := Migrate(ctx, src, dst, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("second run: %+v", *second)
	after := counts()
	t.Logf("row counts: %v", after)
	for k, v := range before {
		if after[k] != v {
			t.Errorf("re-run changed %s count: %d -> %d", k, v, after[k])
		}
	}

	// Spot checks against known production data.
	var hash string
	if err := src.QueryRow(`SELECT encrypted_password FROM users WHERE username = 'Alice'`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	u, err := dst.GetUserByName(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !u.Admin || u.PasswordHash != hash || u.Username != "Alice" {
		t.Errorf("Alice: admin=%v hashMatch=%v username=%q", u.Admin, u.PasswordHash == hash, u.Username)
	}
	if _, err := dst.GetUserByName(ctx, "portus"); err != store.ErrNotFound {
		t.Errorf("portus user should not be imported (err=%v)", err)
	}
	builder, err := dst.GetUserByName(ctx, "builder")
	if err != nil || !builder.Bot {
		t.Errorf("builder: %v bot=%v", err, builder != nil && builder.Bot)
	}
	team, err := dst.GetTeamByName(ctx, "CoreTeam")
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := dst.TeamRole(ctx, team.ID, u.ID); r != store.RoleOwner {
		t.Errorf("Alice role in CoreTeam = %q", r)
	}
	if r, _ := dst.TeamRole(ctx, team.ID, builder.ID); r != store.RoleContributor {
		t.Errorf("builder role in CoreTeam = %q", r)
	}
	for _, name := range []string{"portus", "portus_global_team_1"} {
		if _, err := dst.GetTeamByName(ctx, name); err != store.ErrNotFound {
			t.Errorf("team %s should not be imported", name)
		}
	}
	pub, err := dst.GetNamespaceByName(ctx, "public")
	if err != nil || pub.Visibility != store.VisibilityPublic {
		t.Errorf("namespace public: %v %v", err, pub)
	}
	sm, err := dst.GetNamespaceByName(ctx, "alice")
	if err != nil || sm.Visibility != store.VisibilityPrivate || sm.TeamName != "CoreTeam" {
		t.Errorf("namespace alice: %v %+v", err, sm)
	}
	g, err := dst.GetGlobalNamespace(ctx)
	if err != nil || g.Name != "" || g.TeamName != "CoreTeam" {
		t.Errorf("global namespace: %v %+v", err, g)
	}
	if _, err := dst.GetNamespaceByName(ctx, "portus"); err != store.ErrNotFound {
		t.Errorf("namespace portus should not be imported")
	}
	if _, err := dst.GetRepository(ctx, "team/nested/website"); err != nil {
		t.Errorf("nested repo: %v", err)
	}

	var srcHooks, srcGET int
	_ = src.QueryRow(`SELECT COUNT(*), SUM(request_method = 0) FROM webhooks`).Scan(&srcHooks, &srcGET)
	var dstGET int
	_ = dst.DB.QueryRow(`SELECT COUNT(*) FROM webhooks WHERE method = 'GET'`).Scan(&dstGET)
	if after["webhooks"] != srcHooks || dstGET != srcGET {
		t.Errorf("webhooks: %d (GET %d), want %d (GET %d)", after["webhooks"], dstGET, srcHooks, srcGET)
	}
	var srcTokens int
	_ = src.QueryRow(`SELECT COUNT(*) FROM application_tokens`).Scan(&srcTokens)
	if after["app_tokens"] != srcTokens {
		t.Errorf("app tokens: %d, want %d", after["app_tokens"], srcTokens)
	}
	for _, w := range first.Warnings {
		t.Logf("warning: %s", w)
	}

	// Dry run must leave dst alone.
	if _, err := Migrate(ctx, src, dst, Options{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if c := counts(); c["users"] != after["users"] {
		t.Errorf("dry run changed dst")
	}
}
