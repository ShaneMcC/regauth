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

	// Every imported user keeps its exact password hash and flags.
	rows, err := src.Query(`SELECT username, encrypted_password, admin, enabled, bot FROM users WHERE username != 'portus'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name, hash string
		var admin, enabled, bot bool
		if err := rows.Scan(&name, &hash, &admin, &enabled, &bot); err != nil {
			t.Fatal(err)
		}
		u, err := dst.GetUserByName(ctx, name)
		if err != nil {
			t.Errorf("user %s: %v", name, err)
			continue
		}
		if u.Username != name || u.PasswordHash != hash || u.Admin != admin || u.Enabled != enabled || u.Bot != bot {
			t.Errorf("user %s: username=%q hashMatch=%v admin=%v enabled=%v bot=%v", name, u.Username, u.PasswordHash == hash, u.Admin, u.Enabled, u.Bot)
		}
	}
	rows.Close()
	if _, err := dst.GetUserByName(ctx, "portus"); err != store.ErrNotFound {
		t.Errorf("portus user should not be imported (err=%v)", err)
	}

	// Every membership of an imported team keeps its role.
	roles := map[int]store.Role{0: store.RoleViewer, 1: store.RoleContributor, 2: store.RoleOwner}
	rows, err = src.Query(`SELECT t.name, u.username, tu.role FROM team_users tu JOIN teams t ON t.id = tu.team_id JOIN users u ON u.id = tu.user_id WHERE u.username != 'portus'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var teamName, userName string
		var role int
		if err := rows.Scan(&teamName, &userName, &role); err != nil {
			t.Fatal(err)
		}
		team, err := dst.GetTeamByName(ctx, teamName)
		if err == store.ErrNotFound {
			continue // internal or empty hidden team, skipped on purpose
		}
		u, uerr := dst.GetUserByName(ctx, userName)
		if err != nil || uerr != nil {
			t.Errorf("membership %s/%s: %v %v", teamName, userName, err, uerr)
			continue
		}
		if got, _ := dst.TeamRole(ctx, team.ID, u.ID); u.Enabled && got != roles[role] {
			t.Errorf("%s role in %s = %q, want %q", userName, teamName, got, roles[role])
		}
	}
	rows.Close()
	for _, name := range []string{"portus", "portus_global_team_1"} {
		if _, err := dst.GetTeamByName(ctx, name); err != store.ErrNotFound {
			t.Errorf("team %s should not be imported", name)
		}
	}

	// Every namespace keeps its visibility and team; the global one has no name.
	vis := map[int]store.Visibility{0: store.VisibilityPrivate, 1: store.VisibilityProtected, 2: store.VisibilityPublic}
	rows, err = src.Query(`SELECT n.name, n.global, n.visibility, t.name FROM namespaces n JOIN teams t ON t.id = n.team_id WHERE n.name != 'portus'`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name, teamName string
		var global bool
		var visibility int
		if err := rows.Scan(&name, &global, &visibility, &teamName); err != nil {
			t.Fatal(err)
		}
		var ns *store.Namespace
		if global {
			ns, err = dst.GetGlobalNamespace(ctx)
		} else {
			ns, err = dst.GetNamespaceByName(ctx, name)
		}
		if err != nil {
			t.Errorf("namespace %s: %v", name, err)
			continue
		}
		if ns.Visibility != vis[visibility] || ns.TeamName != teamName || (global && ns.Name != "") {
			t.Errorf("namespace %s: %+v", name, ns)
		}
	}
	rows.Close()
	if _, err := dst.GetNamespaceByName(ctx, "portus"); err != store.ErrNotFound {
		t.Errorf("namespace portus should not be imported")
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
