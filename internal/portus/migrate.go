// Package portus imports users, teams, namespaces, repositories, webhooks and
// application tokens from a Portus (MySQL/MariaDB) database.
//
// The import is idempotent: everything is matched on natural keys (usernames,
// team names, namespace names, repository paths, webhook name+URL, token
// names), so it can be re-run to pick up changes made in Portus during a
// transition period. It is not transactional; if a run fails part-way, fix the
// cause and run it again.
package portus

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ShaneMcC/regauth/internal/store"
)

type Options struct {
	// Deliveries imports the N most recent webhook deliveries per webhook
	// (0 = none). Webhooks that already have deliveries in regauth are skipped.
	Deliveries int
	// DryRun performs the whole import into a temporary, empty SQLite store
	// (which is then deleted) instead of dst, so the source can be validated
	// and counted without touching the real database. Counts therefore reflect
	// a fresh import, not a re-run against dst.
	DryRun bool
	Log    func(format string, args ...any)
}

type Report struct {
	Users, Teams, Members, Namespaces, Repositories, Tags, Webhooks, Headers, Tokens, Deliveries int
	Warnings                                                                                     []string
}

// Portus internals that have no meaning in regauth.
var (
	skipUsers      = map[string]bool{"portus": true}
	skipTeams      = map[string]bool{"portus": true, "portus_global_team_1": true}
	skipNamespaces = map[string]bool{"portus": true}
)

type migrator struct {
	src  *sql.DB
	dst  *store.Store
	opts Options
	rep  *Report

	users      map[int64]int64  // portus user id -> regauth user id
	usernames  map[int64]string // portus user id -> username
	teams      map[int64]int64  // portus team id -> regauth team id
	namespaces map[int64]*store.Namespace
	webhooks   map[int64]*store.Webhook // portus webhook id -> regauth webhook
}

func Migrate(ctx context.Context, src *sql.DB, dst *store.Store, opts Options) (*Report, error) {
	if opts.DryRun {
		dir, err := os.MkdirTemp("", "regauth-portus-dryrun-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		tmp, err := store.Open(filepath.Join(dir, "dryrun.db"))
		if err != nil {
			return nil, err
		}
		defer tmp.Close()
		dst = tmp
	}
	m := &migrator{
		src: src, dst: dst, opts: opts, rep: &Report{},
		users: map[int64]int64{}, usernames: map[int64]string{}, teams: map[int64]int64{},
		namespaces: map[int64]*store.Namespace{}, webhooks: map[int64]*store.Webhook{},
	}
	steps := []struct {
		name string
		fn   func(context.Context) error
	}{
		{"users", m.migrateUsers},
		{"teams", m.migrateTeams},
		{"team members", m.migrateMembers},
		{"namespaces", m.migrateNamespaces},
		{"repositories and tags", m.migrateRepositories},
		{"webhooks", m.migrateWebhooks},
		{"application tokens", m.migrateTokens},
	}
	if opts.Deliveries > 0 {
		steps = append(steps, struct {
			name string
			fn   func(context.Context) error
		}{"webhook deliveries", m.migrateDeliveries})
	}
	for _, s := range steps {
		m.logf("migrating %s", s.name)
		if err := s.fn(ctx); err != nil {
			return m.rep, fmt.Errorf("migrating %s: %w", s.name, err)
		}
	}
	return m.rep, nil
}

func (m *migrator) logf(format string, args ...any) {
	if m.opts.Log != nil {
		m.opts.Log(format, args...)
	}
}

func (m *migrator) warn(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	m.rep.Warnings = append(m.rep.Warnings, msg)
	m.logf("warning: %s", msg)
}

func (m *migrator) migrateUsers(ctx context.Context) error {
	rows, err := m.src.QueryContext(ctx, `SELECT id, username, COALESCE(email, ''), COALESCE(display_name, ''), encrypted_password,
		COALESCE(admin, 0), COALESCE(enabled, 1), COALESCE(bot, 0), created_at FROM users ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type row struct {
		id                  int64
		username, email     string
		display, hash       string
		admin, enabled, bot bool
		created             mysqlTime
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.username, &r.email, &r.display, &r.hash, &r.admin, &r.enabled, &r.bot, &r.created); err != nil {
			return err
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	for _, r := range all {
		if skipUsers[r.username] {
			continue
		}
		if !strings.HasPrefix(r.hash, "$2") {
			m.warn("user %s has a non-bcrypt password hash; they will need a password reset", r.username)
		}
		u, err := m.dst.GetUserByName(ctx, r.username)
		switch {
		case errors.Is(err, store.ErrNotFound):
			u = &store.User{
				Username: r.username, Email: r.email, DisplayName: r.display, PasswordHash: r.hash,
				Admin: r.admin, Enabled: r.enabled, Bot: r.bot, CreatedAt: r.created.or(store.Now()),
			}
			if err := m.dst.CreateUser(ctx, u); err != nil {
				return fmt.Errorf("user %s: %w", r.username, err)
			}
		case err != nil:
			return err
		default:
			u.Email, u.DisplayName, u.Admin, u.Enabled, u.Bot = r.email, r.display, r.admin, r.enabled, r.bot
			if err := m.dst.UpdateUser(ctx, u); err != nil {
				return fmt.Errorf("user %s: %w", r.username, err)
			}
			if err := m.dst.SetPassword(ctx, u.ID, r.hash); err != nil {
				return fmt.Errorf("user %s: %w", r.username, err)
			}
		}
		m.users[r.id] = u.ID
		m.usernames[r.id] = u.Username
		m.rep.Users++
	}
	return nil
}

func (m *migrator) migrateTeams(ctx context.Context) error {
	rows, err := m.src.QueryContext(ctx, `SELECT t.id, t.name, COALESCE(t.description, ''), COALESCE(t.hidden, 0), t.created_at,
		(SELECT COUNT(*) FROM namespaces n WHERE n.team_id = t.id AND n.name NOT IN ('portus'))
		FROM teams t ORDER BY t.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type row struct {
		id         int64
		name, desc string
		hidden     bool
		created    mysqlTime
		nsCount    int
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.name, &r.desc, &r.hidden, &r.created, &r.nsCount); err != nil {
			return err
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	for _, r := range all {
		if skipTeams[r.name] || (r.hidden && r.nsCount == 0) {
			m.logf("skipping team %s (Portus internal or empty personal team)", r.name)
			continue
		}
		t, err := m.dst.GetTeamByName(ctx, r.name)
		switch {
		case errors.Is(err, store.ErrNotFound):
			t = &store.Team{Name: r.name, Description: r.desc, CreatedAt: r.created.or(store.Now())}
			if err := m.dst.CreateTeam(ctx, t); err != nil {
				return fmt.Errorf("team %s: %w", r.name, err)
			}
		case err != nil:
			return err
		default:
			t.Description = r.desc
			if err := m.dst.UpdateTeam(ctx, t); err != nil {
				return fmt.Errorf("team %s: %w", r.name, err)
			}
		}
		m.teams[r.id] = t.ID
		m.rep.Teams++
	}
	return nil
}

func (m *migrator) migrateMembers(ctx context.Context) error {
	rows, err := m.src.QueryContext(ctx, `SELECT team_id, user_id, COALESCE(role, 0) FROM team_users WHERE team_id IS NOT NULL AND user_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type row struct {
		team, user int64
		role       int
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.team, &r.user, &r.role); err != nil {
			return err
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	for _, r := range all {
		teamID, okT := m.teams[r.team]
		userID, okU := m.users[r.user]
		if !okT || !okU {
			continue // skipped team or user
		}
		var role store.Role
		switch r.role {
		case 0:
			role = store.RoleViewer
		case 1:
			role = store.RoleContributor
		case 2:
			role = store.RoleOwner
		default:
			m.warn("team member (team %d, user %d) has unknown role %d; importing as viewer", r.team, r.user, r.role)
			role = store.RoleViewer
		}
		if err := m.dst.SetTeamMember(ctx, teamID, userID, role); err != nil {
			return err
		}
		m.rep.Members++
	}
	return nil
}

func (m *migrator) migrateNamespaces(ctx context.Context) error {
	rows, err := m.src.QueryContext(ctx, `SELECT id, COALESCE(name, ''), team_id, COALESCE(global, 0), COALESCE(description, ''), COALESCE(visibility, 0), created_at FROM namespaces ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type row struct {
		id         int64
		name       string
		team       sql.NullInt64
		global     bool
		desc       string
		visibility int
		created    mysqlTime
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.name, &r.team, &r.global, &r.desc, &r.visibility, &r.created); err != nil {
			return err
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	for _, r := range all {
		if skipNamespaces[r.name] && !r.global {
			continue
		}
		teamID, ok := m.teams[r.team.Int64]
		if !r.team.Valid || !ok {
			m.warn("namespace %s: owning team %d was not imported; skipping namespace", r.name, r.team.Int64)
			continue
		}
		var vis store.Visibility
		switch r.visibility {
		case 0:
			vis = store.VisibilityPrivate
		case 1:
			vis = store.VisibilityProtected
		case 2:
			vis = store.VisibilityPublic
		default:
			m.warn("namespace %s has unknown visibility %d; importing as private", r.name, r.visibility)
			vis = store.VisibilityPrivate
		}
		var ns *store.Namespace
		if r.global {
			ns, err = m.dst.GetGlobalNamespace(ctx)
		} else {
			ns, err = m.dst.GetNamespaceByName(ctx, r.name)
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
			ns = &store.Namespace{TeamID: teamID, Visibility: vis, Global: r.global, Description: r.desc, CreatedAt: r.created.or(store.Now())}
			if !r.global {
				ns.Name = r.name
			}
			if err := m.dst.CreateNamespace(ctx, ns); err != nil {
				return fmt.Errorf("namespace %s: %w", r.name, err)
			}
		case err != nil:
			return err
		default:
			ns.TeamID, ns.Visibility, ns.Description = teamID, vis, r.desc
			if err := m.dst.UpdateNamespace(ctx, ns); err != nil {
				return fmt.Errorf("namespace %s: %w", r.name, err)
			}
		}
		m.namespaces[r.id] = ns
		m.rep.Namespaces++
	}
	return nil
}

func (m *migrator) migrateRepositories(ctx context.Context) error {
	rows, err := m.src.QueryContext(ctx, `SELECT id, name, namespace_id, COALESCE(description, ''), created_at, updated_at FROM repositories WHERE namespace_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type row struct {
		id               int64
		name             string
		ns               int64
		desc             string
		created, updated mysqlTime
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.name, &r.ns, &r.desc, &r.created, &r.updated); err != nil {
			return err
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	repos := map[int64]int64{}
	for _, r := range all {
		ns, ok := m.namespaces[r.ns]
		if !ok {
			continue // namespace skipped (already warned)
		}
		full := r.name
		if !ns.Global {
			full = ns.Name + "/" + r.name
		}
		repo, err := m.dst.EnsureRepository(ctx, ns.ID, full)
		if err != nil {
			return fmt.Errorf("repository %s: %w", full, err)
		}
		if repo.NamespaceID != ns.ID {
			m.warn("repository %s already exists in a different namespace; leaving it alone", full)
			continue
		}
		if r.desc != "" {
			if err := m.dst.SetRepositoryDescription(ctx, repo.ID, r.desc); err != nil {
				return err
			}
		}
		// Keep Portus' timestamps so the UI shows real ages.
		if c := r.created.or(time.Time{}); !c.IsZero() {
			if _, err := m.dst.DB.ExecContext(ctx, `UPDATE repositories SET created_at = MIN(created_at, ?) WHERE id = ?`, c.UTC(), repo.ID); err != nil {
				return err
			}
		}
		if u := r.updated.or(time.Time{}); !u.IsZero() {
			if err := m.dst.TouchRepository(ctx, repo.ID, u); err != nil {
				return err
			}
		}
		repos[r.id] = repo.ID
		m.rep.Repositories++
	}

	trows, err := m.src.QueryContext(ctx, `SELECT t.repository_id, t.name, COALESCE(t.digest, ''), COALESCE(t.size, 0),
		COALESCE(NULLIF(t.username, ''), u.username, ''), t.updated_at, COALESCE(t.marked, 0)
		FROM tags t LEFT JOIN users u ON u.id = t.user_id ORDER BY t.id`)
	if err != nil {
		return err
	}
	defer trows.Close()
	type tagRow struct {
		repo                 int64
		name, digest, pusher string
		size                 int64
		updated              mysqlTime
		marked               bool
	}
	var tags []tagRow
	for trows.Next() {
		var t tagRow
		if err := trows.Scan(&t.repo, &t.name, &t.digest, &t.size, &t.pusher, &t.updated, &t.marked); err != nil {
			return err
		}
		tags = append(tags, t)
	}
	if err := trows.Err(); err != nil {
		return err
	}
	trows.Close()

	marked := 0
	for _, t := range tags {
		repoID, ok := repos[t.repo]
		if !ok {
			continue
		}
		if t.marked {
			marked++
			continue
		}
		if t.pusher == "portus" {
			// Portus attributed catalog-sweep discoveries to its own user.
			t.pusher = ""
		}
		if err := m.dst.UpsertTag(ctx, &store.Tag{
			RepositoryID: repoID, Name: t.name, Digest: t.digest, Size: t.size, PushedBy: t.pusher, PushedAt: t.updated.or(store.Now()),
		}); err != nil {
			return fmt.Errorf("tag %s: %w", t.name, err)
		}
		m.rep.Tags++
	}
	if marked > 0 {
		m.warn("skipped %d tags marked for deletion in Portus", marked)
	}
	return nil
}

func (m *migrator) migrateWebhooks(ctx context.Context) error {
	rows, err := m.src.QueryContext(ctx, `SELECT id, namespace_id, name, COALESCE(url, ''), COALESCE(username, ''), COALESCE(password, ''),
		COALESCE(request_method, 1), COALESCE(content_type, 0), COALESCE(enabled, 0), created_at FROM webhooks WHERE namespace_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type row struct {
		id, ns                int64
		name, url, user, pass string
		method, ctype         int
		enabled               bool
		created               mysqlTime
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.ns, &r.name, &r.url, &r.user, &r.pass, &r.method, &r.ctype, &r.enabled, &r.created); err != nil {
			return err
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	headers := map[int64][]store.WebhookHeader{}
	hrows, err := m.src.QueryContext(ctx, `SELECT webhook_id, COALESCE(name, ''), COALESCE(value, '') FROM webhook_headers WHERE webhook_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return err
	}
	defer hrows.Close()
	for hrows.Next() {
		var id int64
		var h store.WebhookHeader
		if err := hrows.Scan(&id, &h.Name, &h.Value); err != nil {
			return err
		}
		if h.Name != "" {
			headers[id] = append(headers[id], h)
		}
	}
	if err := hrows.Err(); err != nil {
		return err
	}
	hrows.Close()

	for _, r := range all {
		ns, ok := m.namespaces[r.ns]
		if !ok {
			m.warn("webhook %q (id %d) belongs to a skipped namespace; not imported", r.name, r.id)
			continue
		}
		method := "POST"
		switch r.method {
		case 0:
			method = "GET"
		case 1:
		default:
			m.warn("webhook %q has unknown request method %d; using POST", r.name, r.method)
		}
		ctype := "application/json"
		switch r.ctype {
		case 0:
		case 1:
			ctype = "application/x-www-form-urlencoded"
		default:
			m.warn("webhook %q has unknown content type %d; using application/json", r.name, r.ctype)
		}

		existing, err := m.dst.ListWebhooks(ctx, ns.ID)
		if err != nil {
			return err
		}
		var h *store.Webhook
		for _, e := range existing {
			if e.Name == r.name && e.URL == r.url {
				h = e
				break
			}
		}
		if h == nil {
			h = &store.Webhook{NamespaceID: ns.ID, TaggedOnly: false, MaxAttempts: 3, CreatedAt: r.created.or(store.Now())}
		}
		h.Name, h.URL, h.Method, h.ContentType = r.name, r.url, method, ctype
		h.Username, h.Password, h.Enabled = r.user, r.pass, r.enabled
		h.Headers = headers[r.id]
		if err := m.dst.SaveWebhook(ctx, h); err != nil {
			return fmt.Errorf("webhook %q: %w", r.name, err)
		}
		m.webhooks[r.id] = h
		m.rep.Webhooks++
		m.rep.Headers += len(h.Headers)
	}
	return nil
}

func (m *migrator) migrateTokens(ctx context.Context) error {
	rows, err := m.src.QueryContext(ctx, `SELECT user_id, application, token_hash FROM application_tokens ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type row struct {
		user       int64
		name, hash string
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.user, &r.name, &r.hash); err != nil {
			return err
		}
		all = append(all, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()

	for _, r := range all {
		userID, ok := m.users[r.user]
		if !ok {
			m.warn("application token %q belongs to a skipped user (id %d); not imported", r.name, r.user)
			continue
		}
		if !strings.HasPrefix(r.hash, "$2") {
			m.warn("application token %q for %s is not a bcrypt hash; not imported", r.name, m.usernames[r.user])
			continue
		}
		tokens, err := m.dst.ListAppTokens(ctx, userID)
		if err != nil {
			return err
		}
		var found *store.AppToken
		for _, t := range tokens {
			if t.Name == r.name {
				found = t
				break
			}
		}
		if found != nil {
			if _, err := m.dst.DB.ExecContext(ctx, `UPDATE app_tokens SET token_hash = ? WHERE id = ?`, r.hash, found.ID); err != nil {
				return err
			}
		} else if err := m.dst.CreateAppToken(ctx, &store.AppToken{UserID: userID, Name: r.name, TokenHash: r.hash}); err != nil {
			return fmt.Errorf("token %q for %s: %w", r.name, m.usernames[r.user], err)
		}
		m.rep.Tokens++
	}
	return nil
}

func (m *migrator) migrateDeliveries(ctx context.Context) error {
	for portusID, h := range m.webhooks {
		have, err := m.dst.ListDeliveries(ctx, store.DeliveryFilter{WebhookID: h.ID, Limit: 1})
		if err != nil {
			return err
		}
		if len(have) > 0 {
			continue
		}
		rows, err := m.src.QueryContext(ctx, `SELECT COALESCE(status, 0), COALESCE(request_header, ''), COALESCE(request_body, ''),
			COALESCE(response_header, ''), COALESCE(response_body, ''), created_at, updated_at
			FROM webhook_deliveries WHERE webhook_id = ? ORDER BY created_at DESC, id DESC LIMIT ?`, portusID, m.opts.Deliveries)
		if err != nil {
			return err
		}
		var batch []*store.Delivery
		for rows.Next() {
			var status int64
			var reqH, reqB, respH, respB string
			var created, updated mysqlTime
			if err := rows.Scan(&status, &reqH, &reqB, &respH, &respB, &created, &updated); err != nil {
				rows.Close()
				return err
			}
			d := &store.Delivery{
				WebhookID:       h.ID,
				CreatedAt:       created.or(store.Now()),
				RequestURL:      h.URL,
				RequestMethod:   h.Method,
				RequestHeaders:  RubyHashToHeaders(reqH),
				RequestBody:     reqB,
				ResponseHeaders: strings.ReplaceAll(respH, "\r\n", "\n"),
				ResponseBody:    respB,
			}
			if u := updated.or(time.Time{}); !u.IsZero() {
				d.FinishedAt = sql.NullTime{Time: u.UTC(), Valid: true}
			}
			switch {
			case status == 0:
				d.State = store.DeliveryFailed
				d.Error = "no response (Portus status 0)"
			case status >= 200 && status < 300:
				d.State = store.DeliverySuccess
				d.ResponseStatus = sql.NullInt64{Int64: status, Valid: true}
			default:
				d.State = store.DeliveryFailed
				d.ResponseStatus = sql.NullInt64{Int64: status, Valid: true}
				d.Error = fmt.Sprintf("HTTP %d", status)
			}
			batch = append(batch, d)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		// Insert oldest first so ids increase with time.
		for i := len(batch) - 1; i >= 0; i-- {
			if err := m.dst.InsertHistoricalDelivery(ctx, batch[i]); err != nil {
				return err
			}
			m.rep.Deliveries++
		}
	}
	return nil
}

var rubyPair = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"\s*=>\s*"((?:[^"\\]|\\.)*)"`)

// RubyHashToHeaders converts a Ruby Hash#inspect string such as
// {"Content-Type"=>"application/json"} into "Name: value" lines. Anything it
// can't parse is returned unchanged.
func RubyHashToHeaders(s string) string {
	matches := rubyPair.FindAllStringSubmatch(s, -1)
	if len(matches) == 0 {
		return s
	}
	var b strings.Builder
	for _, m := range matches {
		fmt.Fprintf(&b, "%s: %s\n", rubyUnescape(m[1]), rubyUnescape(m[2]))
	}
	return b.String()
}

func rubyUnescape(s string) string {
	return strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(s)
}

// mysqlTime scans DATETIME columns whether or not the DSN uses parseTime.
// Portus (Rails) stores timestamps in UTC.
type mysqlTime struct {
	t     time.Time
	valid bool
}

func (m *mysqlTime) Scan(v any) error {
	switch x := v.(type) {
	case nil:
		m.valid = false
		return nil
	case time.Time:
		m.t, m.valid = x.UTC(), true
		return nil
	case []byte:
		return m.parse(string(x))
	case string:
		return m.parse(x)
	}
	return fmt.Errorf("cannot scan %T into time", v)
}

func (m *mysqlTime) parse(s string) error {
	if s == "" || strings.HasPrefix(s, "0000-00-00") {
		m.valid = false
		return nil
	}
	for _, layout := range []string{"2006-01-02 15:04:05.999999", "2006-01-02 15:04:05", time.RFC3339Nano} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			m.t, m.valid = t.UTC(), true
			return nil
		}
	}
	return fmt.Errorf("cannot parse time %q", s)
}

func (m mysqlTime) or(def time.Time) time.Time {
	if m.valid {
		return m.t
	}
	return def
}
