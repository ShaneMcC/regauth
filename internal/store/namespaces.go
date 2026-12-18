package store

import (
	"context"
	"database/sql"
	"regexp"
	"strings"
	"time"
)

type Visibility string

const (
	VisibilityPrivate   Visibility = "private"
	VisibilityProtected Visibility = "protected"
	VisibilityPublic    Visibility = "public"
)

// pathComponent is one "/"-separated component of a repository name, as the
// distribution reference grammar defines it.
const pathComponent = `[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*`

var (
	namespaceNameRE = regexp.MustCompile(`^` + pathComponent + `$`)
	repoNameRE      = regexp.MustCompile(`^` + pathComponent + `(?:/` + pathComponent + `)*$`)
)

// ValidNamespaceName reports whether s can be a namespace (a single path
// component).
func ValidNamespaceName(s string) bool {
	return len(s) <= 255 && namespaceNameRE.MatchString(s)
}

// ValidRepoName reports whether s is a repository name the registry would
// accept.
func ValidRepoName(s string) bool {
	return len(s) <= 255 && repoNameRE.MatchString(s)
}

func ValidVisibility(v string) bool {
	switch Visibility(v) {
	case VisibilityPrivate, VisibilityProtected, VisibilityPublic:
		return true
	}
	return false
}

type Namespace struct {
	ID          int64
	Name        string
	TeamID      int64
	TeamName    string
	Visibility  Visibility
	Global      bool
	Description string
	CreatedAt   time.Time
	Unlisted    bool
	RepoCount   int
}

// DisplayName is how the namespace is shown in the UI.
func (n *Namespace) DisplayName() string {
	if n.Global {
		return "(global)"
	}
	return n.Name
}

// Slug is the namespace's URL path segment.
func (n *Namespace) Slug() string {
	if n.Global {
		return "_"
	}
	return n.Name
}

const nsSelect = `SELECT n.id, n.name, n.team_id, t.name, n.visibility, n.global, n.description, n.created_at, n.unlisted,
	(SELECT COUNT(*) FROM repositories r WHERE r.namespace_id = n.id)
	FROM namespaces n JOIN teams t ON t.id = n.team_id`

func scanNamespace(r interface{ Scan(...any) error }) (*Namespace, error) {
	n := &Namespace{}
	var vis string
	err := r.Scan(&n.ID, &n.Name, &n.TeamID, &n.TeamName, &vis, &n.Global, &n.Description, &n.CreatedAt, &n.Unlisted, &n.RepoCount)
	n.Visibility = Visibility(vis)
	return n, notFound(err)
}

func (s *Store) GetNamespace(ctx context.Context, id int64) (*Namespace, error) {
	return scanNamespace(s.DB.QueryRowContext(ctx, nsSelect+` WHERE n.id = ?`, id))
}

func (s *Store) GetNamespaceByName(ctx context.Context, name string) (*Namespace, error) {
	return scanNamespace(s.DB.QueryRowContext(ctx, nsSelect+` WHERE n.name = ? COLLATE NOCASE AND n.global = 0`, name))
}

func (s *Store) GetGlobalNamespace(ctx context.Context) (*Namespace, error) {
	return scanNamespace(s.DB.QueryRowContext(ctx, nsSelect+` WHERE n.global = 1`))
}

// NamespaceForRepo resolves the namespace a repository path belongs to: the
// first path component, or the global namespace for single-component names.
func (s *Store) NamespaceForRepo(ctx context.Context, repo string) (*Namespace, error) {
	if i := strings.IndexByte(repo, '/'); i > 0 {
		return s.GetNamespaceByName(ctx, repo[:i])
	}
	return s.GetGlobalNamespace(ctx)
}

type NamespaceFilter struct {
	// User is the viewer; nil means anonymous.
	User *User
	// TeamID restricts to a single team's namespaces.
	TeamID int64
}

// ListNamespaces lists namespaces the given user can pull from (mirroring the
// pull policy in package auth).
func (s *Store) ListNamespaces(ctx context.Context, f NamespaceFilter) ([]*Namespace, error) {
	q := nsSelect + ` WHERE 1=1`
	var args []any
	switch {
	case f.User == nil:
		q += ` AND n.visibility = 'public'`
	case f.User.Admin:
	default:
		q += ` AND (n.visibility IN ('public', 'protected') OR n.team_id IN (SELECT team_id FROM team_members WHERE user_id = ?))`
		args = append(args, f.User.ID)
	}
	if f.TeamID > 0 {
		q += ` AND n.team_id = ?`
		args = append(args, f.TeamID)
	}
	q += ` ORDER BY n.global DESC, n.name COLLATE NOCASE`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Namespace
	for rows.Next() {
		n, err := scanNamespace(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) CreateNamespace(ctx context.Context, n *Namespace) error {
	if n.CreatedAt.IsZero() {
		n.CreatedAt = Now()
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO namespaces (name, team_id, visibility, global, description, created_at, unlisted) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		n.Name, n.TeamID, string(n.Visibility), n.Global, n.Description, n.CreatedAt, n.Unlisted)
	if err != nil {
		return err
	}
	n.ID, err = res.LastInsertId()
	return err
}

func (s *Store) UpdateNamespace(ctx context.Context, n *Namespace) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE namespaces SET team_id = ?, visibility = ?, description = ?, unlisted = ? WHERE id = ?`, n.TeamID, string(n.Visibility), n.Description, n.Unlisted, n.ID)
	return err
}

func (s *Store) DeleteNamespace(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM namespaces WHERE id = ?`, id)
	return err
}

// Repositories and tags.

type Repository struct {
	ID          int64
	NamespaceID int64
	Name        string
	Description string
	CreatedAt   time.Time
	// UpdatedAt is the most recent tag push, falling back to the repository's
	// own timestamp when it has no tags.
	UpdatedAt time.Time
	Unlisted  bool
	TagCount  int
}

// ShortName is the repository name without its namespace prefix.
func (r *Repository) ShortName() string {
	if i := strings.IndexByte(r.Name, '/'); i > 0 {
		return r.Name[i+1:]
	}
	return r.Name
}

const repoUpdated = `COALESCE((SELECT MAX(t.pushed_at) FROM tags t WHERE t.repository_id = r.id), r.updated_at)`

const repoSelect = `SELECT r.id, r.namespace_id, r.name, r.description, r.created_at, ` + repoUpdated + `, r.unlisted,
	(SELECT COUNT(*) FROM tags t WHERE t.repository_id = r.id) FROM repositories r`

func scanRepo(r interface{ Scan(...any) error }) (*Repository, error) {
	x := &Repository{}
	var updated string
	err := r.Scan(&x.ID, &x.NamespaceID, &x.Name, &x.Description, &x.CreatedAt, &updated, &x.Unlisted, &x.TagCount)
	x.UpdatedAt = parseTime(updated)
	return x, notFound(err)
}

func (s *Store) GetRepository(ctx context.Context, name string) (*Repository, error) {
	return scanRepo(s.DB.QueryRowContext(ctx, repoSelect+` WHERE r.name = ?`, name))
}

func (s *Store) ListRepositories(ctx context.Context, namespaceID int64) ([]*Repository, error) {
	return s.queryRepos(ctx, repoSelect+` WHERE r.namespace_id = ? ORDER BY r.name`, namespaceID)
}

func (s *Store) AllRepositories(ctx context.Context) ([]*Repository, error) {
	return s.queryRepos(ctx, repoSelect+` ORDER BY r.name`)
}

// RecentRepositories lists the most recently updated repositories across the
// given namespaces.
func (s *Store) RecentRepositories(ctx context.Context, namespaceIDs []int64, limit int) ([]*Repository, error) {
	if len(namespaceIDs) == 0 {
		return nil, nil
	}
	ph := strings.Repeat("?,", len(namespaceIDs))
	args := make([]any, 0, len(namespaceIDs)+1)
	for _, id := range namespaceIDs {
		args = append(args, id)
	}
	args = append(args, limit)
	return s.queryRepos(ctx, repoSelect+` WHERE r.namespace_id IN (`+ph[:len(ph)-1]+`) ORDER BY `+repoUpdated+` DESC LIMIT ?`, args...)
}

func (s *Store) queryRepos(ctx context.Context, q string, args ...any) ([]*Repository, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Repository
	for rows.Next() {
		r, err := scanRepo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// EnsureRepository returns the repository, creating it if needed.
func (s *Store) EnsureRepository(ctx context.Context, namespaceID int64, name string) (*Repository, error) {
	now := Now()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO repositories (namespace_id, name, created_at, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT (name) DO NOTHING`, namespaceID, name, now, now)
	if err != nil {
		return nil, err
	}
	return s.GetRepository(ctx, name)
}

func (s *Store) TouchRepository(ctx context.Context, id int64, at time.Time) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE repositories SET updated_at = MAX(updated_at, ?) WHERE id = ?`, at.UTC(), id)
	return err
}

func (s *Store) SetRepositoryDescription(ctx context.Context, id int64, desc string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE repositories SET description = ? WHERE id = ?`, desc, id)
	return err
}

func (s *Store) SetRepositoryUnlisted(ctx context.Context, id int64, unlisted bool) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE repositories SET unlisted = ? WHERE id = ?`, unlisted, id)
	return err
}

func (s *Store) DeleteRepository(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM repositories WHERE id = ?`, id)
	return err
}

type Tag struct {
	ID           int64
	RepositoryID int64
	Name         string
	Digest       string
	MediaType    string
	Size         int64
	PushedBy     string
	PushedAt     time.Time
}

func (s *Store) ListTags(ctx context.Context, repoID int64) ([]*Tag, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, repository_id, name, digest, media_type, size, pushed_by, pushed_at FROM tags WHERE repository_id = ? ORDER BY pushed_at DESC, name`, repoID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Tag
	for rows.Next() {
		t := &Tag{}
		if err := rows.Scan(&t.ID, &t.RepositoryID, &t.Name, &t.Digest, &t.MediaType, &t.Size, &t.PushedBy, &t.PushedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// UpsertTag records a tag pointing at a digest. If the tag already points at
// the same digest, only blank fields are filled in, so that a catalog sync
// doesn't clobber push attribution.
func (s *Store) UpsertTag(ctx context.Context, t *Tag) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO tags (repository_id, name, digest, media_type, size, pushed_by, pushed_at) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (repository_id, name) DO UPDATE SET
			pushed_by  = CASE WHEN tags.digest = excluded.digest AND tags.pushed_by != '' THEN tags.pushed_by ELSE excluded.pushed_by END,
			pushed_at  = CASE WHEN tags.digest = excluded.digest THEN tags.pushed_at ELSE excluded.pushed_at END,
			media_type = CASE WHEN excluded.media_type != '' THEN excluded.media_type ELSE tags.media_type END,
			size       = CASE WHEN excluded.size != 0 THEN excluded.size ELSE tags.size END,
			digest     = excluded.digest`,
		t.RepositoryID, t.Name, t.Digest, t.MediaType, t.Size, t.PushedBy, t.PushedAt.UTC())
	return err
}

func (s *Store) DeleteTag(ctx context.Context, repoID int64, name string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM tags WHERE repository_id = ? AND name = ?`, repoID, name)
	return err
}

func (s *Store) DeleteTagsByDigest(ctx context.Context, repoID int64, digest string) (int64, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM tags WHERE repository_id = ? AND digest = ?`, repoID, digest)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Stats for the dashboard.
type Stats struct {
	Users, Teams, Namespaces, Repositories, Tags int
	PendingDeliveries, FailedDeliveries24h       int
	LastEvent                                    sql.NullTime
}

func (s *Store) GetStats(ctx context.Context) (*Stats, error) {
	st := &Stats{}
	err := s.DB.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM teams), (SELECT COUNT(*) FROM namespaces),
		(SELECT COUNT(*) FROM repositories), (SELECT COUNT(*) FROM tags),
		(SELECT COUNT(*) FROM webhook_deliveries WHERE state IN ('pending', 'sending')),
		(SELECT COUNT(*) FROM webhook_deliveries WHERE state = 'failed' AND created_at > ?)`, Now().Add(-24*time.Hour)).
		Scan(&st.Users, &st.Teams, &st.Namespaces, &st.Repositories, &st.Tags, &st.PendingDeliveries, &st.FailedDeliveries24h)
	if err != nil {
		return nil, err
	}
	var last sql.NullString
	_ = s.DB.QueryRowContext(ctx, `SELECT MAX(received_at) FROM registry_events`).Scan(&last)
	if t := parseTime(last.String); !t.IsZero() {
		st.LastEvent = sql.NullTime{Time: t, Valid: true}
	}
	return st, nil
}

// parseTime parses a timestamp returned by an aggregate (which SQLite hands
// back as text rather than a typed column).
func parseTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}
