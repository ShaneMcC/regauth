package store

import (
	"context"
	"strings"
	"time"
)

type Role string

const (
	RoleNone        Role = ""
	RoleViewer      Role = "viewer"
	RoleContributor Role = "contributor"
	RoleOwner       Role = "owner"
)

func ValidRole(r string) bool {
	switch Role(r) {
	case RoleViewer, RoleContributor, RoleOwner:
		return true
	}
	return false
}

type Team struct {
	ID          int64
	Name        string
	Description string
	CreatedAt   time.Time
	// Populated by list queries.
	MemberCount    int
	NamespaceCount int
}

type TeamMember struct {
	User *User
	Role Role
}

func (s *Store) GetTeam(ctx context.Context, id int64) (*Team, error) {
	t := &Team{}
	err := s.DB.QueryRowContext(ctx, `SELECT id, name, description, created_at FROM teams WHERE id = ?`, id).Scan(&t.ID, &t.Name, &t.Description, &t.CreatedAt)
	return t, notFound(err)
}

func (s *Store) GetTeamByName(ctx context.Context, name string) (*Team, error) {
	t := &Team{}
	err := s.DB.QueryRowContext(ctx, `SELECT id, name, description, created_at FROM teams WHERE name = ? COLLATE NOCASE`, name).Scan(&t.ID, &t.Name, &t.Description, &t.CreatedAt)
	return t, notFound(err)
}

// ListTeams lists all teams, or only those userID belongs to if userID > 0.
func (s *Store) ListTeams(ctx context.Context, userID int64) ([]*Team, error) {
	q := `SELECT t.id, t.name, t.description, t.created_at,
		(SELECT COUNT(*) FROM team_members m WHERE m.team_id = t.id),
		(SELECT COUNT(*) FROM namespaces n WHERE n.team_id = t.id)
		FROM teams t`
	args := []any{}
	if userID > 0 {
		q += ` WHERE t.id IN (SELECT team_id FROM team_members WHERE user_id = ?)`
		args = append(args, userID)
	}
	q += ` ORDER BY t.name COLLATE NOCASE`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Team
	for rows.Next() {
		t := &Team{}
		if err := rows.Scan(&t.ID, &t.Name, &t.Description, &t.CreatedAt, &t.MemberCount, &t.NamespaceCount); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) CreateTeam(ctx context.Context, t *Team) error {
	if t.CreatedAt.IsZero() {
		t.CreatedAt = Now()
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO teams (name, description, created_at) VALUES (?, ?, ?)`, t.Name, t.Description, t.CreatedAt)
	if err != nil {
		return err
	}
	t.ID, err = res.LastInsertId()
	return err
}

func (s *Store) UpdateTeam(ctx context.Context, t *Team) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE teams SET name = ?, description = ? WHERE id = ?`, t.Name, t.Description, t.ID)
	return err
}

func (s *Store) DeleteTeam(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM teams WHERE id = ?`, id)
	return err
}

func (s *Store) TeamMembers(ctx context.Context, teamID int64) ([]TeamMember, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+prefixed("u.", userCols)+`, m.role FROM team_members m JOIN users u ON u.id = m.user_id WHERE m.team_id = ? ORDER BY u.username COLLATE NOCASE`, teamID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TeamMember
	for rows.Next() {
		u := &User{}
		var role string
		if err := rows.Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.PasswordHash, &u.Admin, &u.Enabled, &u.Bot, &u.OIDCSubject, &u.CreatedAt, &u.LastLoginAt, &role); err != nil {
			return nil, err
		}
		out = append(out, TeamMember{User: u, Role: Role(role)})
	}
	return out, rows.Err()
}

// TeamRole returns the user's role in the team, or RoleNone. Disabled users
// have no role.
func (s *Store) TeamRole(ctx context.Context, teamID, userID int64) (Role, error) {
	var role string
	err := s.DB.QueryRowContext(ctx, `SELECT m.role FROM team_members m JOIN users u ON u.id = m.user_id WHERE m.team_id = ? AND m.user_id = ? AND u.enabled = 1`, teamID, userID).Scan(&role)
	if err = notFound(err); err == ErrNotFound {
		return RoleNone, nil
	}
	return Role(role), err
}

func (s *Store) SetTeamMember(ctx context.Context, teamID, userID int64, role Role) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO team_members (team_id, user_id, role) VALUES (?, ?, ?) ON CONFLICT (team_id, user_id) DO UPDATE SET role = excluded.role`, teamID, userID, string(role))
	return err
}

func (s *Store) RemoveTeamMember(ctx context.Context, teamID, userID int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM team_members WHERE team_id = ? AND user_id = ?`, teamID, userID)
	return err
}

func prefixed(p, cols string) string {
	parts := strings.Split(cols, ", ")
	for i := range parts {
		parts[i] = p + parts[i]
	}
	return strings.Join(parts, ", ")
}
