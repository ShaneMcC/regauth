package store

import (
	"context"
	"database/sql"
	"time"
)

type User struct {
	ID           int64
	Username     string
	Email        string
	DisplayName  string
	PasswordHash string
	Admin        bool
	Enabled      bool
	Bot          bool
	OIDCSubject  sql.NullString
	CreatedAt    time.Time
	LastLoginAt  sql.NullTime
}

func (u *User) Name() string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Username
}

const userCols = `id, username, email, display_name, password_hash, admin, enabled, bot, oidc_subject, created_at, last_login_at`

func scanUser(r interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	err := r.Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.PasswordHash, &u.Admin, &u.Enabled, &u.Bot, &u.OIDCSubject, &u.CreatedAt, &u.LastLoginAt)
	return u, notFound(err)
}

func (s *Store) GetUser(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

// GetUserByName looks a user up case-insensitively (Portus logins were too).
func (s *Store) GetUserByName(ctx context.Context, username string) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE username = ? COLLATE NOCASE`, username))
}

// GetUserByEmail looks a user up by email, case-insensitively. Emails aren't
// unique (users set their own), so more than one match is ErrAmbiguous.
func (s *Store) GetUserByEmail(ctx context.Context, email string) (*User, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+userCols+` FROM users WHERE email = ? COLLATE NOCASE AND email != '' LIMIT 2`, email)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var found []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		found = append(found, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	switch len(found) {
	case 0:
		return nil, ErrNotFound
	case 1:
		return found[0], nil
	}
	return nil, ErrAmbiguous
}

func (s *Store) GetUserByOIDC(ctx context.Context, sub string) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE oidc_subject = ?`, sub))
}

func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY username COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) CreateUser(ctx context.Context, u *User) error {
	if u.CreatedAt.IsZero() {
		u.CreatedAt = Now()
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO users (username, email, display_name, password_hash, admin, enabled, bot, oidc_subject, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.Username, u.Email, u.DisplayName, u.PasswordHash, u.Admin, u.Enabled, u.Bot, u.OIDCSubject, u.CreatedAt)
	if err != nil {
		return err
	}
	u.ID, err = res.LastInsertId()
	return err
}

func (s *Store) UpdateUser(ctx context.Context, u *User) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET username = ?, email = ?, display_name = ?, admin = ?, enabled = ?, bot = ?, oidc_subject = ? WHERE id = ?`,
		u.Username, u.Email, u.DisplayName, u.Admin, u.Enabled, u.Bot, u.OIDCSubject, u.ID)
	return err
}

func (s *Store) SetPassword(ctx context.Context, id int64, hash string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, id)
	return err
}

func (s *Store) TouchLogin(ctx context.Context, id int64) {
	_, _ = s.DB.ExecContext(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, Now(), id)
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)
	return err
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// App tokens.

type AppToken struct {
	ID         int64
	UserID     int64
	Name       string
	TokenHash  string
	CreatedAt  time.Time
	LastUsedAt sql.NullTime
}

func (s *Store) ListAppTokens(ctx context.Context, userID int64) ([]*AppToken, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id, user_id, name, token_hash, created_at, last_used_at FROM app_tokens WHERE user_id = ? ORDER BY name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AppToken
	for rows.Next() {
		t := &AppToken{}
		if err := rows.Scan(&t.ID, &t.UserID, &t.Name, &t.TokenHash, &t.CreatedAt, &t.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) CreateAppToken(ctx context.Context, t *AppToken) error {
	if t.CreatedAt.IsZero() {
		t.CreatedAt = Now()
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO app_tokens (user_id, name, token_hash, created_at) VALUES (?, ?, ?, ?)`, t.UserID, t.Name, t.TokenHash, t.CreatedAt)
	if err != nil {
		return err
	}
	t.ID, err = res.LastInsertId()
	return err
}

func (s *Store) DeleteAppToken(ctx context.Context, userID, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM app_tokens WHERE id = ? AND user_id = ?`, id, userID)
	return err
}

func (s *Store) TouchAppToken(ctx context.Context, id int64) {
	_, _ = s.DB.ExecContext(ctx, `UPDATE app_tokens SET last_used_at = ? WHERE id = ?`, Now(), id)
}

// Sessions.

func (s *Store) CreateSession(ctx context.Context, tokenHash string, userID int64, expires time.Time) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`, tokenHash, userID, Now(), expires.UTC())
	return err
}

func (s *Store) SessionUser(ctx context.Context, tokenHash string) (*User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+prefixed("u.", userCols)+` FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?`, tokenHash, Now()))
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash)
	return err
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

func (s *Store) PurgeExpiredSessions(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, Now())
	return err
}
