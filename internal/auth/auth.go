// Package auth handles credentials, access policy and registry token issuing.
package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"github.com/ShaneMcC/regauth/internal/store"
)

var ErrInvalidCredentials = errors.New("invalid credentials")

const bcryptCost = 12

var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("not-a-real-password"), bcryptCost)

func HashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcryptCost)
	return string(b), err
}

func checkHash(hash, secret string) bool {
	if hash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(secret)) == nil
}

// NewAppToken returns a new random application token. Its bcrypt hash is what
// gets stored (Portus stored them the same way, so migrated tokens still work).
func NewAppToken() (plain, hash string, err error) {
	b := make([]byte, 24)
	if _, err = rand.Read(b); err != nil {
		return
	}
	plain = "ra_" + base64.RawURLEncoding.EncodeToString(b)
	h, err := bcrypt.GenerateFromPassword([]byte(plain), bcryptCost)
	return plain, string(h), err
}

// Authenticator verifies username/secret pairs where the secret is either the
// user's password or one of their application tokens.
type Authenticator struct {
	Store *store.Store
}

// Check returns the user if the credentials are valid. Usernames are
// case-insensitive. Disabled users are rejected.
func (a *Authenticator) Check(ctx context.Context, username, secret string) (*store.User, error) {
	if username == "" || secret == "" {
		return nil, ErrInvalidCredentials
	}
	u, err := a.Store.GetUserByName(ctx, strings.TrimSpace(username))
	if errors.Is(err, store.ErrNotFound) {
		// Burn comparable time so usernames can't be enumerated by timing.
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(secret))
		return nil, ErrInvalidCredentials
	} else if err != nil {
		return nil, err
	}
	if !u.Enabled {
		return nil, ErrInvalidCredentials
	}
	// Tokens first: they're what automation uses, and Portus checked them first.
	tokens, err := a.Store.ListAppTokens(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	for _, t := range tokens {
		if checkHash(t.TokenHash, secret) {
			a.Store.TouchAppToken(ctx, t.ID)
			return u, nil
		}
	}
	if checkHash(u.PasswordHash, secret) {
		return u, nil
	}
	return nil, ErrInvalidCredentials
}

// CheckPassword verifies only the password (used for web login, where app
// tokens are not accepted).
func (a *Authenticator) CheckPassword(ctx context.Context, username, password string) (*store.User, error) {
	u, err := a.Store.GetUserByName(ctx, strings.TrimSpace(username))
	if err != nil || !u.Enabled || !checkHash(u.PasswordHash, password) {
		return nil, ErrInvalidCredentials
	}
	return u, nil
}
