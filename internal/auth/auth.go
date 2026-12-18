// Package auth handles credentials, access policy and registry token issuing.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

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
	// Limiter, if set, rate limits and locks out clients by IP.
	Limiter *Limiter
	// CacheTTL is how long a successful check is remembered, so clients that
	// send credentials with every token request (docker does) don't pay for a
	// bcrypt comparison each time. Zero disables the cache.
	CacheTTL time.Duration

	mu    sync.Mutex
	cache map[[32]byte]cachedAuth
}

type cachedAuth struct {
	userID  int64
	hash    string // the stored hash the secret matched
	expires time.Time
}

// RateLimitedError is returned when a client is locked out or rate limited.
type RateLimitedError struct {
	RetryAfter time.Duration
}

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("too many authentication attempts; retry in %s", e.RetryAfter.Round(time.Second))
}

// Check returns the user if the credentials are valid, without rate limiting.
func (a *Authenticator) Check(ctx context.Context, username, secret string) (*store.User, error) {
	return a.CheckFrom(ctx, netip.Addr{}, username, secret)
}

// CheckFrom returns the user if the credentials are valid. Usernames are
// case-insensitive. Disabled users are rejected. Attempts are rate limited and
// failures counted against ip.
func (a *Authenticator) CheckFrom(ctx context.Context, ip netip.Addr, username, secret string) (*store.User, error) {
	username = strings.TrimSpace(username)
	if username == "" || secret == "" {
		return nil, ErrInvalidCredentials
	}
	if ok, wait := a.Limiter.Allow(ip); !ok {
		return nil, &RateLimitedError{RetryAfter: wait}
	}
	key := sha256.Sum256([]byte(strings.ToLower(username) + "\x00" + secret))
	if u := a.cached(ctx, key); u != nil {
		return u, nil
	}
	u, hash, err := a.check(ctx, username, secret)
	if errors.Is(err, ErrInvalidCredentials) {
		a.Limiter.Fail(ip, username)
		return nil, err
	} else if err != nil {
		return nil, err
	}
	a.Limiter.Succeed(ip)
	a.remember(key, u.ID, hash)
	return u, nil
}

func (a *Authenticator) check(ctx context.Context, username, secret string) (*store.User, string, error) {
	u, err := a.Store.GetUserByName(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		// Burn comparable time so usernames can't be enumerated by timing.
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(secret))
		return nil, "", ErrInvalidCredentials
	} else if err != nil {
		return nil, "", err
	}
	if !u.Enabled {
		return nil, "", ErrInvalidCredentials
	}
	// Tokens first: they're what automation uses, and Portus checked them first.
	tokens, err := a.Store.ListAppTokens(ctx, u.ID)
	if err != nil {
		return nil, "", err
	}
	for _, t := range tokens {
		if checkHash(t.TokenHash, secret) {
			a.Store.TouchAppToken(ctx, t.ID)
			return u, t.TokenHash, nil
		}
	}
	if checkHash(u.PasswordHash, secret) {
		return u, u.PasswordHash, nil
	}
	return nil, "", ErrInvalidCredentials
}

// cached returns the user for a remembered successful check, provided the
// user is still enabled and the matched password/token hash is still current
// (so password changes and token revocations take effect immediately).
func (a *Authenticator) cached(ctx context.Context, key [32]byte) *store.User {
	if a.CacheTTL <= 0 {
		return nil
	}
	a.mu.Lock()
	e, ok := a.cache[key]
	if ok && time.Now().After(e.expires) {
		delete(a.cache, key)
		ok = false
	}
	a.mu.Unlock()
	if !ok {
		return nil
	}
	u, err := a.Store.GetUser(ctx, e.userID)
	if err != nil || !u.Enabled {
		return nil
	}
	if u.PasswordHash == e.hash {
		return u
	}
	tokens, err := a.Store.ListAppTokens(ctx, u.ID)
	if err != nil {
		return nil
	}
	for _, t := range tokens {
		if t.TokenHash == e.hash {
			return u
		}
	}
	return nil
}

func (a *Authenticator) remember(key [32]byte, userID int64, hash string) {
	if a.CacheTTL <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cache == nil || len(a.cache) > 10000 {
		a.cache = map[[32]byte]cachedAuth{}
	}
	a.cache[key] = cachedAuth{userID: userID, hash: hash, expires: time.Now().Add(a.CacheTTL)}
}

// CheckPassword verifies only the password (used for web login, where app
// tokens are not accepted), with the same rate limiting as CheckFrom.
func (a *Authenticator) CheckPassword(ctx context.Context, ip netip.Addr, username, password string) (*store.User, error) {
	if ok, wait := a.Limiter.Allow(ip); !ok {
		return nil, &RateLimitedError{RetryAfter: wait}
	}
	u, err := a.Store.GetUserByName(ctx, strings.TrimSpace(username))
	if err != nil {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
	}
	if err != nil || !u.Enabled || !checkHash(u.PasswordHash, password) {
		a.Limiter.Fail(ip, username)
		return nil, ErrInvalidCredentials
	}
	a.Limiter.Succeed(ip)
	return u, nil
}
