package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShaneMcC/regauth/internal/auth"
	"github.com/ShaneMcC/regauth/internal/config"
	"github.com/ShaneMcC/regauth/internal/store"
)

// An unreachable identity provider must not stop regauth starting (it is the
// registry's auth server), and password login must keep working.
func TestStartsWithUnreachableOIDCProvider(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := &config.Config{BaseURL: "http://reg.test", RegistryHost: "reg.test",
		OIDC: config.OIDCConfig{Issuer: "http://127.0.0.1:1/app/", ClientID: "x", Name: "authentik"}}
	s := &Server{Cfg: cfg, Store: st, Auth: &auth.Authenticator{Store: st}, Policy: &auth.Policy{Store: st}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := s.Init(ctx); err != nil {
		t.Fatalf("Init failed with unreachable OIDC provider: %v", err)
	}

	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/login", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "authentik") {
		t.Fatalf("login page: %d", w.Code)
	}
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/auth/oidc", nil))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "unavailable") {
		t.Fatalf("SSO start with provider down: %d", w.Code)
	}
}

func TestOIDCLinking(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	s := &Server{Store: f.st}
	cfg := config.OIDCConfig{LinkByEmail: true, RequireVerifiedEmail: true}
	claims := func(username, email string, verified bool) map[string]any {
		return map[string]any{"preferred_username": username, "email": email, "email_verified": verified}
	}

	// A matching username alone links nothing.
	if u, err := s.oidcUser(ctx, cfg, "sub-1", claims("Admin", "someone@example.com", true)); err == nil {
		t.Fatalf("linked by username to %s", u.Username)
	}
	// An unverified email doesn't link unless verification isn't required.
	if _, err := s.oidcUser(ctx, cfg, "sub-1", claims("x", "alice@example.com", false)); err == nil {
		t.Fatal("linked by unverified email")
	}
	lax := cfg
	lax.RequireVerifiedEmail = false
	u, err := s.oidcUser(ctx, lax, "sub-1", claims("x", "ALICE@example.com", false))
	if err != nil || u.ID != f.userID {
		t.Fatalf("link by email: %v %v", u, err)
	}
	// Once linked, the subject logs in directly, and the account can't be
	// claimed by another subject with the same email.
	if u, err := s.oidcUser(ctx, cfg, "sub-1", claims("", "", false)); err != nil || u.ID != f.userID {
		t.Fatalf("linked login: %v %v", u, err)
	}
	if _, err := s.oidcUser(ctx, cfg, "sub-2", claims("x", "alice@example.com", true)); err == nil {
		t.Fatal("second subject linked to an already-linked account")
	}
	// Two accounts sharing an email: refuse rather than guess.
	must(t, f.st.CreateUser(ctx, &store.User{Username: "bob", Email: "shared@example.com", Enabled: true}))
	must(t, f.st.CreateUser(ctx, &store.User{Username: "carol", Email: "shared@example.com", Enabled: true}))
	if u, err := s.oidcUser(ctx, cfg, "sub-3", claims("bob", "shared@example.com", true)); err == nil {
		t.Fatalf("ambiguous email linked to %s", u.Username)
	}
}
