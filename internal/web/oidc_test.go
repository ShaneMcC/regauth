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
