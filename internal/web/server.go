// Package web serves the regauth UI and wires the registry-facing endpoints.
package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ShaneMcC/regauth/internal/auth"
	"github.com/ShaneMcC/regauth/internal/config"
	"github.com/ShaneMcC/regauth/internal/hooks"
	"github.com/ShaneMcC/regauth/internal/registry"
	"github.com/ShaneMcC/regauth/internal/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

const (
	sessionCookie = "regauth_session"
	flashCookie   = "regauth_flash"
	sessionTTL    = 30 * 24 * time.Hour
)

type Server struct {
	Cfg        *config.Config
	Store      *store.Store
	Auth       *auth.Authenticator
	Policy     *auth.Policy
	Tokens     *auth.TokenHandler
	Events     *hooks.Processor
	Dispatcher *hooks.Dispatcher
	Registry   *registry.Client
	Syncer     *registry.Syncer
	Version    string

	oidcMu      sync.Mutex
	oidc        *oidcProvider
	oidcLastTry time.Time
	pages       map[string]*template.Template
}

func (s *Server) Init(ctx context.Context) error {
	if err := s.parseTemplates(); err != nil {
		return err
	}
	if s.Cfg.OIDC.Enabled() {
		// Not fatal: an unreachable identity provider mustn't stop docker
		// logins. Discovery is retried when someone next tries to use SSO.
		if _, err := s.oidcProvider(ctx); err != nil {
			slog.Warn("OIDC provider unavailable; will retry on demand", "issuer", s.Cfg.OIDC.Issuer, "err", err)
		}
	}
	return nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Registry-facing.
	mux.Handle("/v2/token", s.Tokens)
	mux.Handle("POST /v2/webhooks/events", s.Events)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Store.DB.PingContext(r.Context()); err != nil {
			http.Error(w, "db: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	mux.Handle("GET /static/", staticHandler())
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, staticFiles, "favicon.svg")
	})

	// UI.
	mux.HandleFunc("GET /{$}", s.requireRegistry(s.handleHome))
	mux.HandleFunc("GET /search.json", s.handleSearchIndex)
	mux.HandleFunc("GET /login", s.handleLoginForm)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("POST /theme", s.handleTheme)
	mux.HandleFunc("GET /auth/oidc", s.handleOIDCStart)
	mux.HandleFunc("GET /auth/oidc/callback", s.handleOIDCCallback)
	mux.HandleFunc("POST /auth/oidc/unlink", s.requireUser(s.handleOIDCUnlink))

	mux.HandleFunc("GET /n/{ns}", s.requireRegistry(s.handleNamespace))
	mux.HandleFunc("POST /n/{ns}/settings", s.requireUser(s.handleNamespaceSettings))
	mux.HandleFunc("POST /n/{ns}/delete", s.requireAdmin(s.handleNamespaceDelete))
	mux.HandleFunc("GET /n/{ns}/webhooks", s.requireUser(s.handleWebhooks))
	mux.HandleFunc("GET /n/{ns}/webhooks/new", s.requireUser(s.handleWebhookForm))
	mux.HandleFunc("POST /n/{ns}/webhooks", s.requireUser(s.handleWebhookSave))
	mux.HandleFunc("GET /n/{ns}/deliveries", s.requireUser(s.handleDeliveries))
	mux.HandleFunc("GET /namespaces/new", s.requireUser(s.handleNamespaceForm))
	mux.HandleFunc("POST /namespaces", s.requireUser(s.handleNamespaceCreate))

	mux.HandleFunc("GET /r/{repo...}", s.requireRegistry(s.handleRepository))
	mux.HandleFunc("POST /repo/description", s.requireUser(s.handleRepoDescription))
	mux.HandleFunc("POST /repo/delete-tag", s.requireUser(s.requireRegistry(s.handleDeleteTag)))
	mux.HandleFunc("POST /repo/unlisted", s.requireUser(s.handleRepoUnlisted))

	mux.HandleFunc("GET /webhooks/{id}", s.requireUser(s.handleWebhookForm))
	mux.HandleFunc("POST /webhooks/{id}", s.requireUser(s.handleWebhookSave))
	mux.HandleFunc("POST /webhooks/{id}/delete", s.requireUser(s.handleWebhookDelete))
	mux.HandleFunc("POST /webhooks/{id}/test", s.requireUser(s.handleWebhookTest))
	mux.HandleFunc("GET /deliveries", s.requireAdmin(s.handleDeliveries))
	mux.HandleFunc("GET /deliveries/{id}", s.requireUser(s.handleDelivery))
	mux.HandleFunc("POST /deliveries/{id}/redeliver", s.requireUser(s.handleRedeliver))

	mux.HandleFunc("GET /teams", s.requireUser(s.handleTeams))
	mux.HandleFunc("POST /teams", s.requireAdmin(s.handleTeamCreate))
	mux.HandleFunc("GET /teams/{id}", s.requireUser(s.handleTeam))
	mux.HandleFunc("POST /teams/{id}", s.requireUser(s.handleTeamUpdate))
	mux.HandleFunc("POST /teams/{id}/delete", s.requireAdmin(s.handleTeamDelete))
	mux.HandleFunc("POST /teams/{id}/members", s.requireUser(s.handleTeamMember))

	mux.HandleFunc("GET /profile", s.requireUser(s.handleProfile))
	mux.HandleFunc("POST /profile", s.requireUser(s.handleProfileUpdate))
	mux.HandleFunc("POST /profile/password", s.requireUser(s.handlePasswordChange))
	mux.HandleFunc("POST /tokens", s.requireUser(s.handleTokenCreate))
	mux.HandleFunc("POST /tokens/{id}/delete", s.requireUser(s.handleTokenDelete))

	mux.HandleFunc("GET /admin", s.requireAdmin(s.handleAdmin))
	mux.HandleFunc("POST /admin/sync", s.requireAdmin(s.handleSyncNow))
	mux.HandleFunc("POST /admin/unlock", s.requireAdmin(s.handleUnlock))
	mux.HandleFunc("GET /admin/events", s.requireAdmin(s.handleEvents))
	mux.HandleFunc("GET /admin/users", s.requireAdmin(s.handleUsers))
	mux.HandleFunc("POST /admin/users", s.requireAdmin(s.handleUserCreate))
	mux.HandleFunc("GET /admin/users/{id}", s.requireAdmin(s.handleUser))
	mux.HandleFunc("POST /admin/users/{id}", s.requireAdmin(s.handleUserUpdate))
	mux.HandleFunc("POST /admin/users/{id}/delete", s.requireAdmin(s.handleUserDelete))

	var h http.Handler = mux
	h = s.withUser(h)
	// Rejects cross-origin state-changing browser requests (CSRF). Requests
	// without browser fetch metadata (docker, the registry) pass through.
	h = http.NewCrossOriginProtection().Handler(h)
	h = securityHeaders(h)
	return h
}

// oidcProvider returns the OIDC provider, running discovery if it hasn't
// succeeded yet (at most every 10 seconds).
func (s *Server) oidcProvider(ctx context.Context) (*oidcProvider, error) {
	s.oidcMu.Lock()
	defer s.oidcMu.Unlock()
	if s.oidc != nil {
		return s.oidc, nil
	}
	if time.Since(s.oidcLastTry) < 10*time.Second {
		return nil, errors.New("identity provider unavailable")
	}
	s.oidcLastTry = time.Now()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := newOIDC(ctx, s.Cfg)
	if err != nil {
		return nil, err
	}
	s.oidc = p
	return p, nil
}

// staticFiles is the embedded static directory, and staticVersion a hash of
// its contents. Embedded files have no modtime, so FileServer can't send
// validators and browsers would refetch CSS and fonts on every page (and
// visibly swap fonts). Pages link to /static/<version>/... instead, which
// can be cached forever since any change to the files changes the URL.
var (
	staticFiles, _ = fs.Sub(staticFS, "static")
	staticVersion  = sync.OnceValue(func() string {
		h := sha256.New()
		_ = fs.WalkDir(staticFiles, ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := fs.ReadFile(staticFiles, path)
			if err != nil {
				return err
			}
			fmt.Fprintf(h, "%s\x00%d\x00", path, len(b))
			h.Write(b)
			return nil
		})
		return hex.EncodeToString(h.Sum(nil))[:12]
	})
)

func staticHandler() http.Handler {
	files := http.FileServerFS(staticFiles)
	versioned := http.StripPrefix("/static/"+staticVersion()+"/", files)
	plain := http.StripPrefix("/static/", files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/static/"+staticVersion()+"/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			versioned.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		plain.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v2/") {
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "same-origin")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: https://www.gravatar.com; style-src 'self'; script-src 'self'; frame-ancestors 'none'; form-action 'self'")
		}
		next.ServeHTTP(w, r)
	})
}

// Sessions.

type ctxKey int

const userKey ctxKey = 0

func (s *Server) withUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v2/") || strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
			u, err := s.Store.SessionUser(r.Context(), hashToken(c.Value))
			if err == nil && u.Enabled {
				r = r.WithContext(context.WithValue(r.Context(), userKey, u))
			}
		}
		next.ServeHTTP(w, r)
	})
}

func currentUser(r *http.Request) *store.User {
	u, _ := r.Context().Value(userKey).(*store.User)
	return u
}

func (s *Server) requireUser(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if currentUser(r) == nil {
			http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		h(w, r)
	}
}

// registryHealth is the registry's current health; without a health
// tracker it is never reported as OK.
func (s *Server) registryHealth() registry.HealthStatus {
	if s.Syncer == nil || s.Syncer.Health == nil {
		return registry.HealthStatus{State: registry.HealthStarting}
	}
	return s.Syncer.Health.Status()
}

// requireRegistry shows an error page instead of registry content while the
// registry is unreachable or looks faulty, rather than presenting a wrong
// (e.g. empty) view of it.
func (s *Server) requireRegistry(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := s.registryHealth()
		if st.OK() {
			h(w, r)
			return
		}
		msg := "The registry is temporarily unavailable. Please try again shortly."
		if st.State == registry.HealthStarting {
			msg = "The registry is starting up. Please try again in a moment."
		}
		data := map[string]any{"Message": msg}
		if u := currentUser(r); u != nil && u.Admin {
			data["Detail"] = string(st.State) + ": " + st.Reason
		}
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusServiceUnavailable)
		s.render(w, r, "error", "Registry unavailable", data)
	}
}

func (s *Server) requireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		if !currentUser(r).Admin {
			s.forbidden(w, r)
			return
		}
		h(w, r)
	})
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User) error {
	tok := randomToken()
	if err := s.Store.CreateSession(r.Context(), hashToken(tok), u.ID, time.Now().Add(sessionTTL)); err != nil {
		return err
	}
	s.Store.TouchLogin(r.Context(), u.ID)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/", MaxAge: int(sessionTTL.Seconds()),
		HttpOnly: true, Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// Flash messages survive one redirect.

func (s *Server) flash(w http.ResponseWriter, msg string) {
	http.SetCookie(w, &http.Cookie{Name: flashCookie, Value: url.QueryEscape(msg), Path: "/", MaxAge: 60, HttpOnly: true, Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode})
}

func (s *Server) popFlash(w http.ResponseWriter, r *http.Request) string {
	c, err := r.Cookie(flashCookie)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: flashCookie, Path: "/", MaxAge: -1})
	v, _ := url.QueryUnescape(c.Value)
	return v
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request, to, flash string) {
	if flash != "" {
		s.flash(w, flash)
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// Errors.

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNotFound)
	s.render(w, r, "error", "Not found", map[string]any{"Message": "That page doesn't exist, or you don't have access to it."})
}

func (s *Server) forbidden(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusForbidden)
	s.render(w, r, "error", "Forbidden", map[string]any{"Message": "You don't have permission to do that."})
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	slog.Error("request failed", "path", r.URL.Path, "err", err)
	w.WriteHeader(http.StatusInternalServerError)
	s.render(w, r, "error", "Error", map[string]any{"Message": "Something went wrong: " + err.Error()})
}

func (s *Server) badRequest(w http.ResponseWriter, r *http.Request, msg string) {
	w.WriteHeader(http.StatusBadRequest)
	s.render(w, r, "error", "Bad request", map[string]any{"Message": msg})
}

// handleErr maps store.ErrNotFound to 404 and anything else to 500.
func (s *Server) handleErr(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	s.serverError(w, r, err)
}

func (s *Server) clientIP(r *http.Request) netip.Addr {
	return auth.ClientIP(r, s.Cfg.TrustedProxies)
}

func pathID(r *http.Request, name string) int64 {
	id, _ := strconv.ParseInt(r.PathValue(name), 10, 64)
	return id
}

func formID(r *http.Request, name string) int64 {
	id, _ := strconv.ParseInt(r.FormValue(name), 10, 64)
	return id
}
