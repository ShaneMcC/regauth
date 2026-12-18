package web

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/ShaneMcC/regauth/internal/auth"
	"github.com/ShaneMcC/regauth/internal/config"
	"github.com/ShaneMcC/regauth/internal/store"
)

// safeNext returns next if it's a local path, else "/". Browsers ignore tabs
// and newlines in URLs and treat "\" as "/", so "/\t/evil.com" would become
// "//evil.com"; anything with control characters or backslashes is refused.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsFunc(next, func(r rune) bool {
		return r < 0x20 || r == 0x7f || r == '\\'
	}) {
		return "/"
	}
	if u, err := url.Parse(next); err != nil || u.Scheme != "" || u.Host != "" {
		return "/"
	}
	return next
}

func (s *Server) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	if currentUser(r) != nil {
		http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther)
		return
	}
	s.render(w, r, "login", "Log in", map[string]any{"Next": r.URL.Query().Get("next")})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.FormValue("username"))
	next := safeNext(r.FormValue("next"))
	ip := s.clientIP(r)
	u, err := s.Auth.CheckPassword(r.Context(), ip, username, r.FormValue("password"))
	if rl, ok := errors.AsType[*auth.RateLimitedError](err); ok {
		slog.Warn("web login rate limited", "username", username, "client", ip, "retry_after", rl.RetryAfter)
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(rl.RetryAfter.Seconds()))))
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, "login", "Log in", map[string]any{"Next": next, "Username": username,
			"Error": "Too many failed attempts. Try again in " + rl.RetryAfter.Round(time.Second).String() + "."})
		return
	}
	if err == nil && u.Bot {
		err = errors.New("bot accounts cannot log in to the web interface")
	}
	if err != nil {
		slog.Info("web login failed", "username", username, "client", ip)
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "login", "Log in", map[string]any{"Next": next, "Username": username, "Error": "Invalid username or password."})
		return
	}
	if err := s.startSession(w, r, u); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = s.Store.DeleteSession(r.Context(), hashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// OIDC.

type oidcProvider struct {
	cfg      config.OIDCConfig
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

func newOIDC(ctx context.Context, cfg *config.Config) (*oidcProvider, error) {
	p, err := oidc.NewProvider(ctx, cfg.OIDC.Issuer)
	if err != nil {
		return nil, err
	}
	scopes := cfg.OIDC.Scopes
	if !slices.Contains(scopes, oidc.ScopeOpenID) {
		scopes = append([]string{oidc.ScopeOpenID}, scopes...)
	}
	return &oidcProvider{
		cfg: cfg.OIDC,
		oauth: oauth2.Config{
			ClientID:     cfg.OIDC.ClientID,
			ClientSecret: cfg.OIDC.ClientSecret,
			Endpoint:     p.Endpoint(),
			RedirectURL:  cfg.BaseURL + "/auth/oidc/callback",
			Scopes:       scopes,
		},
		verifier: p.Verifier(&oidc.Config{ClientID: cfg.OIDC.ClientID}),
	}, nil
}

const oidcStateCookie = "regauth_oidc"

func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if !s.Cfg.OIDC.Enabled() {
		s.notFound(w, r)
		return
	}
	p, err := s.oidcProvider(r.Context())
	if err != nil {
		slog.Warn("OIDC provider unavailable", "err", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		s.render(w, r, "login", "Log in", map[string]any{"Next": r.URL.Query().Get("next"),
			"Error": s.Cfg.OIDC.Name + " is unavailable right now; log in with your password instead."})
		return
	}
	state, nonce, verifier := randomToken(), randomToken(), oauth2.GenerateVerifier()
	next := safeNext(r.URL.Query().Get("next"))
	// link=1 attaches the identity to the logged-in user instead of logging in.
	mode := "login"
	if r.URL.Query().Get("link") == "1" && currentUser(r) != nil {
		mode, next = "link", "/profile"
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookie, Value: strings.Join([]string{state, nonce, verifier, mode, next}, "|"), Path: "/auth/oidc",
		MaxAge: 600, HttpOnly: true, Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, p.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	p, err := s.oidcProvider(r.Context())
	if err != nil {
		s.notFound(w, r)
		return
	}
	c, err := r.Cookie(oidcStateCookie)
	var parts []string
	if err == nil {
		parts = strings.SplitN(c.Value, "|", 5)
	}
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Path: "/auth/oidc", MaxAge: -1})
	if err != nil || len(parts) != 5 || r.URL.Query().Get("state") != parts[0] {
		s.badRequest(w, r, "Login session expired or invalid; please try again.")
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		s.badRequest(w, r, "Login failed: "+e+" "+r.URL.Query().Get("error_description"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	tok, err := p.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(parts[2]))
	if err != nil {
		s.badRequest(w, r, "Login failed: "+err.Error())
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := p.verifier.Verify(ctx, rawID)
	if err != nil || idt.Nonce != parts[1] {
		s.badRequest(w, r, "Login failed: invalid ID token.")
		return
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		s.serverError(w, r, err)
		return
	}
	if parts[3] == "link" {
		s.linkOIDC(w, r, idt.Subject)
		return
	}
	u, err := s.oidcUser(ctx, p.cfg, idt.Subject, claims)
	if err != nil {
		slog.Info("oidc login rejected", "sub", idt.Subject, "preferred_username", claimString(claims, "preferred_username"), "email", claimString(claims, "email"), "err", err)
		w.WriteHeader(http.StatusForbidden)
		s.render(w, r, "login", "Log in", map[string]any{"Next": parts[4],
			"Error": err.Error() + ". If you have an account, log in with your password and link " + s.Cfg.OIDC.Name + " from your profile."})
		return
	}
	if err := s.startSession(w, r, u); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, safeNext(parts[4]), http.StatusSeeOther)
}

// linkOIDC attaches an OIDC identity to the logged-in user.
func (s *Server) linkOIDC(w http.ResponseWriter, r *http.Request, sub string) {
	u := currentUser(r)
	if u == nil {
		s.redirect(w, r, "/login", "Log in first, then link your account from your profile.")
		return
	}
	if other, err := s.Store.GetUserByOIDC(r.Context(), sub); err == nil && other.ID != u.ID {
		s.redirect(w, r, "/profile", "That "+s.Cfg.OIDC.Name+" account is already linked to another user.")
		return
	}
	u.OIDCSubject = sql.NullString{String: sub, Valid: true}
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), u.Username, "oidc.link", u.Username, sub)
	s.redirect(w, r, "/profile", "Linked your "+s.Cfg.OIDC.Name+" account. You can now log in with it.")
}

func (s *Server) handleOIDCUnlink(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	u.OIDCSubject = sql.NullString{}
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), u.Username, "oidc.unlink", u.Username, "")
	s.redirect(w, r, "/profile", "Unlinked your "+s.Cfg.OIDC.Name+" account.")
}

func claimString(c map[string]any, k string) string {
	v, _ := c[k].(string)
	return v
}

// oidcUser finds (or links, or creates) the local user for an OIDC login.
func (s *Server) oidcUser(ctx context.Context, cfg config.OIDCConfig, sub string, claims map[string]any) (*store.User, error) {
	username := claimString(claims, "preferred_username")
	email := claimString(claims, "email")
	emailVerified, _ := claims["email_verified"].(bool)

	u, err := s.Store.GetUserByOIDC(ctx, sub)
	if errors.Is(err, store.ErrNotFound) {
		u = nil
		if cfg.LinkByEmail && email != "" && (emailVerified || !cfg.RequireVerifiedEmail) {
			x, err := s.Store.GetUserByEmail(ctx, email)
			switch {
			case errors.Is(err, store.ErrAmbiguous):
				return nil, errors.New("more than one account has this email address, so it can't be linked automatically")
			case err == nil && !x.OIDCSubject.Valid:
				u = x
			}
		}
		if u != nil {
			u.OIDCSubject = sql.NullString{String: sub, Valid: true}
			if err := s.Store.UpdateUser(ctx, u); err != nil {
				return nil, err
			}
			s.Store.Audit(ctx, u.Username, "oidc.link", u.Username, sub)
		} else if cfg.AutoCreate && username != "" {
			u = &store.User{Username: username, Email: email, DisplayName: claimString(claims, "name"), Enabled: true,
				OIDCSubject: sql.NullString{String: sub, Valid: true}}
			if err := s.Store.CreateUser(ctx, u); err != nil {
				return nil, fmt.Errorf("could not create account %q: %w", username, err)
			}
			s.Store.Audit(ctx, "oidc", "user.create", u.Username, sub)
		} else {
			return nil, errors.New("no account is linked to this login; ask an administrator")
		}
	} else if err != nil {
		return nil, err
	}
	if !u.Enabled {
		return nil, errors.New("this account is disabled")
	}
	if u.Bot {
		return nil, errors.New("bot accounts cannot log in to the web interface")
	}
	if cfg.AdminValue != "" {
		isAdmin := slices.Contains(claimStrings(claims, cfg.AdminClaim), cfg.AdminValue)
		if isAdmin != u.Admin {
			u.Admin = isAdmin
			if err := s.Store.UpdateUser(ctx, u); err != nil {
				return nil, err
			}
			s.Store.Audit(ctx, "oidc", "user.admin", u.Username, fmt.Sprint(isAdmin))
		}
	}
	return u, nil
}

func claimStrings(c map[string]any, k string) []string {
	var out []string
	switch v := c[k].(type) {
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		out = append(out, v)
	}
	return out
}
