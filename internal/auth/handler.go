package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ShaneMcC/regauth/internal/store"
)

// TokenHandler implements the registry token endpoint (GET and the OAuth2
// POST variant used by containerd/buildkit).
type TokenHandler struct {
	Auth   *Authenticator
	Policy *Policy
	Issuer *Issuer
	Store  *store.Store
	// TrustedProxies may set X-Forwarded-For.
	TrustedProxies []netip.Prefix
	// WritesBlocked, if set and returning true, limits repository access to
	// pull (used while the registry looks faulty).
	WritesBlocked func() (bool, string)
}

func (h *TokenHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		h.serveGet(w, r)
	case http.MethodPost:
		h.servePost(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *TokenHandler) serveGet(w http.ResponseWriter, r *http.Request) {
	var user *store.User
	if _, ok := r.Header["Authorization"]; ok {
		username, password, ok := r.BasicAuth()
		if !ok {
			tokenError(w, http.StatusUnauthorized, "UNAUTHORIZED", "basic authentication required")
			return
		}
		ip := ClientIP(r, h.TrustedProxies)
		u, err := h.Auth.CheckFrom(r.Context(), ip, username, password)
		if rl, ok := errors.AsType[*RateLimitedError](err); ok {
			slog.Warn("token: client rate limited", "username", username, "client", ip, "retry_after", rl.RetryAfter)
			w.Header().Set("Retry-After", retryAfter(rl))
			tokenError(w, http.StatusTooManyRequests, "TOOMANYREQUESTS", rl.Error())
			return
		} else if err != nil {
			slog.Info("token: authentication failed", "username", username, "client", ip, "err", err)
			tokenError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication failed")
			return
		}
		user = u
	}
	h.issue(w, r, user, r.URL.Query().Get("service"), r.URL.Query()["scope"], false)
}

func (h *TokenHandler) servePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if r.PostForm.Get("grant_type") != "password" {
		// We don't issue refresh tokens, so password is the only grant.
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	username := r.PostForm.Get("username")
	ip := ClientIP(r, h.TrustedProxies)
	u, err := h.Auth.CheckFrom(r.Context(), ip, username, r.PostForm.Get("password"))
	if rl, ok := errors.AsType[*RateLimitedError](err); ok {
		slog.Warn("token: client rate limited", "username", username, "client", ip, "retry_after", rl.RetryAfter)
		w.Header().Set("Retry-After", retryAfter(rl))
		oauthError(w, http.StatusTooManyRequests, "slow_down")
		return
	} else if err != nil {
		slog.Info("token: oauth authentication failed", "username", username, "client", ip, "err", err)
		oauthError(w, http.StatusUnauthorized, "invalid_grant")
		return
	}
	h.issue(w, r, u, r.PostForm.Get("service"), []string{r.PostForm.Get("scope")}, true)
}

func (h *TokenHandler) issue(w http.ResponseWriter, r *http.Request, user *store.User, service string, rawScopes []string, oauth bool) {
	if service != "" && service != h.Issuer.Service {
		// Unknown service: grant nothing, as Portus did.
		rawScopes = nil
	}
	access, err := h.Authorize(r.Context(), user, ParseScopes(rawScopes))
	if err != nil {
		slog.Error("token: authorizing scopes", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	subject := ""
	if user != nil {
		subject = user.Username
	}
	token, issuedAt, err := h.Issuer.Issue(subject, access)
	if err != nil {
		slog.Error("token: signing", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	slog.Debug("token issued", "subject", subject, "requested", rawScopes, "granted", access, "client", ClientIP(r, h.TrustedProxies))
	resp := map[string]any{
		"token":        token,
		"access_token": token,
		"expires_in":   int(h.Issuer.TTL.Seconds()),
		"issued_at":    issuedAt.UTC().Format(time.RFC3339),
	}
	if oauth {
		delete(resp, "token")
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

// ParseScopes parses scope strings of the form "type:name:action,action".
// Multiple scopes may also be space-separated within one string.
func ParseScopes(raw []string) []ResourceActions {
	var out []ResourceActions
	for _, r := range raw {
		for _, s := range strings.Fields(r) {
			first := strings.IndexByte(s, ':')
			last := strings.LastIndexByte(s, ':')
			if first <= 0 || last <= first+1 {
				continue
			}
			out = append(out, ResourceActions{
				Type:    s[:first],
				Name:    s[first+1 : last],
				Actions: strings.Split(s[last+1:], ","),
			})
		}
	}
	return out
}

// Authorize filters the requested scopes down to what the user may do,
// merging duplicates. Scopes with no permitted actions are dropped.
func (h *TokenHandler) Authorize(ctx context.Context, user *store.User, requested []ResourceActions) ([]ResourceActions, error) {
	var out []ResourceActions
	for _, req := range requested {
		var granted []string
		switch {
		case req.Type == "registry" && req.Name == "catalog":
			if user != nil && user.Admin && slices.Contains(req.Actions, "*") {
				granted = []string{"*"}
			}
		case req.Type == "repository" || strings.HasPrefix(req.Type, "repository("):
			// The registry would never match a malformed name, but don't
			// sign one either.
			if !store.ValidRepoName(req.Name) {
				continue
			}
			ns, err := h.Store.NamespaceForRepo(ctx, req.Name)
			if errors.Is(err, store.ErrNotFound) {
				continue
			} else if err != nil {
				return nil, err
			}
			a, err := h.Policy.Namespace(ctx, user, ns)
			if err != nil {
				return nil, err
			}
			blocked, why := false, ""
			if h.WritesBlocked != nil {
				blocked, why = h.WritesBlocked()
			}
			for _, act := range req.Actions {
				if act != "pull" && blocked {
					slog.Warn("token: refusing write access while registry is faulty", "repository", req.Name, "action", act, "reason", why)
					continue
				}
				if (act == "pull" && a.Pull) || (act == "push" && a.Push) ||
					(act == "delete" && a.Delete) || (act == "*" && a.Delete) {
					granted = append(granted, act)
				}
			}
		}
		if len(granted) == 0 {
			continue
		}
		merged := false
		for i := range out {
			if out[i].Type == req.Type && out[i].Name == req.Name {
				for _, g := range granted {
					if !slices.Contains(out[i].Actions, g) {
						out[i].Actions = append(out[i].Actions, g)
					}
				}
				merged = true
			}
		}
		if !merged {
			out = append(out, ResourceActions{Type: req.Type, Name: req.Name, Actions: granted})
		}
	}
	return out, nil
}

func tokenError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"errors": []map[string]string{{"code": code, "message": msg}}})
}

func oauthError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func retryAfter(e *RateLimitedError) string {
	return strconv.Itoa(int(math.Ceil(e.RetryAfter.Seconds())))
}
