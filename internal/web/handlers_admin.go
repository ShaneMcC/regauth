package web

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ShaneMcC/regauth/internal/auth"
	"github.com/ShaneMcC/regauth/internal/store"
)

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Teams.

func (s *Server) handleTeams(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var uid int64
	if !u.Admin {
		uid = u.ID
	}
	teams, err := s.Store.ListTeams(r.Context(), uid)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, "teams", "Teams", map[string]any{"Teams": teams})
}

func (s *Server) handleTeamCreate(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		s.badRequest(w, r, "Team name is required.")
		return
	}
	t := &store.Team{Name: name, Description: strings.TrimSpace(r.FormValue("description"))}
	if err := s.Store.CreateTeam(r.Context(), t); err != nil {
		s.badRequest(w, r, "Could not create team: "+err.Error())
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "team.create", name, "")
	s.redirect(w, r, fmt.Sprintf("/teams/%d", t.ID), "Team created.")
}

func (s *Server) loadTeam(w http.ResponseWriter, r *http.Request) (*store.Team, bool, bool) {
	t, err := s.Store.GetTeam(r.Context(), pathID(r, "id"))
	if err != nil {
		s.handleErr(w, r, err)
		return nil, false, false
	}
	u := currentUser(r)
	canManage := s.Policy.CanManageTeam(r.Context(), u, t.ID)
	if !u.Admin {
		role, err := s.Store.TeamRole(r.Context(), t.ID, u.ID)
		if err != nil || role == store.RoleNone {
			s.notFound(w, r)
			return nil, false, false
		}
	}
	return t, canManage, true
}

func (s *Server) handleTeam(w http.ResponseWriter, r *http.Request) {
	t, canManage, ok := s.loadTeam(w, r)
	if !ok {
		return
	}
	members, err := s.Store.TeamMembers(r.Context(), t.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	nss, err := s.Store.ListNamespaces(r.Context(), store.NamespaceFilter{User: currentUser(r), TeamID: t.ID})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	data := map[string]any{"Team": t, "Members": members, "Namespaces": nss, "CanManage": canManage}
	if canManage {
		in := map[int64]bool{}
		for _, m := range members {
			in[m.User.ID] = true
		}
		users, _ := s.Store.ListUsers(r.Context())
		var candidates []*store.User
		for _, u := range users {
			if !in[u.ID] && u.Enabled {
				candidates = append(candidates, u)
			}
		}
		data["Users"] = candidates
	}
	s.render(w, r, "team", t.Name, data)
}

func (s *Server) handleTeamUpdate(w http.ResponseWriter, r *http.Request) {
	t, canManage, ok := s.loadTeam(w, r)
	if !ok {
		return
	}
	if !canManage {
		s.forbidden(w, r)
		return
	}
	if name := strings.TrimSpace(r.FormValue("name")); name != "" {
		t.Name = name
	}
	t.Description = strings.TrimSpace(r.FormValue("description"))
	if err := s.Store.UpdateTeam(r.Context(), t); err != nil {
		s.badRequest(w, r, "Could not update team: "+err.Error())
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "team.update", t.Name, "")
	s.redirect(w, r, fmt.Sprintf("/teams/%d", t.ID), "Team updated.")
}

func (s *Server) handleTeamDelete(w http.ResponseWriter, r *http.Request) {
	t, _, ok := s.loadTeam(w, r)
	if !ok {
		return
	}
	nss, err := s.Store.ListNamespaces(r.Context(), store.NamespaceFilter{User: currentUser(r), TeamID: t.ID})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(nss) > 0 {
		s.badRequest(w, r, "This team still owns namespaces; reassign them first.")
		return
	}
	if err := s.Store.DeleteTeam(r.Context(), t.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "team.delete", t.Name, "")
	s.redirect(w, r, "/teams", "Team deleted.")
}

func (s *Server) handleTeamMember(w http.ResponseWriter, r *http.Request) {
	t, canManage, ok := s.loadTeam(w, r)
	if !ok {
		return
	}
	if !canManage {
		s.forbidden(w, r)
		return
	}
	member, err := s.Store.GetUserByName(r.Context(), strings.TrimSpace(r.FormValue("username")))
	if err != nil {
		s.badRequest(w, r, "No such user.")
		return
	}
	role := r.FormValue("role")
	actor := currentUser(r)
	back := fmt.Sprintf("/teams/%d", t.ID)

	// Don't let a non-admin owner lock everyone (including themselves) out.
	if !actor.Admin && (role == "remove" || role != string(store.RoleOwner)) {
		cur, _ := s.Store.TeamRole(r.Context(), t.ID, member.ID)
		if cur == store.RoleOwner {
			members, _ := s.Store.TeamMembers(r.Context(), t.ID)
			owners := 0
			for _, m := range members {
				if m.Role == store.RoleOwner {
					owners++
				}
			}
			if owners <= 1 {
				s.redirect(w, r, back, "A team needs at least one owner.")
				return
			}
		}
	}

	if role == "remove" {
		err = s.Store.RemoveTeamMember(r.Context(), t.ID, member.ID)
	} else if store.ValidRole(role) {
		err = s.Store.SetTeamMember(r.Context(), t.ID, member.ID, store.Role(role))
	} else {
		s.badRequest(w, r, "Invalid role.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), actor.Username, "team.member", t.Name, member.Username+"="+role)
	s.redirect(w, r, back, "Membership updated.")
}

// Profile and tokens.

func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request) {
	s.renderProfile(w, r, "", "")
}

func (s *Server) renderProfile(w http.ResponseWriter, r *http.Request, newToken, errMsg string) {
	u := currentUser(r)
	tokens, err := s.Store.ListAppTokens(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	teams, _ := s.Store.ListTeams(r.Context(), u.ID)
	s.render(w, r, "profile", "Your account", map[string]any{"Tokens": tokens, "NewToken": newToken, "Error": errMsg, "Teams": teams})
}

func (s *Server) handleProfileUpdate(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	u.DisplayName = strings.TrimSpace(r.FormValue("display_name"))
	u.Email = strings.TrimSpace(r.FormValue("email"))
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.renderProfile(w, r, "", "Could not save: "+err.Error())
		return
	}
	s.redirect(w, r, "/profile", "Profile saved.")
}

func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u.PasswordHash != "" {
		if _, err := s.Auth.CheckPassword(r.Context(), s.clientIP(r), u.Username, r.FormValue("current")); err != nil {
			s.renderProfile(w, r, "", "Current password is incorrect.")
			return
		}
	}
	pw := r.FormValue("new")
	if len(pw) < 10 {
		s.renderProfile(w, r, "", "New password must be at least 10 characters.")
		return
	}
	if pw != r.FormValue("confirm") {
		s.renderProfile(w, r, "", "Passwords don't match.")
		return
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.Store.SetPassword(r.Context(), u.ID, hash); err != nil {
		s.serverError(w, r, err)
		return
	}
	// Log out everywhere else, then give this browser a fresh session.
	if err := s.Store.DeleteUserSessions(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.startSession(w, r, u); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), u.Username, "user.password", u.Username, "")
	s.redirect(w, r, "/profile", "Password changed, and any other sessions logged out. Note that this also changes your docker login password.")
}

// tokenOwner returns the user a token form targets: yourself, or (for admins)
// the user named by user_id.
func (s *Server) tokenOwner(r *http.Request) (*store.User, error) {
	u := currentUser(r)
	if id := formID(r, "user_id"); id > 0 && id != u.ID {
		if !u.Admin {
			return nil, fmt.Errorf("forbidden")
		}
		return s.Store.GetUser(r.Context(), id)
	}
	return u, nil
}

func (s *Server) handleTokenCreate(w http.ResponseWriter, r *http.Request) {
	owner, err := s.tokenOwner(r)
	if err != nil {
		s.forbidden(w, r)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		s.badRequest(w, r, "Token name is required.")
		return
	}
	plain, hash, err := auth.NewAppToken()
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.Store.CreateAppToken(r.Context(), &store.AppToken{UserID: owner.ID, Name: name, TokenHash: hash}); err != nil {
		s.badRequest(w, r, "Could not create token (is the name already used?): "+err.Error())
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "token.create", owner.Username, name)
	if owner.ID == currentUser(r).ID {
		s.renderProfile(w, r, plain, "")
		return
	}
	s.renderUser(w, r, owner, plain, "")
}

func (s *Server) handleTokenDelete(w http.ResponseWriter, r *http.Request) {
	owner, err := s.tokenOwner(r)
	if err != nil {
		s.forbidden(w, r)
		return
	}
	if err := s.Store.DeleteAppToken(r.Context(), owner.ID, pathID(r, "id")); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "token.delete", owner.Username, r.PathValue("id"))
	if owner.ID == currentUser(r).ID {
		s.redirect(w, r, "/profile", "Token revoked.")
		return
	}
	s.redirect(w, r, fmt.Sprintf("/admin/users/%d", owner.ID), "Token revoked.")
}

// Admin.

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	stats, err := s.Store.GetStats(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	lastSync, syncErr := s.Syncer.Status()
	health := s.registryHealth()
	audit, _ := s.Store.ListAudit(r.Context(), 50)
	s.render(w, r, "admin", "Admin", map[string]any{
		"Stats": stats, "LastSync": lastSync, "SyncErr": syncErr, "Audit": audit,
		"Clients": s.Auth.Limiter.List(), "Limits": s.Cfg.Limits, "Health": health,
		"NotifySecret": s.Cfg.NotifySecret != "", "Cfg": s.Cfg,
	})
}

func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request) {
	client := r.FormValue("client")
	if !s.Auth.Limiter.Unlock(client) {
		s.redirect(w, r, "/admin", "No lockout found for "+client+".")
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "auth.unlock", client, "")
	s.redirect(w, r, "/admin", "Unlocked "+client+".")
}

func (s *Server) handleSyncNow(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	force := r.FormValue("force") == "1"
	if force {
		s.Store.Audit(r.Context(), currentUser(r).Username, "registry.accept", "", s.registryHealth().Reason)
	}
	res, err := s.Syncer.Sync(ctx, force)
	if err != nil {
		s.redirect(w, r, "/admin", "Sync failed: "+err.Error())
		return
	}
	msg := fmt.Sprintf("Sync complete: %d repositories, %d tags (%d added, %d updated, %d removed).", res.Repos, res.Tags, res.Added, res.Updated, res.Removed)
	if len(res.Skipped) > 0 {
		msg += fmt.Sprintf(" Skipped %d repositories with no matching namespace: %s", len(res.Skipped), strings.Join(res.Skipped, ", "))
	}
	s.redirect(w, r, "/admin", msg)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	events, err := s.Store.ListEvents(r.Context(), "", r.URL.Query().Get("repo"), 200)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, "events", "Registry events", map[string]any{"Events": events})
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.Store.ListUsers(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, "users", "Users", map[string]any{"Users": users})
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.FormValue("username"))
	if !usernameRE.MatchString(username) {
		s.badRequest(w, r, "Invalid username.")
		return
	}
	u := &store.User{
		Username: username, Email: strings.TrimSpace(r.FormValue("email")), DisplayName: strings.TrimSpace(r.FormValue("display_name")),
		Admin: r.FormValue("admin") == "1", Bot: r.FormValue("bot") == "1", Enabled: true,
	}
	if pw := r.FormValue("password"); pw != "" {
		h, err := auth.HashPassword(pw)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		u.PasswordHash = h
	}
	if err := s.Store.CreateUser(r.Context(), u); err != nil {
		s.badRequest(w, r, "Could not create user: "+err.Error())
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "user.create", username, "")
	s.redirect(w, r, fmt.Sprintf("/admin/users/%d", u.ID), "User created.")
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.Store.GetUser(r.Context(), pathID(r, "id"))
	if err != nil {
		s.handleErr(w, r, err)
		return
	}
	s.renderUser(w, r, u, "", "")
}

func (s *Server) renderUser(w http.ResponseWriter, r *http.Request, u *store.User, newToken, errMsg string) {
	tokens, _ := s.Store.ListAppTokens(r.Context(), u.ID)
	teams, _ := s.Store.ListTeams(r.Context(), u.ID)
	s.render(w, r, "user", u.Username, map[string]any{"U": u, "Tokens": tokens, "Teams": teams, "NewToken": newToken, "Error": errMsg})
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	u, err := s.Store.GetUser(r.Context(), pathID(r, "id"))
	if err != nil {
		s.handleErr(w, r, err)
		return
	}
	actor := currentUser(r)
	u.Email = strings.TrimSpace(r.FormValue("email"))
	u.DisplayName = strings.TrimSpace(r.FormValue("display_name"))
	if u.ID != actor.ID {
		// Admins can't demote or disable themselves by accident.
		u.Admin = r.FormValue("admin") == "1"
		u.Enabled = r.FormValue("enabled") == "1"
	}
	u.Bot = r.FormValue("bot") == "1"
	if r.FormValue("unlink_oidc") == "1" {
		u.OIDCSubject = sql.NullString{}
	}
	if err := s.Store.UpdateUser(r.Context(), u); err != nil {
		s.renderUser(w, r, u, "", "Could not save: "+err.Error())
		return
	}
	if !u.Enabled || u.Bot {
		_ = s.Store.DeleteUserSessions(r.Context(), u.ID)
	}
	if pw := r.FormValue("password"); pw != "" {
		h, err := auth.HashPassword(pw)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if err := s.Store.SetPassword(r.Context(), u.ID, h); err != nil {
			s.serverError(w, r, err)
			return
		}
		if err := s.Store.DeleteUserSessions(r.Context(), u.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
		if u.ID == actor.ID {
			if err := s.startSession(w, r, u); err != nil {
				s.serverError(w, r, err)
				return
			}
		}
		s.Store.Audit(r.Context(), actor.Username, "user.password", u.Username, "")
	}
	s.Store.Audit(r.Context(), actor.Username, "user.update", u.Username, fmt.Sprintf("admin=%v enabled=%v bot=%v", u.Admin, u.Enabled, u.Bot))
	s.redirect(w, r, fmt.Sprintf("/admin/users/%d", u.ID), "User saved.")
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	u, err := s.Store.GetUser(r.Context(), pathID(r, "id"))
	if err != nil {
		s.handleErr(w, r, err)
		return
	}
	if u.ID == currentUser(r).ID {
		s.badRequest(w, r, "You can't delete yourself.")
		return
	}
	if err := s.Store.DeleteUser(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "user.delete", u.Username, "")
	s.redirect(w, r, "/admin/users", "User deleted.")
}
