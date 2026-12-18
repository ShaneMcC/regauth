package auth

import (
	"context"

	"github.com/ShaneMcC/regauth/internal/store"
)

// Policy decides what a user may do. It mirrors Portus' NamespacePolicy with
// push policy "allow-teams" and delete enabled for owners only:
//
//   - pull:   public namespaces for everyone; protected namespaces for any
//     logged-in user; otherwise team members. Unlike Portus, the global
//     namespace follows its visibility like any other.
//   - push:   team owners and contributors.
//   - delete: team owners.
//   - manage (webhooks, visibility, description): team owners.
//
// Admins may do everything.
type Policy struct {
	Store *store.Store
}

type Access struct {
	Pull, Push, Delete, Manage bool
	Role                       store.Role
}

func (p *Policy) Namespace(ctx context.Context, u *store.User, ns *store.Namespace) (Access, error) {
	var a Access
	if ns.Visibility == store.VisibilityPublic {
		a.Pull = true
	}
	if u == nil || !u.Enabled {
		return a, nil
	}
	if ns.Visibility == store.VisibilityProtected {
		a.Pull = true
	}
	if u.Admin {
		return Access{Pull: true, Push: true, Delete: true, Manage: true, Role: store.RoleOwner}, nil
	}
	role, err := p.Store.TeamRole(ctx, ns.TeamID, u.ID)
	if err != nil {
		return a, err
	}
	a.Role = role
	switch role {
	case store.RoleOwner:
		a.Pull, a.Push, a.Delete, a.Manage = true, true, true, true
	case store.RoleContributor:
		a.Pull, a.Push = true, true
	case store.RoleViewer:
		a.Pull = true
	}
	return a, nil
}

// CanManageTeam reports whether u may edit a team's details and membership.
func (p *Policy) CanManageTeam(ctx context.Context, u *store.User, teamID int64) bool {
	if u == nil {
		return false
	}
	if u.Admin {
		return true
	}
	role, err := p.Store.TeamRole(ctx, teamID, u.ID)
	return err == nil && role == store.RoleOwner
}
