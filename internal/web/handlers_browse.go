package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ShaneMcC/regauth/internal/auth"
	"github.com/ShaneMcC/regauth/internal/registry"
	"github.com/ShaneMcC/regauth/internal/store"
)

var namespaceRE = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)

func (s *Server) namespaceBySlug(ctx context.Context, slug string) (*store.Namespace, error) {
	if slug == "_" {
		return s.Store.GetGlobalNamespace(ctx)
	}
	return s.Store.GetNamespaceByName(ctx, slug)
}

// loadNamespace resolves the {ns} path value and the user's access to it.
// Namespaces the user can't pull are reported as not found.
func (s *Server) loadNamespace(w http.ResponseWriter, r *http.Request) (*store.Namespace, auth.Access, bool) {
	ns, err := s.namespaceBySlug(r.Context(), r.PathValue("ns"))
	if err != nil {
		s.handleErr(w, r, err)
		return nil, auth.Access{}, false
	}
	a, err := s.Policy.Namespace(r.Context(), currentUser(r), ns)
	if err != nil {
		s.serverError(w, r, err)
		return nil, a, false
	}
	if !a.Pull {
		s.notFound(w, r)
		return nil, a, false
	}
	return ns, a, true
}

// memberTeams returns the IDs of teams the user belongs to (nil for
// anonymous users). Admins are treated as members of everything elsewhere.
func (s *Server) memberTeams(r *http.Request) map[int64]bool {
	u := currentUser(r)
	if u == nil {
		return nil
	}
	member := map[int64]bool{}
	teams, _ := s.Store.ListTeams(r.Context(), u.ID)
	for _, t := range teams {
		member[t.ID] = true
	}
	return member
}

// insider reports whether the user may see a namespace's internals (team
// name, who pushed, unlisted content): team members and admins.
func insider(u *store.User, member map[int64]bool, ns *store.Namespace) bool {
	return u != nil && (u.Admin || member[ns.TeamID])
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	all, err := s.Store.ListNamespaces(r.Context(), store.NamespaceFilter{User: u})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	member := s.memberTeams(r)
	// Outsiders only see listed namespaces that have something in them.
	var nss, mine []*store.Namespace
	ids := make([]int64, 0, len(all))
	byID := map[int64]*store.Namespace{}
	for _, n := range all {
		in := insider(u, member, n)
		if !in && n.Unlisted {
			continue
		}
		ids = append(ids, n.ID)
		byID[n.ID] = n
		if !in {
			n.TeamName = ""
		}
		if in || n.RepoCount > 0 {
			nss = append(nss, n)
		}
		if member[n.TeamID] {
			mine = append(mine, n)
		}
	}
	visible := func(repo *store.Repository) bool {
		ns := byID[repo.NamespaceID]
		return ns != nil && (!repo.Unlisted || insider(u, member, ns))
	}

	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var repos []*store.Repository
	if q != "" {
		all, err := s.Store.AllRepositories(r.Context())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, repo := range all {
			if visible(repo) && strings.Contains(strings.ToLower(repo.Name), strings.ToLower(q)) {
				repos = append(repos, repo)
			}
		}
	} else {
		recent, err := s.Store.RecentRepositories(r.Context(), ids, 100)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, repo := range recent {
			if visible(repo) && len(repos) < 15 {
				repos = append(repos, repo)
			}
		}
	}
	s.render(w, r, "home", "", map[string]any{
		"Namespaces": nss, "Mine": mine, "Repos": repos, "Query": q, "ByID": byID,
	})
}

func (s *Server) handleNamespace(w http.ResponseWriter, r *http.Request) {
	ns, access, ok := s.loadNamespace(w, r)
	if !ok {
		return
	}
	all, err := s.Store.ListRepositories(r.Context(), ns.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	in := insider(currentUser(r), s.memberTeams(r), ns)
	var repos []*store.Repository
	for _, repo := range all {
		if in || !repo.Unlisted {
			repos = append(repos, repo)
		}
	}
	if !in {
		ns.TeamName = ""
	}
	data := map[string]any{"NS": ns, "Access": access, "Repos": repos, "Insider": in}
	if !ns.Global {
		events, _ := s.Store.ListEvents(r.Context(), ns.Name+"/", "", 50)
		hidden := map[string]bool{}
		for _, repo := range all {
			hidden[repo.Name] = repo.Unlisted && !in
		}
		var shown []*store.RegistryEvent
		for _, e := range events {
			if !hidden[e.Repository] && len(shown) < 15 {
				shown = append(shown, e)
			}
		}
		data["Events"] = shown
	}
	if access.Manage {
		data["Teams"] = s.assignableTeams(r)
		hooks, _ := s.Store.ListWebhooks(r.Context(), ns.ID)
		data["Webhooks"] = hooks
	}
	s.render(w, r, "namespace", ns.DisplayName(), data)
}

// assignableTeams lists the teams the current user may give a namespace to.
func (s *Server) assignableTeams(r *http.Request) []*store.Team {
	u := currentUser(r)
	var teams []*store.Team
	if u.Admin {
		teams, _ = s.Store.ListTeams(r.Context(), 0)
		return teams
	}
	mine, _ := s.Store.ListTeams(r.Context(), u.ID)
	for _, t := range mine {
		if s.Policy.CanManageTeam(r.Context(), u, t.ID) {
			teams = append(teams, t)
		}
	}
	return teams
}

func (s *Server) canAssignTeam(r *http.Request, teamID int64) bool {
	for _, t := range s.assignableTeams(r) {
		if t.ID == teamID {
			return true
		}
	}
	return false
}

func (s *Server) handleNamespaceSettings(w http.ResponseWriter, r *http.Request) {
	ns, access, ok := s.loadNamespace(w, r)
	if !ok {
		return
	}
	if !access.Manage {
		s.forbidden(w, r)
		return
	}
	vis := r.FormValue("visibility")
	if !store.ValidVisibility(vis) {
		s.badRequest(w, r, "invalid visibility")
		return
	}
	teamID := formID(r, "team_id")
	if teamID != ns.TeamID && !s.canAssignTeam(r, teamID) {
		s.badRequest(w, r, "you can't assign this namespace to that team")
		return
	}
	ns.Visibility = store.Visibility(vis)
	ns.TeamID = teamID
	ns.Description = strings.TrimSpace(r.FormValue("description"))
	ns.Unlisted = r.FormValue("unlisted") == "1"
	if err := s.Store.UpdateNamespace(r.Context(), ns); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "namespace.update", ns.DisplayName(), "visibility="+vis)
	s.redirect(w, r, "/n/"+ns.Slug(), "Namespace updated.")
}

func (s *Server) handleNamespaceDelete(w http.ResponseWriter, r *http.Request) {
	ns, _, ok := s.loadNamespace(w, r)
	if !ok {
		return
	}
	if ns.RepoCount > 0 {
		s.badRequest(w, r, "Namespace still has repositories; delete them from the registry first.")
		return
	}
	if err := s.Store.DeleteNamespace(r.Context(), ns.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "namespace.delete", ns.DisplayName(), "")
	s.redirect(w, r, "/", "Namespace deleted.")
}

func (s *Server) handleNamespaceForm(w http.ResponseWriter, r *http.Request) {
	teams := s.assignableTeams(r)
	if len(teams) == 0 {
		s.badRequest(w, r, "You need to own a team before you can create a namespace.")
		return
	}
	s.render(w, r, "namespace_new", "New namespace", map[string]any{"Teams": teams})
}

func (s *Server) handleNamespaceCreate(w http.ResponseWriter, r *http.Request) {
	name := strings.ToLower(strings.TrimSpace(r.FormValue("name")))
	vis := r.FormValue("visibility")
	teamID := formID(r, "team_id")
	fail := func(msg string) {
		w.WriteHeader(http.StatusBadRequest)
		s.render(w, r, "namespace_new", "New namespace", map[string]any{"Teams": s.assignableTeams(r), "Error": msg, "Form": r.Form})
	}
	switch {
	case !namespaceRE.MatchString(name) || len(name) > 255:
		fail("Namespace names must be lowercase letters, digits and separators (., _, -).")
		return
	case !store.ValidVisibility(vis):
		fail("Invalid visibility.")
		return
	case !s.canAssignTeam(r, teamID):
		fail("You can't create namespaces for that team.")
		return
	}
	if _, err := s.Store.GetNamespaceByName(r.Context(), name); err == nil {
		fail("A namespace with that name already exists.")
		return
	}
	ns := &store.Namespace{Name: name, TeamID: teamID, Visibility: store.Visibility(vis), Description: strings.TrimSpace(r.FormValue("description"))}
	if err := s.Store.CreateNamespace(r.Context(), ns); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "namespace.create", name, "visibility="+vis)
	// Pick up anything already in the registry under this name.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		_, _ = s.Syncer.Sync(ctx)
	}()
	s.redirect(w, r, "/n/"+ns.Slug(), "Namespace created.")
}

type tagGroup struct {
	Digest string
	Tags   []*store.Tag
}

func (s *Server) loadRepo(w http.ResponseWriter, r *http.Request, name string) (*store.Repository, *store.Namespace, auth.Access, bool) {
	repo, err := s.Store.GetRepository(r.Context(), name)
	if err != nil {
		s.handleErr(w, r, err)
		return nil, nil, auth.Access{}, false
	}
	ns, err := s.Store.GetNamespace(r.Context(), repo.NamespaceID)
	if err != nil {
		s.serverError(w, r, err)
		return nil, nil, auth.Access{}, false
	}
	a, err := s.Policy.Namespace(r.Context(), currentUser(r), ns)
	if err != nil {
		s.serverError(w, r, err)
		return nil, nil, a, false
	}
	if !a.Pull {
		s.notFound(w, r)
		return nil, nil, a, false
	}
	return repo, ns, a, true
}

func (s *Server) handleRepository(w http.ResponseWriter, r *http.Request) {
	repo, ns, access, ok := s.loadRepo(w, r, r.PathValue("repo"))
	if !ok {
		return
	}
	tags, err := s.Store.ListTags(r.Context(), repo.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// Tags sharing a digest, so it's obvious what a delete will remove.
	shared := map[string][]string{}
	for _, t := range tags {
		shared[t.Digest] = append(shared[t.Digest], t.Name)
	}
	for _, v := range shared {
		sort.Strings(v)
	}
	in := insider(currentUser(r), s.memberTeams(r), ns)
	if !in {
		ns.TeamName = ""
	}
	data := map[string]any{"Repo": repo, "NS": ns, "Access": access, "Tags": tags, "Shared": shared, "Insider": in}
	if sel := r.URL.Query().Get("tag"); sel != "" {
		data["Selected"] = sel
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		img, err := s.Registry.Inspect(ctx, repo.Name, sel)
		if err != nil {
			data["InspectError"] = err.Error()
		} else {
			data["Image"] = img
		}
	}
	events, _ := s.Store.ListEvents(r.Context(), "", repo.Name, 20)
	data["Events"] = events
	s.render(w, r, "repository", repo.Name, data)
}

func (s *Server) handleRepoDescription(w http.ResponseWriter, r *http.Request) {
	repo, _, access, ok := s.loadRepo(w, r, r.FormValue("repo"))
	if !ok {
		return
	}
	if !access.Push {
		s.forbidden(w, r)
		return
	}
	if err := s.Store.SetRepositoryDescription(r.Context(), repo.ID, strings.TrimSpace(r.FormValue("description"))); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.redirect(w, r, "/r/"+repo.Name, "Description saved.")
}

func (s *Server) handleRepoUnlisted(w http.ResponseWriter, r *http.Request) {
	repo, ns, access, ok := s.loadRepo(w, r, r.FormValue("repo"))
	if !ok {
		return
	}
	if !access.Manage {
		s.forbidden(w, r)
		return
	}
	unlisted := r.FormValue("unlisted") == "1"
	if err := s.Store.SetRepositoryUnlisted(r.Context(), repo.ID, unlisted); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.Store.Audit(r.Context(), currentUser(r).Username, "repository.unlisted", repo.Name, fmt.Sprint(unlisted))
	msg := "Repository is listed again."
	if unlisted {
		msg = "Repository is now unlisted: hidden from browsing for anyone outside " + ns.TeamName + ", but still pullable as before."
	}
	s.redirect(w, r, "/r/"+repo.Name, msg)
}

func (s *Server) handleDeleteTag(w http.ResponseWriter, r *http.Request) {
	repo, _, access, ok := s.loadRepo(w, r, r.FormValue("repo"))
	if !ok {
		return
	}
	if !access.Delete {
		s.forbidden(w, r)
		return
	}
	tagName := r.FormValue("tag")
	tags, err := s.Store.ListTags(r.Context(), repo.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var tag *store.Tag
	for _, t := range tags {
		if t.Name == tagName {
			tag = t
		}
	}
	if tag == nil || tag.Digest == "" {
		s.notFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	if err := s.Registry.DeleteManifest(ctx, repo.Name, tag.Digest); err != nil && !errors.Is(err, registry.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	n, _ := s.Store.DeleteTagsByDigest(r.Context(), repo.ID, tag.Digest)
	s.Store.Audit(r.Context(), currentUser(r).Username, "tag.delete", repo.Name+":"+tagName, tag.Digest)
	s.redirect(w, r, "/r/"+repo.Name, "Deleted "+tag.Digest+" ("+pluralTags(n)+").")
}

func pluralTags(n int64) string {
	if n == 1 {
		return "1 tag"
	}
	return fmt.Sprintf("%d tags", n)
}
