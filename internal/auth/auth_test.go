package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/ShaneMcC/regauth/internal/store"
)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func cheapHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

func addUser(t *testing.T, s *store.Store, name, pw string, admin, enabled bool) *store.User {
	t.Helper()
	u := &store.User{Username: name, Admin: admin, Enabled: enabled}
	if pw != "" {
		u.PasswordHash = cheapHash(t, pw)
	}
	if err := s.CreateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

func addTeam(t *testing.T, s *store.Store, name string) *store.Team {
	t.Helper()
	tm := &store.Team{Name: name}
	if err := s.CreateTeam(context.Background(), tm); err != nil {
		t.Fatal(err)
	}
	return tm
}

func addNS(t *testing.T, s *store.Store, name string, teamID int64, vis store.Visibility, global bool) *store.Namespace {
	t.Helper()
	n := &store.Namespace{Name: name, TeamID: teamID, Visibility: vis, Global: global}
	if err := s.CreateNamespace(context.Background(), n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPolicyNamespace(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	p := &Policy{Store: s}
	team := addTeam(t, s, "team")

	users := map[string]*store.User{
		"anon":        nil,
		"admin":       addUser(t, s, "admin", "", true, true),
		"owner":       addUser(t, s, "owner", "", false, true),
		"contributor": addUser(t, s, "contributor", "", false, true),
		"viewer":      addUser(t, s, "viewer", "", false, true),
		"outsider":    addUser(t, s, "outsider", "", false, true),
		"disabled":    addUser(t, s, "disabled", "", false, false),
		"disabledadm": addUser(t, s, "disabledadm", "", true, false),
	}
	for name, role := range map[string]store.Role{"owner": store.RoleOwner, "contributor": store.RoleContributor, "viewer": store.RoleViewer, "disabled": store.RoleOwner} {
		if err := s.SetTeamMember(ctx, team.ID, users[name].ID, role); err != nil {
			t.Fatal(err)
		}
	}

	type exp struct{ pull, push, del, manage bool }
	none := exp{}
	pullOnly := exp{pull: true}
	contrib := exp{pull: true, push: true}
	all := exp{true, true, true, true}

	cases := []struct {
		vis    store.Visibility
		global bool
		want   map[string]exp
	}{
		{store.VisibilityPrivate, false, map[string]exp{
			"anon": none, "admin": all, "owner": all, "contributor": contrib, "viewer": pullOnly,
			"outsider": none, "disabled": none, "disabledadm": none}},
		{store.VisibilityProtected, false, map[string]exp{
			"anon": none, "admin": all, "owner": all, "contributor": contrib, "viewer": pullOnly,
			"outsider": pullOnly, "disabled": none, "disabledadm": none}},
		{store.VisibilityPublic, false, map[string]exp{
			"anon": pullOnly, "admin": all, "owner": all, "contributor": contrib, "viewer": pullOnly,
			"outsider": pullOnly, "disabled": pullOnly, "disabledadm": pullOnly}},
		// The global namespace is no different (Portus let any logged-in user pull).
		{store.VisibilityPrivate, true, map[string]exp{
			"anon": none, "admin": all, "owner": all, "contributor": contrib, "viewer": pullOnly,
			"outsider": none, "disabled": none, "disabledadm": none}},
	}
	for _, c := range cases {
		ns := &store.Namespace{ID: 1, TeamID: team.ID, Visibility: c.vis, Global: c.global}
		for uname, want := range c.want {
			a, err := p.Namespace(ctx, users[uname], ns)
			if err != nil {
				t.Fatal(err)
			}
			got := exp{a.Pull, a.Push, a.Delete, a.Manage}
			if got != want {
				t.Errorf("vis=%s global=%v user=%s: got %+v want %+v", c.vis, c.global, uname, got, want)
			}
		}
	}

	if !p.CanManageTeam(ctx, users["owner"], team.ID) || !p.CanManageTeam(ctx, users["admin"], team.ID) {
		t.Error("owner/admin should manage team")
	}
	if p.CanManageTeam(ctx, users["contributor"], team.ID) || p.CanManageTeam(ctx, nil, team.ID) {
		t.Error("contributor/anon should not manage team")
	}
}

func TestParseScopes(t *testing.T) {
	got := ParseScopes([]string{
		"repository:team/nested/backend:pull,push",
		"registry:catalog:* repository:public/app:pull",
		"garbage",
		"repository::pull",
		"repository:name:",
		":name:pull",
		"",
		"repository(plugin):foo/bar:pull",
	})
	want := []ResourceActions{
		{Type: "repository", Name: "team/nested/backend", Actions: []string{"pull", "push"}},
		{Type: "registry", Name: "catalog", Actions: []string{"*"}},
		{Type: "repository", Name: "public/app", Actions: []string{"pull"}},
		{Type: "repository", Name: "name", Actions: []string{""}},
		{Type: "repository(plugin)", Name: "foo/bar", Actions: []string{"pull"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseScopes:\n got  %+v\n want %+v", got, want)
	}
}

type fixture struct {
	s                                       *store.Store
	h                                       *TokenHandler
	admin, owner, contributor, viewer, outs *store.User
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	s := newStore(t)
	ctx := context.Background()
	dir := t.TempDir()
	iss, err := LoadOrCreateIssuer(filepath.Join(dir, "k"), filepath.Join(dir, "c"), "registry.example", "registry.example", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{s: s}
	f.h = &TokenHandler{Auth: &Authenticator{Store: s}, Policy: &Policy{Store: s}, Issuer: iss, Store: s}
	team := addTeam(t, s, "team")
	f.admin = addUser(t, s, "admin", "adminpw", true, true)
	f.owner = addUser(t, s, "owner", "ownerpw", false, true)
	f.contributor = addUser(t, s, "contributor", "contribpw", false, true)
	f.viewer = addUser(t, s, "viewer", "viewerpw", false, true)
	f.outs = addUser(t, s, "outsider", "outpw", false, true)
	_ = s.SetTeamMember(ctx, team.ID, f.owner.ID, store.RoleOwner)
	_ = s.SetTeamMember(ctx, team.ID, f.contributor.ID, store.RoleContributor)
	_ = s.SetTeamMember(ctx, team.ID, f.viewer.ID, store.RoleViewer)
	addNS(t, s, "", team.ID, store.VisibilityPrivate, true)
	addNS(t, s, "priv", team.ID, store.VisibilityPrivate, false)
	addNS(t, s, "pub", team.ID, store.VisibilityPublic, false)
	return f
}

func TestAuthorize(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	authz := func(u *store.User, scopes ...string) []ResourceActions {
		t.Helper()
		got, err := f.h.Authorize(ctx, u, ParseScopes(scopes))
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	ra := func(typ, name string, acts ...string) ResourceActions {
		return ResourceActions{Type: typ, Name: name, Actions: acts}
	}
	cases := []struct {
		name   string
		user   *store.User
		scopes []string
		want   []ResourceActions
	}{
		{"merge duplicate scopes", f.contributor,
			[]string{"repository:priv/app:pull", "repository:priv/app:push", "repository:priv/app:pull"},
			[]ResourceActions{ra("repository", "priv/app", "pull", "push")}},
		{"unknown namespace dropped", f.admin, []string{"repository:nope/app:pull,push"}, nil},
		{"malformed names dropped", f.admin, []string{"repository:pub/../priv/app:pull", "repository:Priv/app:pull",
			"repository:priv//app:pull", "repository:priv/app/:pull"}, nil},
		{"private global namespace denied to outsider", f.outs, []string{"repository:app:pull,push"}, nil},
		{"global namespace viewer pull only", f.viewer,
			[]string{"repository:app:pull,push"}, []ResourceActions{ra("repository", "app", "pull")}},
		{"global namespace contributor push", f.contributor,
			[]string{"repository:app:pull,push"}, []ResourceActions{ra("repository", "app", "pull", "push")}},
		{"star for owner", f.owner, []string{"repository:priv/app:*"}, []ResourceActions{ra("repository", "priv/app", "*")}},
		{"star for admin", f.admin, []string{"repository:priv/app:*"}, []ResourceActions{ra("repository", "priv/app", "*")}},
		{"star denied contributor", f.contributor, []string{"repository:priv/app:*,delete"}, nil},
		{"delete for owner", f.owner, []string{"repository:priv/app:delete"}, []ResourceActions{ra("repository", "priv/app", "delete")}},
		{"catalog admin", f.admin, []string{"registry:catalog:*"}, []ResourceActions{ra("registry", "catalog", "*")}},
		{"catalog non-admin", f.owner, []string{"registry:catalog:*"}, nil},
		{"catalog anon", nil, []string{"registry:catalog:*"}, nil},
		{"plugin type prefix", f.viewer, []string{"repository(plugin):priv/app:pull,push"},
			[]ResourceActions{ra("repository(plugin)", "priv/app", "pull")}},
		{"anon public pull only", nil, []string{"repository:pub/app:pull,push", "repository:priv/app:pull"},
			[]ResourceActions{ra("repository", "pub/app", "pull")}},
		{"unknown type dropped", f.admin, []string{"foo:bar:pull"}, nil},
		{"nested repo name", f.viewer, []string{"repository:priv/a/b/c:pull"}, []ResourceActions{ra("repository", "priv/a/b/c", "pull")}},
	}
	for _, c := range cases {
		got := authz(c.user, c.scopes...)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v want %+v", c.name, got, c.want)
		}
	}
}

func TestAuthenticatorCheck(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	a := &Authenticator{Store: s}

	// Portus/Devise-style password hash at cost 10 ($2a$ prefix).
	pwHash, _ := bcrypt.GenerateFromPassword([]byte("s3cret"), 10)
	pwHashA := "$2a$" + string(pwHash)[4:]
	alice := &store.User{Username: "Alice", PasswordHash: pwHashA, Enabled: true}
	if err := s.CreateUser(ctx, alice); err != nil {
		t.Fatal(err)
	}

	// Portus-style app token: BCrypt::Engine.hash_secret(plain, generate_salt)
	// with a $2a$10$ salt — equivalent to a cost-10 bcrypt hash.
	tokHash, _ := bcrypt.GenerateFromPassword([]byte("portus-app-token"), 10)
	tokHashA := "$2a$" + string(tokHash)[4:]
	if err := s.CreateAppToken(ctx, &store.AppToken{UserID: alice.ID, Name: "ci", TokenHash: tokHashA}); err != nil {
		t.Fatal(err)
	}

	disabled := addUser(t, s, "disabled", "pw", false, false)
	_ = disabled

	ok := func(user, secret string) {
		t.Helper()
		u, err := a.Check(ctx, user, secret)
		if err != nil || u.ID != alice.ID {
			t.Errorf("Check(%q, %q) = %v, %v; want alice", user, secret, u, err)
		}
	}
	bad := func(user, secret string) {
		t.Helper()
		if u, err := a.Check(ctx, user, secret); err != ErrInvalidCredentials {
			t.Errorf("Check(%q, %q) = %v, %v; want ErrInvalidCredentials", user, secret, u, err)
		}
	}
	ok("Alice", "s3cret")
	ok("alice", "s3cret")
	ok(" alice ", "s3cret")
	ok("alice", "portus-app-token")
	bad("alice", "wrong")
	bad("alice", "")
	bad("", "s3cret")
	bad("nobody", "s3cret")
	bad("disabled", "pw")

	toks, _ := s.ListAppTokens(ctx, alice.ID)
	if len(toks) != 1 || !toks[0].LastUsedAt.Valid {
		t.Errorf("app token last_used_at not touched: %+v", toks)
	}

	// Web login: password only, not app tokens.
	if _, err := a.CheckPassword(ctx, netip.Addr{}, "alice", "s3cret"); err != nil {
		t.Errorf("CheckPassword: %v", err)
	}
	if _, err := a.CheckPassword(ctx, netip.Addr{}, "alice", "portus-app-token"); err == nil {
		t.Error("CheckPassword accepted an app token")
	}
	if _, err := a.CheckPassword(ctx, netip.Addr{}, "disabled", "pw"); err == nil {
		t.Error("CheckPassword accepted disabled user")
	}
	if _, err := a.CheckPassword(ctx, netip.Addr{}, "nobody", "pw"); err == nil {
		t.Error("CheckPassword accepted unknown user")
	}
}

func TestNewAppTokenAndHashPassword(t *testing.T) {
	plain, hash, err := NewAppToken()
	if err != nil || !strings.HasPrefix(plain, "ra_") || !checkHash(hash, plain) || checkHash(hash, plain+"x") {
		t.Fatalf("NewAppToken: %q %q %v", plain, hash, err)
	}
	h, err := HashPassword("pw")
	if err != nil || !checkHash(h, "pw") || checkHash("", "pw") {
		t.Fatalf("HashPassword: %v", err)
	}
}

var kidRE = regexp.MustCompile(`^[A-Z2-7]{4}(:[A-Z2-7]{4}){11}$`)

func verifyToken(t *testing.T, iss *Issuer, tok string) (*jwt.Token, *claims) {
	t.Helper()
	c := &claims{}
	parsed, err := jwt.ParseWithClaims(tok, c, func(*jwt.Token) (any, error) { return iss.PublicKey(), nil },
		jwt.WithAudience(iss.Service), jwt.WithIssuer(iss.Issuer))
	if err != nil {
		t.Fatalf("verify token: %v", err)
	}
	return parsed, c
}

func TestIssuerGenerated(t *testing.T) {
	dir := t.TempDir()
	kp, cp := filepath.Join(dir, "token.key"), filepath.Join(dir, "token.crt")
	iss, err := LoadOrCreateIssuer(kp, cp, "registry.example", "registry.example", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(kp); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode: %v %v", st, err)
	}
	access := []ResourceActions{{Type: "repository", Name: "public/app", Actions: []string{"pull"}}}
	tok, _, err := iss.Issue("alice", access)
	if err != nil {
		t.Fatal(err)
	}
	parsed, c := verifyToken(t, iss, tok)
	if c.Subject != "alice" || !reflect.DeepEqual(c.Access, access) || c.ExpiresAt == nil || c.NotBefore == nil || c.ID == "" {
		t.Errorf("claims wrong: %+v", c)
	}
	kid, _ := parsed.Header["kid"].(string)
	if !kidRE.MatchString(kid) {
		t.Errorf("kid %q not libtrust format", kid)
	}
	x5c, ok := parsed.Header["x5c"].([]any)
	if !ok || len(x5c) != 1 {
		t.Errorf("x5c header missing: %v", parsed.Header["x5c"])
	}

	// Reloading uses the same key (no regeneration).
	iss2, err := LoadOrCreateIssuer(kp, cp, "registry.example", "registry.example", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if iss2.kid != iss.kid {
		t.Error("reload changed key")
	}

	// Empty access serialises as [] not null.
	tok, _, _ = iss.Issue("", nil)
	parts := strings.Split(tok, ".")
	payload, _ := jwt.NewParser().DecodeSegment(parts[1])
	if !strings.Contains(string(payload), `"access":[]`) {
		t.Errorf("empty access not []: %s", payload)
	}
}

func TestIssuerExistingPKCS1(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "registry.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kp, cp := filepath.Join(dir, "portus.key"), filepath.Join(dir, "portus.crt")
	os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)

	iss, err := LoadOrCreateIssuer(kp, cp, "registry.example.com", "registry.example.com", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := iss.Issue("builder", nil)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := verifyToken(t, iss, tok)
	if parsed.Method.Alg() != "RS256" {
		t.Errorf("alg = %s", parsed.Method.Alg())
	}
	if pk, ok := iss.PublicKey().(*rsa.PublicKey); !ok || pk.N.Cmp(key.N) != 0 {
		t.Error("loaded key does not match")
	}
	want, _ := libtrustKeyID(&key.PublicKey)
	if parsed.Header["kid"] != want {
		t.Errorf("kid = %v want %v", parsed.Header["kid"], want)
	}

	// Only one of the two files present is an error, not a silent regenerate.
	os.Remove(cp)
	if _, err := LoadOrCreateIssuer(kp, cp, "x", "x", time.Minute); err == nil {
		t.Error("expected error with missing cert")
	}
}

func TestTokenEndpoint(t *testing.T) {
	f := newFixture(t)
	srv := httptest.NewServer(f.h)
	defer srv.Close()

	decode := func(resp *http.Response) map[string]any {
		t.Helper()
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	accessOf := func(tok string) []ResourceActions {
		t.Helper()
		_, c := verifyToken(t, f.h.Issuer, tok)
		return c.Access
	}
	q := "?service=registry.example&scope=repository:pub/app:pull,push&scope=repository:priv/app:pull"

	// Anonymous.
	resp, err := http.Get(srv.URL + q)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("anon status %d", resp.StatusCode)
	}
	m := decode(resp)
	tok, _ := m["token"].(string)
	if tok == "" || m["access_token"] != tok || m["expires_in"] != float64(900) {
		t.Fatalf("anon response: %v", m)
	}
	want := []ResourceActions{{Type: "repository", Name: "pub/app", Actions: []string{"pull"}}}
	if got := accessOf(tok); !reflect.DeepEqual(got, want) {
		t.Errorf("anon access %+v", got)
	}

	// Bad credentials.
	req, _ := http.NewRequest("GET", srv.URL+q, nil)
	req.SetBasicAuth("contributor", "wrong")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("bad creds status %d", resp.StatusCode)
	}

	// Non-basic Authorization header.
	req, _ = http.NewRequest("GET", srv.URL+q, nil)
	req.Header.Set("Authorization", "Bearer x")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("bearer status %d", resp.StatusCode)
	}

	// Good credentials, case-insensitive username; sub is canonical.
	req, _ = http.NewRequest("GET", srv.URL+q, nil)
	req.SetBasicAuth("CONTRIBUTOR", "contribpw")
	resp, _ = http.DefaultClient.Do(req)
	m = decode(resp)
	_, c := verifyToken(t, f.h.Issuer, m["token"].(string))
	if c.Subject != "contributor" || len(c.Access) != 2 {
		t.Errorf("auth token claims: %+v", c)
	}

	// Wrong service grants nothing.
	req, _ = http.NewRequest("GET", srv.URL+"?service=other&scope=repository:pub/app:pull", nil)
	req.SetBasicAuth("admin", "adminpw")
	resp, _ = http.DefaultClient.Do(req)
	m = decode(resp)
	if got := accessOf(m["token"].(string)); len(got) != 0 {
		t.Errorf("wrong service granted %+v", got)
	}

	// OAuth2 POST password grant.
	resp, err = http.PostForm(srv.URL, url.Values{
		"grant_type": {"password"}, "username": {"contributor"}, "password": {"contribpw"},
		"service": {"registry.example"}, "scope": {"repository:priv/app:pull,push"}, "client_id": {"buildkit"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("POST status %d", resp.StatusCode)
	}
	m = decode(resp)
	at, _ := m["access_token"].(string)
	if at == "" {
		t.Fatalf("POST response: %v", m)
	}
	want = []ResourceActions{{Type: "repository", Name: "priv/app", Actions: []string{"pull", "push"}}}
	if got := accessOf(at); !reflect.DeepEqual(got, want) {
		t.Errorf("POST access %+v", got)
	}

	// POST bad password.
	resp, _ = http.PostForm(srv.URL, url.Values{"grant_type": {"password"}, "username": {"contributor"}, "password": {"x"}})
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("POST bad creds status %d", resp.StatusCode)
	}

	// Unsupported grant.
	resp, _ = http.PostForm(srv.URL, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}})
	m = decode(resp)
	if resp.StatusCode != 400 || m["error"] != "unsupported_grant_type" {
		t.Errorf("refresh grant: %d %v", resp.StatusCode, m)
	}

	// Other methods.
	req, _ = http.NewRequest("PUT", srv.URL, nil)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != 405 {
		t.Errorf("PUT status %d", resp.StatusCode)
	}
}
