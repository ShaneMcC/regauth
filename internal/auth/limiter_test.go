package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShaneMcC/regauth/internal/store"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time      { return c.t }
func (c *fakeClock) add(d time.Duration) { c.t = c.t.Add(d) }
func addr(s string) netip.Addr           { return netip.MustParseAddr(s) }
func newLimiter(c *fakeClock) *Limiter {
	return &Limiter{MaxFailures: 3, Window: time.Minute, Lockout: time.Minute, MaxLockout: 10 * time.Minute, now: c.now}
}

func TestLimiterLocksOutAndEscalates(t *testing.T) {
	c := &fakeClock{t: time.Unix(1e9, 0)}
	l := newLimiter(c)
	var locked []string
	l.OnLockout = func(ip string, _ time.Time, _ string) { locked = append(locked, ip) }
	ip := addr("203.0.113.9")

	for range 2 {
		l.Fail(ip, "bob")
	}
	if ok, _ := l.Allow(ip); !ok {
		t.Fatal("locked out before reaching MaxFailures")
	}
	l.Fail(ip, "bob")
	if ok, wait := l.Allow(ip); ok || wait != time.Minute {
		t.Fatalf("Allow after 3 failures = %v, %v; want locked for 1m", ok, wait)
	}
	if len(locked) != 1 || locked[0] != "203.0.113.9/32" {
		t.Fatalf("OnLockout calls = %v", locked)
	}
	// Other clients are unaffected.
	if ok, _ := l.Allow(addr("203.0.113.10")); !ok {
		t.Fatal("unrelated client locked out")
	}

	c.add(61 * time.Second)
	if ok, _ := l.Allow(ip); !ok {
		t.Fatal("still locked after lockout expired")
	}
	// Second lockout doubles.
	for range 3 {
		l.Fail(ip, "bob")
	}
	if _, wait := l.Allow(ip); wait != 2*time.Minute {
		t.Fatalf("second lockout = %v, want 2m", wait)
	}
	if info := l.List(); len(info) != 1 || info[0].Strikes != 2 || info[0].LastUser != "bob" {
		t.Fatalf("List = %+v", info)
	}
	if !l.Unlock("203.0.113.9/32") {
		t.Fatal("Unlock failed")
	}
	if ok, _ := l.Allow(ip); !ok {
		t.Fatal("still locked after Unlock")
	}
}

func TestLimiterFailuresExpireAndSuccessResets(t *testing.T) {
	c := &fakeClock{t: time.Unix(1e9, 0)}
	l := newLimiter(c)
	ip := addr("198.51.100.1")
	l.Fail(ip, "a")
	l.Fail(ip, "a")
	c.add(2 * time.Minute) // outside the window
	l.Fail(ip, "a")
	if ok, _ := l.Allow(ip); !ok {
		t.Fatal("failures outside the window counted")
	}
	l.Fail(ip, "a")
	l.Succeed(ip)
	l.Fail(ip, "a")
	if ok, _ := l.Allow(ip); !ok {
		t.Fatal("success didn't reset failures")
	}
}

func TestLimiterIPv6GroupsBy64AndAllowlist(t *testing.T) {
	c := &fakeClock{t: time.Unix(1e9, 0)}
	l := newLimiter(c)
	l.Allowlist = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	l.Fail(addr("2001:db8:1:2::1"), "x")
	l.Fail(addr("2001:db8:1:2::2"), "x")
	l.Fail(addr("2001:db8:1:2:ffff::3"), "x")
	if ok, _ := l.Allow(addr("2001:db8:1:2::99")); ok {
		t.Fatal("rotating addresses within a /64 avoided the lockout")
	}
	if ok, _ := l.Allow(addr("2001:db8:1:3::1")); !ok {
		t.Fatal("neighbouring /64 locked out")
	}
	for range 10 {
		l.Fail(addr("192.0.2.5"), "x")
	}
	if ok, _ := l.Allow(addr("192.0.2.5")); !ok {
		t.Fatal("allowlisted client locked out")
	}
}

func TestLimiterRate(t *testing.T) {
	c := &fakeClock{t: time.Unix(1e9, 0)}
	l := &Limiter{Rate: 2, Burst: 3, now: c.now}
	ip := addr("203.0.113.1")
	for i := range 3 {
		if ok, _ := l.Allow(ip); !ok {
			t.Fatalf("attempt %d within burst refused", i)
		}
	}
	ok, wait := l.Allow(ip)
	if ok || wait != 500*time.Millisecond {
		t.Fatalf("over burst: %v, %v", ok, wait)
	}
	c.add(500 * time.Millisecond)
	if ok, _ := l.Allow(ip); !ok {
		t.Fatal("token not refilled")
	}
}

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, tc := range []struct {
		remote, xff, want string
	}{
		{"203.0.113.5:1234", "", "203.0.113.5"},
		// Untrusted peers can't spoof.
		{"203.0.113.5:1234", "1.2.3.4", "203.0.113.5"},
		// Trusted proxy: rightmost untrusted hop.
		{"10.0.0.2:1234", "198.51.100.7", "198.51.100.7"},
		{"10.0.0.2:1234", "6.6.6.6, 198.51.100.7", "198.51.100.7"},
		{"10.0.0.2:1234", "198.51.100.7, 10.0.0.9", "198.51.100.7"},
		{"10.0.0.2:1234", "", "10.0.0.2"},
		{"[::ffff:203.0.113.5]:1", "", "203.0.113.5"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := ClientIP(r, trusted); got.String() != tc.want {
			t.Errorf("ClientIP(%s, xff %q) = %s, want %s", tc.remote, tc.xff, got, tc.want)
		}
	}
}

func TestAuthenticatorCacheInvalidation(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pw, _ := HashPassword("password-one")
	u := &store.User{Username: "builder", PasswordHash: pw, Enabled: true}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	plain, hash, _ := NewAppToken()
	tok := &store.AppToken{UserID: u.ID, Name: "ci", TokenHash: hash}
	if err := st.CreateAppToken(ctx, tok); err != nil {
		t.Fatal(err)
	}
	a := &Authenticator{Store: st, CacheTTL: time.Minute}
	ip := addr("203.0.113.1")
	for _, secret := range []string{"password-one", plain} {
		for range 2 { // second call is served from the cache
			if _, err := a.CheckFrom(ctx, ip, "builder", secret); err != nil {
				t.Fatalf("CheckFrom(%q): %v", secret, err)
			}
		}
	}
	// Password change and token revocation take effect despite the cache.
	pw2, _ := HashPassword("password-two")
	_ = st.SetPassword(ctx, u.ID, pw2)
	_ = st.DeleteAppToken(ctx, u.ID, tok.ID)
	for _, secret := range []string{"password-one", plain} {
		if _, err := a.CheckFrom(ctx, ip, "builder", secret); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("stale secret %q accepted: %v", secret, err)
		}
	}
	// Disabling the user does too.
	if _, err := a.CheckFrom(ctx, ip, "builder", "password-two"); err != nil {
		t.Fatal(err)
	}
	u.Enabled = false
	_ = st.UpdateUser(ctx, u)
	if _, err := a.CheckFrom(ctx, ip, "builder", "password-two"); err == nil {
		t.Error("disabled user accepted from cache")
	}
}

func TestTokenEndpointLockout(t *testing.T) {
	h := newFixture(t).h
	h.Auth.Limiter = &Limiter{MaxFailures: 2, Window: time.Minute, Lockout: time.Minute, MaxLockout: time.Hour}
	get := func(user, pass string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/v2/token?service="+h.Issuer.Service, nil)
		r.RemoteAddr = "203.0.113.50:5555"
		r.SetBasicAuth(user, pass)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for range 2 {
		if w := get("nobody", "guess"); w.Code != http.StatusUnauthorized {
			t.Fatalf("bad creds: %d", w.Code)
		}
	}
	w := get("nobody", "guess")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("after lockout: %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
}

func TestWritesBlockedLimitsToPull(t *testing.T) {
	f := newFixture(t)
	blocked := true
	f.h.WritesBlocked = func() (bool, string) { return blocked, "registry looks faulty" }
	admin := f.admin
	req := ParseScopes([]string{"repository:priv/app:pull,push,delete"})
	got, err := f.h.Authorize(context.Background(), admin, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || strings.Join(got[0].Actions, ",") != "pull" {
		t.Fatalf("blocked: granted %+v, want pull only", got)
	}
	blocked = false
	got, _ = f.h.Authorize(context.Background(), admin, req)
	if len(got) != 1 || len(got[0].Actions) != 3 {
		t.Fatalf("unblocked: granted %+v", got)
	}
}
