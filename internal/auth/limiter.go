package auth

import (
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Limiter protects credential checks per client IP:
//
//   - a token bucket limits how often an IP may make (expensive, bcrypt)
//     credential checks at all, and
//   - after MaxFailures failed attempts within Window, the IP is locked out
//     for Lockout, doubling on each repeat lockout up to MaxLockout.
//
// IPv6 clients are tracked per /64. There is deliberately no per-account
// lockout: that would let anyone lock a shared CI account out of the
// registry from anywhere.
type Limiter struct {
	MaxFailures int
	Window      time.Duration
	Lockout     time.Duration
	MaxLockout  time.Duration
	Rate        float64 // credential checks per second
	Burst       int
	// Allowlist entries are never rate limited or locked out.
	Allowlist []netip.Prefix
	// OnLockout, if set, is called (without the lock held) when an IP is locked.
	OnLockout func(ip string, until time.Time, username string)

	mu    sync.Mutex
	state map[netip.Prefix]*ipState
	now   func() time.Time
}

type ipState struct {
	failures    []time.Time
	lockedUntil time.Time
	strikes     int
	lastLockout time.Time
	tokens      float64
	lastRefill  time.Time
	lastSeen    time.Time
	lastUser    string
}

// LockInfo describes a client currently locked out or with recent failures.
type LockInfo struct {
	Client      string
	LockedUntil time.Time
	Failures    int
	Strikes     int
	LastUser    string
	LastSeen    time.Time
}

func (l *Limiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

func clientKey(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32)
	}
	p, _ := ip.Prefix(64)
	return p
}

func (l *Limiter) allowlisted(ip netip.Addr) bool {
	for _, p := range l.Allowlist {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

func (l *Limiter) get(key netip.Prefix, now time.Time) *ipState {
	if l.state == nil {
		l.state = map[netip.Prefix]*ipState{}
	}
	st := l.state[key]
	if st == nil {
		st = &ipState{tokens: float64(l.Burst), lastRefill: now}
		l.state[key] = st
	}
	st.lastSeen = now
	return st
}

// Allow reports whether the client may attempt a credential check now. When
// it may not, retryAfter says how long to wait.
func (l *Limiter) Allow(ip netip.Addr) (ok bool, retryAfter time.Duration) {
	if l == nil || !ip.IsValid() || l.allowlisted(ip) {
		return true, 0
	}
	now := l.clock()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.prune(now)
	st := l.get(clientKey(ip), now)
	if now.Before(st.lockedUntil) {
		return false, st.lockedUntil.Sub(now)
	}
	if l.Rate > 0 {
		st.tokens += now.Sub(st.lastRefill).Seconds() * l.Rate
		if st.tokens > float64(l.Burst) {
			st.tokens = float64(l.Burst)
		}
		st.lastRefill = now
		if st.tokens < 1 {
			return false, time.Duration((1 - st.tokens) / l.Rate * float64(time.Second))
		}
		st.tokens--
	}
	return true, 0
}

// Fail records a failed credential check.
func (l *Limiter) Fail(ip netip.Addr, username string) {
	if l == nil || !ip.IsValid() || l.allowlisted(ip) || l.MaxFailures <= 0 {
		return
	}
	now := l.clock()
	key := clientKey(ip)
	l.mu.Lock()
	st := l.get(key, now)
	st.lastUser = username
	cutoff := now.Add(-l.Window)
	kept := st.failures[:0]
	for _, t := range st.failures {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	st.failures = append(kept, now)
	var until time.Time
	if len(st.failures) >= l.MaxFailures {
		// Forgive old strikes after a quiet day.
		if now.Sub(st.lastLockout) > 24*time.Hour {
			st.strikes = 0
		}
		d := l.Lockout << st.strikes
		if d > l.MaxLockout || d <= 0 {
			d = l.MaxLockout
		}
		st.strikes++
		st.lastLockout = now
		st.lockedUntil = now.Add(d)
		st.failures = nil
		until = st.lockedUntil
	}
	l.mu.Unlock()
	if !until.IsZero() && l.OnLockout != nil {
		l.OnLockout(key.String(), until, username)
	}
}

// Succeed clears the client's recent failures (but not its strike count).
func (l *Limiter) Succeed(ip netip.Addr) {
	if l == nil || !ip.IsValid() {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if st := l.state[clientKey(ip)]; st != nil {
		st.failures = nil
	}
}

// Unlock clears a client's lockout and history. client is as reported by List.
func (l *Limiter) Unlock(client string) bool {
	if l == nil {
		return false
	}
	p, err := netip.ParsePrefix(client)
	if err != nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.state[p]; !ok {
		return false
	}
	delete(l.state, p)
	return true
}

// List returns clients that are locked out or have recent failures, most
// recently seen first.
func (l *Limiter) List() []LockInfo {
	if l == nil {
		return nil
	}
	now := l.clock()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []LockInfo
	for k, st := range l.state {
		recent := 0
		for _, t := range st.failures {
			if t.After(now.Add(-l.Window)) {
				recent++
			}
		}
		locked := now.Before(st.lockedUntil)
		if !locked && recent == 0 {
			continue
		}
		info := LockInfo{Client: k.String(), Failures: recent, Strikes: st.strikes, LastUser: st.lastUser, LastSeen: st.lastSeen}
		if locked {
			info.LockedUntil = st.lockedUntil
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// prune drops idle state. Called with l.mu held.
func (l *Limiter) prune(now time.Time) {
	if len(l.state) < 1024 {
		return
	}
	for k, st := range l.state {
		if now.After(st.lockedUntil) && now.Sub(st.lastSeen) > l.Window && now.Sub(st.lastLockout) > 24*time.Hour {
			delete(l.state, k)
		}
	}
}

// ClientIP determines the client address. X-Forwarded-For is only honoured
// when the direct peer is a trusted proxy; the client is then the rightmost
// address in the chain that isn't itself a trusted proxy.
func ClientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peer = peer.Unmap()
	isTrusted := func(a netip.Addr) bool {
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if !isTrusted(peer) {
		return peer
	}
	var hops []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(h, ",")...)
	}
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		client = a.Unmap()
		if !isTrusted(client) {
			break
		}
	}
	return client
}
