package auth

import (
	"net/netip"
	"time"
)

// Login rate limit. An attempt counts as a failure from the moment it starts,
// so attempts sent at once cannot all pass the check before any of them has
// failed; a right password takes its count back.
//
// The ipFreeFails-th failure from an address, and every one after it, locks
// the address out, for ipBaseLock at first and twice as long each time up to
// ipMaxLock. Once globalFails failures from all addresses together fall
// within globalWindow, every further attempt waits globalDelay before its
// password is checked. That slows guessing from many addresses at once
// without locking out the admin, who still gets in with the right password.
//
// A successful login takes back only the failures from its address that
// named the same user, so logging in as oneself does not clear the guesses
// at another user's password from there.
//
// An address here is an IPv4 address, or the /64 of an IPv6 one: a host
// given a /64 can pick any address in it.
//
// Attempts from all addresses together reach the password check at most
// globalTries times per globalTriesPer. Any more are refused unchecked, a
// right password too, and count as no failure. That bounds how fast many
// addresses can guess, and how long the password checks queued by them can
// make a right password wait.
const (
	ipFreeFails  = 5
	ipBaseLock   = time.Minute
	ipMaxLock    = 15 * time.Minute
	ipForget     = time.Hour
	globalFails  = 20
	globalWindow = 15 * time.Minute
	globalDelay  = time.Second

	globalTries    = 10
	globalTriesPer = time.Second
)

type ipState struct {
	fails int
	// byUser splits fails by the username each attempt named.
	byUser    map[string]int
	lockUntil time.Time
	last      time.Time
}

// limiter is guarded by Manager.mu.
type limiter struct {
	ips    map[string]*ipState
	recent []time.Time // failures within globalWindow, oldest first
	tries  []time.Time // attempts let through within globalTriesPer, oldest first
}

// attempt is one attempt counted by reserve, until failed or passed settles it.
type attempt struct {
	ip    string
	user  string
	at    time.Time
	state *ipState
	// lock is how long the lock this attempt started lasts, 0 if it started none.
	lock     time.Duration
	prevLock time.Time
	// slow is set past the global threshold: the caller waits globalDelay.
	slow bool
}

func newLimiter() *limiter { return &limiter{ips: make(map[string]*ipState)} }

func (l *limiter) prune(now time.Time) {
	i := 0
	for i < len(l.recent) && now.Sub(l.recent[i]) >= globalWindow {
		i++
	}
	l.recent = l.recent[i:]
	i = 0
	for i < len(l.tries) && now.Sub(l.tries[i]) >= globalTriesPer {
		i++
	}
	l.tries = l.tries[i:]
	for ip, s := range l.ips {
		if now.Sub(s.last) > ipForget && now.After(s.lockUntil) {
			delete(l.ips, ip)
		}
	}
}

// reserve counts an attempt from ip at user's password as a failure, or
// returns false while ip is locked out or the attempts from all addresses
// are at globalTries.
func (l *limiter) reserve(ip, user string, now time.Time) (*attempt, bool) {
	l.prune(now)
	ip = limitKey(ip)
	s := l.ips[ip]
	if s != nil && now.Before(s.lockUntil) {
		return nil, false
	}
	if len(l.tries) >= globalTries {
		return nil, false
	}
	l.tries = append(l.tries, now)
	a := &attempt{ip: ip, user: user, at: now, slow: len(l.recent) >= globalFails}
	l.recent = append(l.recent, now)
	if s == nil {
		s = &ipState{byUser: make(map[string]int)}
		l.ips[ip] = s
	}
	a.state = s
	s.fails++
	s.byUser[user]++
	s.last = now
	if over := s.fails - ipFreeFails; over >= 0 {
		a.lock = min(ipBaseLock<<min(over, 4), ipMaxLock) // 1, 2, 4, 8, then 15 minutes
		a.prevLock = s.lockUntil
		s.lockUntil = now.Add(a.lock)
	}
	return a, true
}

// failed settles a as a failure. A lock it started runs from now, when the
// password turned out wrong, not from when the attempt began.
func (l *limiter) failed(a *attempt, now time.Time) {
	s := a.state
	if l.ips[a.ip] != s {
		return
	}
	s.last = now
	if a.lock > 0 && s.lockUntil.Equal(a.at.Add(a.lock)) {
		s.lockUntil = now.Add(a.lock)
	}
}

// passed takes back the failure that a counted.
func (l *limiter) passed(a *attempt) {
	for i := len(l.recent) - 1; i >= 0; i-- {
		if l.recent[i].Equal(a.at) {
			l.recent = append(l.recent[:i], l.recent[i+1:]...)
			break
		}
	}
	s := a.state
	if l.ips[a.ip] != s {
		return
	}
	if s.byUser[a.user] > 0 {
		s.fails--
		s.byUser[a.user]--
		if s.byUser[a.user] == 0 {
			delete(s.byUser, a.user)
		}
	}
	if a.lock > 0 && s.lockUntil.Equal(a.at.Add(a.lock)) {
		s.lockUntil = a.prevLock
	}
}

// succeed takes back the failures from ip that named user, after user logged
// in from there. The address is forgotten once no failure is left.
func (l *limiter) succeed(ip, user string) {
	ip = limitKey(ip)
	s := l.ips[ip]
	if s == nil {
		return
	}
	s.fails -= s.byUser[user]
	delete(s.byUser, user)
	if s.fails <= 0 {
		delete(l.ips, ip)
	}
}

// RetryAfter is how long ip must wait before its next login is accepted:
// until its lock ends, or else until the attempts from all addresses leave
// room for one more.
func (m *Manager) RetryAfter(ip string) time.Duration {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.limit
	l.prune(now)
	if s := l.ips[limitKey(ip)]; s != nil && now.Before(s.lockUntil) {
		return s.lockUntil.Sub(now)
	}
	if len(l.tries) >= globalTries {
		return l.tries[0].Add(globalTriesPer).Sub(now)
	}
	return 0
}

// limitKey is what the failures from ip count against: an IPv4 address
// itself, written as IPv4 even when it came as IPv6, or the /64 of an IPv6
// address. A string that is no address counts as itself.
func limitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.WithZone("").Unmap()
	if a.Is4() {
		return a.String()
	}
	return netip.PrefixFrom(a, 64).Masked().String()
}
