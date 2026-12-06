package auth

import "time"

// Login rate limit. The ipFreeFails-th failure from an address, and every
// one after it, locks the address out, for ipBaseLock at first and twice as long
// each time up to ipMaxLock. Across all addresses at most globalFails
// failures are accepted per globalWindow, which bounds guessing from many
// addresses at once.
const (
	ipFreeFails  = 5
	ipBaseLock   = time.Minute
	ipMaxLock    = 15 * time.Minute
	ipForget     = time.Hour
	globalFails  = 20
	globalWindow = 15 * time.Minute
)

type ipState struct {
	fails     int
	lockUntil time.Time
	last      time.Time
}

// limiter is guarded by Manager.mu.
type limiter struct {
	ips    map[string]*ipState
	recent []time.Time // failures within globalWindow, oldest first
}

func newLimiter() *limiter { return &limiter{ips: make(map[string]*ipState)} }

func (l *limiter) prune(now time.Time) {
	i := 0
	for i < len(l.recent) && now.Sub(l.recent[i]) >= globalWindow {
		i++
	}
	l.recent = l.recent[i:]
	for ip, s := range l.ips {
		if now.Sub(s.last) > ipForget && now.After(s.lockUntil) {
			delete(l.ips, ip)
		}
	}
}

func (l *limiter) allow(ip string, now time.Time) bool {
	l.prune(now)
	if len(l.recent) >= globalFails {
		return false
	}
	s := l.ips[ip]
	return s == nil || !now.Before(s.lockUntil)
}

func (l *limiter) fail(ip string, now time.Time) {
	l.recent = append(l.recent, now)
	s := l.ips[ip]
	if s == nil {
		s = &ipState{}
		l.ips[ip] = s
	}
	s.fails++
	s.last = now
	if over := s.fails - ipFreeFails; over >= 0 {
		lock := ipBaseLock << min(over, 4) // 1, 2, 4, 8, then 15 minutes
		s.lockUntil = now.Add(min(lock, ipMaxLock))
	}
}

func (l *limiter) succeed(ip string) { delete(l.ips, ip) }

// RetryAfter is how long ip must wait before its next login is accepted.
func (m *Manager) RetryAfter(ip string) time.Duration {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.limit
	l.prune(now)
	var d time.Duration
	if s := l.ips[ip]; s != nil && now.Before(s.lockUntil) {
		d = s.lockUntil.Sub(now)
	}
	if len(l.recent) >= globalFails {
		d = max(d, globalWindow-now.Sub(l.recent[0]))
	}
	return d
}
