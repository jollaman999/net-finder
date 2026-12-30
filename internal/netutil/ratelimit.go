package netutil

import (
	"context"
	"sync"
	"time"

	"net-finder/internal/logx"
)

// Limiter is a simple token-bucket rate limiter. It caps the rate of outbound
// probes so the scanner never bursts hard enough to trip switch storm-control
// or Dynamic ARP Inspection (DAI) thresholds. The tokens are counted from the
// time passed when one is asked for, so a limiter nobody uses costs nothing.
type Limiter struct {
	burst    int
	turn     chan struct{} // held by the one caller that waits for the next token
	stop     chan struct{}
	stopOnce sync.Once
	changed  chan struct{} // wakes the caller holding turn after SetRate

	mu     sync.Mutex
	perSec int
	tokens int
	last   time.Time // up to when tokens are credited
	credit refill
}

// NewLimiter creates a limiter permitting perSec operations per second with a
// small burst allowance. perSec <= 0 returns nil (unlimited). The rate can be
// changed later with SetRate (the burst allowance stays fixed at creation).
func NewLimiter(perSec int) *Limiter {
	if perSec <= 0 {
		return nil
	}
	return &Limiter{
		burst:   max(perSec/5, 1),
		turn:    make(chan struct{}, 1),
		stop:    make(chan struct{}),
		changed: make(chan struct{}, 1),
		perSec:  perSec,
		last:    time.Now(),
	}
}

// refillLocked credits the tokens of the time passed since the last call. The
// caller holds mu.
func (l *Limiter) refillLocked() {
	now := time.Now()
	l.tokens = min(l.tokens+l.credit.add(now.Sub(l.last), l.perSec, l.burst), l.burst)
	l.last = now
}

// take takes a token and returns 0, or returns how long to wait before one
// can be there.
func (l *Limiter) take() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refillLocked()
	if l.tokens > 0 {
		l.tokens--
		return 0
	}
	return waitInterval(l.perSec)
}

// refill turns elapsed time into whole tokens at a rate, carrying the fraction
// of a token left over to the next call. Going by the time that really passed,
// rather than by the number of ticks, keeps the rate when a tick comes late.
type refill struct {
	frac int64 // part of a token owed, in units of 1/1e9 token
}

// add credits elapsed at perSec tokens a second and returns the whole tokens
// owed, at most limit (the bucket size): a bucket cannot hold more than that,
// however long the refill was held up.
func (r *refill) add(elapsed time.Duration, perSec, limit int) int {
	if perSec < 1 {
		perSec = 1
	}
	if elapsed < 0 {
		elapsed = 0
	}
	// More than fills the bucket, and would overflow below for a long one.
	if elapsed > time.Duration(limit/perSec+1)*time.Second {
		r.frac = 0
		return limit
	}
	owed := r.frac + int64(elapsed)*int64(perSec)
	n := owed / int64(time.Second)
	r.frac = owed % int64(time.Second)
	if n >= int64(limit) {
		r.frac = 0
		return limit
	}
	return int(n)
}

// waitInterval is how long to wait for the next token at a rate: the time one
// takes, but no less than 1ms, since a finer wait would be throttled by timer
// resolution. A 1ms wait then brings however many tokens that time is worth.
func waitInterval(perSec int) time.Duration {
	return max(time.Second/time.Duration(max(perSec, 1)), time.Millisecond)
}

// SetRate changes the refill rate (operations/sec) of a limiter in place. A
// nil limiter is a no-op.
func (l *Limiter) SetRate(perSec int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.refillLocked()
	l.perSec = max(perSec, 1)
	l.mu.Unlock()
	select {
	case l.changed <- struct{}{}:
	default:
	}
}

// Acquire blocks until the limiter permits one operation. A nil limiter is a
// no-op (unlimited).
func (l *Limiter) Acquire() {
	_ = l.AcquireContext(context.Background())
}

// AcquireContext blocks until the limiter permits one operation or ctx is done,
// whichever comes first. When ctx is done it returns ctx.Err() and leaves the
// tokens to other callers. A nil limiter is a no-op (unlimited).
func (l *Limiter) AcquireContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l == nil {
		return nil
	}
	// The callers take turns, so one timer runs however many wait.
	select {
	case l.turn <- struct{}{}:
	case <-l.stop:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-l.turn }()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		wait := l.take()
		if wait == 0 {
			return nil
		}
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-l.changed:
		case <-l.stop:
			t.Stop()
			return nil
		case <-ctx.Done():
		}
		t.Stop()
	}
}

// Stop lets every waiting and later caller through without a token.
func (l *Limiter) Stop() {
	if l == nil {
		return
	}
	l.stopOnce.Do(func() { close(l.stop) })
}

// Process-wide limiters shared by every send path. Two classes because their
// safe thresholds differ wildly: ARP/broadcast must stay under DAI limits
// (often ~15 pps/port), while routed TCP/ICMP probes can go somewhat faster.
var (
	limiterMu       sync.RWMutex
	arpLimiter      *Limiter
	probeLimiter    *Limiter
	portScanLimiter *Limiter
	synScanLimiter  *Limiter
)

// SetARPRate configures the global ARP send rate (packets/sec). Keep this low
// (default 10) to stay under Dynamic ARP Inspection thresholds. n <= 0 disables.
func SetARPRate(perSec int) {
	limiterMu.Lock()
	defer limiterMu.Unlock()
	arpLimiter.Stop()
	arpLimiter = NewLimiter(perSec)
}

// probeRateLimit gives the highest probe rate the host can take; tests swap it.
var probeRateLimit = ConntrackSafeProbeRate

// SetProbeRate configures the global rate for routed probes and port-scan
// connections (packets/sec). n <= 0 disables. A rate above
// ConntrackSafeProbeRate is lowered to it, because every probe holds a
// conntrack entry; the setting itself is left as it is.
func SetProbeRate(perSec int) {
	perSec = capProbeRate(perSec)
	limiterMu.Lock()
	defer limiterMu.Unlock()
	probeLimiter.Stop()
	probeLimiter = NewLimiter(perSec)
}

func capProbeRate(perSec int) int {
	limit, why := probeRateLimit()
	if limit > 0 && perSec > limit {
		logx.Warnf("Lowering the probe rate from %d to %d a second so the probes cannot fill the conntrack table (%s)", perSec, limit, why)
		return limit
	}
	return perSec
}

// SetPortScanRate configures the global rate for the full TCP port-scan sweep
// (packets/sec). Kept lower than the general probe rate because a 1-65535 sweep
// against a single host is a classic port-scan signature. n <= 0 disables.
func SetPortScanRate(perSec int) {
	limiterMu.Lock()
	defer limiterMu.Unlock()
	portScanLimiter.Stop()
	portScanLimiter = NewLimiter(perSec)
}

// PortScanSetRate adjusts the running port-scan limiter's rate in place (used by
// the adaptive controller). n <= 0 is treated as 1.
func PortScanSetRate(perSec int) {
	limiterMu.RLock()
	l := portScanLimiter
	limiterMu.RUnlock()
	l.SetRate(perSec)
}

// SetSYNScanRate configures the global SYN-scan send rate (packets/sec). This can
// run much higher than the connect-scan rate because SYN scanning never blocks
// waiting per port. n <= 0 disables (unlimited).
func SetSYNScanRate(perSec int) {
	limiterMu.Lock()
	defer limiterMu.Unlock()
	synScanLimiter.Stop()
	synScanLimiter = NewLimiter(perSec)
}

// SYNScanAcquire blocks until the global SYN-scan limiter permits one send.
func SYNScanAcquire() {
	limiterMu.RLock()
	l := synScanLimiter
	limiterMu.RUnlock()
	l.Acquire()
}

// ARPAcquire blocks until the global ARP limiter permits one send.
func ARPAcquire() {
	limiterMu.RLock()
	l := arpLimiter
	limiterMu.RUnlock()
	l.Acquire()
}

// acquireUnheld takes a token of l, and waits while sends are held.
func acquireUnheld(ctx context.Context, l *Limiter) error {
	if err := l.AcquireContext(ctx); err != nil {
		return err
	}
	if !WaitSends(ctx.Done()) {
		return ctx.Err()
	}
	return nil
}

// ARPAcquireContext blocks until the global ARP limiter permits one send or
// ctx is done. A done ctx returns its error without taking a token.
func ARPAcquireContext(ctx context.Context) error {
	limiterMu.RLock()
	l := arpLimiter
	limiterMu.RUnlock()
	return acquireUnheld(ctx, l)
}

// PortScanAcquire blocks until the global port-scan limiter permits one send.
func PortScanAcquire() {
	limiterMu.RLock()
	l := portScanLimiter
	limiterMu.RUnlock()
	l.Acquire()
}

// ProbeAcquire blocks until the global probe limiter permits one send.
func ProbeAcquire() {
	limiterMu.RLock()
	l := probeLimiter
	limiterMu.RUnlock()
	l.Acquire()
}

// ProbeAcquireContext blocks until the global probe limiter permits one send or
// ctx is done. A done ctx returns its error without taking a token.
func ProbeAcquireContext(ctx context.Context) error {
	limiterMu.RLock()
	l := probeLimiter
	limiterMu.RUnlock()
	return acquireUnheld(ctx, l)
}
