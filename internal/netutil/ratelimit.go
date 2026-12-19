package netutil

import (
	"context"
	"sync"
	"time"

	"net-finder/internal/logx"
)

// Limiter is a simple token-bucket rate limiter. It caps the rate of outbound
// probes so the scanner never bursts hard enough to trip switch storm-control
// or Dynamic ARP Inspection (DAI) thresholds.
type Limiter struct {
	tokens chan struct{}
	stop   chan struct{}
	rateCh chan int // requests to change the refill rate at runtime
}

// NewLimiter creates a limiter permitting perSec operations per second with a
// small burst allowance. perSec <= 0 returns nil (unlimited). The rate can be
// changed later with SetRate (the burst allowance stays fixed at creation).
func NewLimiter(perSec int) *Limiter {
	if perSec <= 0 {
		return nil
	}
	burst := perSec / 5
	if burst < 1 {
		burst = 1
	}
	l := &Limiter{
		tokens: make(chan struct{}, burst),
		stop:   make(chan struct{}),
		rateCh: make(chan int, 1),
	}
	go l.run(perSec)
	return l
}

func (l *Limiter) run(perSec int) {
	t := time.NewTicker(tickInterval(perSec))
	defer t.Stop()
	var credit refill
	last := time.Now()
	for {
		select {
		case <-l.stop:
			return
		case n := <-l.rateCh:
			now := time.Now()
			l.release(credit.add(now.Sub(last), perSec, cap(l.tokens)))
			last = now
			perSec = n
			t.Reset(tickInterval(perSec))
		case <-t.C:
			now := time.Now()
			l.release(credit.add(now.Sub(last), perSec, cap(l.tokens)))
			last = now
		}
	}
}

// release offers n tokens to the bucket, dropping those that do not fit.
func (l *Limiter) release(n int) {
	for i := 0; i < n; i++ {
		select {
		case l.tokens <- struct{}{}:
		default:
		}
	}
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
	if elapsed > time.Second {
		elapsed = time.Second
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

// tickInterval picks how often to refill for a target rate: once per token, but
// no more often than every 1ms, since a finer tick would be throttled by timer
// resolution. A 1ms tick then releases however many tokens the time it covered
// is worth.
func tickInterval(perSec int) time.Duration {
	if perSec < 1 {
		perSec = 1
	}
	interval := time.Second / time.Duration(perSec)
	if interval < time.Millisecond {
		return time.Millisecond
	}
	return interval
}

// SetRate changes the refill rate (operations/sec) of a running limiter in
// place. A nil limiter is a no-op.
func (l *Limiter) SetRate(perSec int) {
	if l == nil {
		return
	}
	// Coalesce: keep only the most recent request.
	select {
	case <-l.rateCh:
	default:
	}
	select {
	case l.rateCh <- perSec:
	case <-l.stop:
	}
}

// Acquire blocks until the limiter permits one operation. A nil limiter is a
// no-op (unlimited).
func (l *Limiter) Acquire() {
	if l == nil {
		return
	}
	select {
	case <-l.tokens:
	case <-l.stop:
	}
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
	select {
	case <-l.tokens:
		if err := ctx.Err(); err != nil {
			select {
			case l.tokens <- struct{}{}:
			default:
			}
			return err
		}
		return nil
	case <-l.stop:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stop halts the limiter's refill goroutine.
func (l *Limiter) Stop() {
	if l == nil {
		return
	}
	select {
	case <-l.stop:
	default:
		close(l.stop)
	}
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

// ARPAcquireContext blocks until the global ARP limiter permits one send or
// ctx is done. A done ctx returns its error without taking a token.
func ARPAcquireContext(ctx context.Context) error {
	limiterMu.RLock()
	l := arpLimiter
	limiterMu.RUnlock()
	return l.AcquireContext(ctx)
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
	return l.AcquireContext(ctx)
}
