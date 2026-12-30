package scanner

import (
	"context"
	"slices"
	"sync"
	"time"

	"net-finder/internal/models"
)

// A name lookup of a host that answers none of its queries takes seconds, so
// the names of the thousands of hosts a device on the link can make up take
// an hour or more. The hosts of the subnets set to be scanned are looked up
// at once, and those of learned subnets (noteOrder) in the background, where
// nothing waits for them.

// nameBatchSize is how many hosts of learned subnets are looked up at a time.
// The names of a batch are listed when it is done.
const nameBatchSize = 200

// nameLoop runs a name lookup in the background, one at a time; a request
// while it runs makes it go round once more.
type nameLoop struct {
	mu      sync.Mutex
	running bool
	again   bool
	// cancel ends the lookup running now, when it is one that no scan ends.
	cancel context.CancelFunc
	// Of the last request: what ends the lookup, and the hosts beside those
	// in the list to take part (lookupNames).
	stop  <-chan struct{}
	extra []models.HostEntry
}

// request has resolve run on a goroutine counted in jobs. The context it is
// handed is done once stop is closed; a nil stop never closes.
func (l *nameLoop) request(jobs *sync.WaitGroup, stop <-chan struct{}, extra []models.HostEntry, resolve func(ctx context.Context, extra []models.HostEntry)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// The last request of a scan that has ended does not take the place of
	// one of the scan after it.
	if stop != nil && closed(stop) {
		return
	}
	l.stop, l.extra = stop, extra
	if l.running {
		l.again = true
		// A lookup left from before the scan does not hold up the scan's.
		if stop != nil && l.cancel != nil {
			l.cancel()
		}
		return
	}
	l.running = true
	jobs.Add(1)
	go func() {
		defer jobs.Done()
		for {
			l.mu.Lock()
			stop, extra := l.stop, l.extra
			l.again, l.extra, l.cancel = false, nil, nil
			ctx, cancel := stopContext(stop)
			if stop == nil {
				l.cancel = cancel
			}
			l.mu.Unlock()
			if stop == nil || !closed(stop) {
				resolve(ctx, extra)
			}
			cancel()
			l.mu.Lock()
			if !l.again {
				l.running = false
				l.mu.Unlock()
				return
			}
			l.mu.Unlock()
		}
	}()
}

// stopKey is the context key of the channel that ends a stopContext.
type stopKey struct{}

// resolveHostnames looks up the names of the hosts in the list (lookupNames):
// it returns once those outside the learned subnets are done, and leaves the
// others to a lookup in the background that ends when ctx's scan does.
func (s *Scanner) resolveHostnames(ctx context.Context) {
	left, extra := s.lookupNames(ctx, false, time.Now(), nil)
	if left == 0 || ctx.Err() != nil {
		return
	}
	stop, _ := ctx.Value(stopKey{}).(<-chan struct{})
	if stop == nil {
		// Asked for late, after Stop: that ends no lookup any more, and
		// this one can take an hour.
		s.runMu.Lock()
		ended := s.gen > 0 && !s.active
		s.runMu.Unlock()
		if ended {
			return
		}
	}
	s.learnedNames.request(&s.nameJobs, stop, extra, s.resolveLearnedNames)
}

// resolveLearnedNames looks up the names of the hosts of learned subnets, a
// batch at a time. Each is asked once, however long that takes; one that came
// back empty hostnameRetry before it began is asked again.
func (s *Scanner) resolveLearnedNames(ctx context.Context, extra []models.HostEntry) {
	began := time.Now()
	for ctx.Err() == nil {
		if left, _ := s.lookupNames(ctx, true, began, extra); left == 0 {
			return
		}
	}
}

// namedFirst counts the listed hosts whose names the scan phase waits for.
func (s *Scanner) namedFirst() (n int) {
	order := s.noteOrder()
	for _, h := range s.GetHosts() {
		if order.group(h.IP) == notLearned {
			n++
		}
	}
	return n
}

// nameTargets splits the hosts without a name into those to ask now and the
// rest, which nobody has asked yet. missed holds those that came back empty a
// good while ago. For learned they are the next batch of the learned subnets,
// which take turns, with the hosts never asked first; otherwise all the hosts
// outside them. left counts the hosts of learned subnets in the rest.
func (o noteOrder) nameTargets(ips []string, own, missed map[string]bool, learned bool) (ask []string, rest map[string]bool, left int) {
	rest = make(map[string]bool)
	var fresh, again []string
	for _, ip := range ips {
		switch {
		case own[ip] || o.group(ip) == notLearned:
			if learned {
				rest[ip] = true
			} else {
				ask = append(ask, ip)
			}
		case missed[ip]:
			again = append(again, ip)
		default:
			fresh = append(fresh, ip)
		}
	}
	if learned {
		fresh, _ = o.arrange(fresh, nil)
		again, _ = o.arrange(again, nil)
		all := slices.Concat(fresh, again)
		n := min(nameBatchSize, len(all))
		ask, fresh, again = all[:n], all[n:], nil
	}
	for _, ip := range slices.Concat(fresh, again) {
		rest[ip] = true
		left++
	}
	return ask, rest, left
}
