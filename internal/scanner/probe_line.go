package scanner

import (
	"net"
	"slices"
	"sync"
	"time"
)

// probeWorkers is how many hosts a note scan service-probes at once.
const probeWorkers = 16

// probeJob is the service probe of one host after one SYN scan.
type probeJob struct {
	ip string
	// connects is whether there is a port to probe. A host without one only
	// takes its turn, so that it is counted after its earlier probes.
	connects bool
	run      func()
	ended    func()
}

// probeLine runs the service probes of a note scan beside its SYN scans.
// Every pass of the scan shares it, those that run in between too, so that no
// more than probeWorkers hosts are probed at once in all. Jobs start in the
// order they came, except that one waits while its host is being probed: the
// two probes of a host never overlap, and the later one builds on the first.
type probeLine struct {
	mu      sync.Mutex
	waiting []probeJob
	probing map[string]probeJob // by host
	workers int
	idle    *sync.Cond // workers is 0
}

func newProbeLine() *probeLine {
	l := &probeLine{probing: make(map[string]probeJob)}
	l.idle = sync.NewCond(&l.mu)
	return l
}

func (l *probeLine) add(jobs []probeJob) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.waiting = append(l.waiting, jobs...)
	for range min(probeWorkers-l.workers, len(jobs)) {
		l.workers++
		go l.work()
	}
}

// work runs jobs until none can start. The job a busy host holds back is
// taken by the worker that is probing the host, once it is done.
func (l *probeLine) work() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		i := slices.IndexFunc(l.waiting, func(j probeJob) bool {
			_, busy := l.probing[j.ip]
			return !busy
		})
		if i < 0 {
			break
		}
		j := l.waiting[i]
		l.waiting = slices.Delete(l.waiting, i, i+1)
		l.probing[j.ip] = j
		l.mu.Unlock()
		j.run()
		l.mu.Lock()
		delete(l.probing, j.ip)
		j.ended()
	}
	if l.workers--; l.workers == 0 {
		l.idle.Broadcast()
	}
}

// drain waits until every probe in the line has ended.
func (l *probeLine) drain() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for l.workers > 0 {
		l.idle.Wait()
	}
}

// toConnect returns the hosts of ip's IP version other than those of but that
// probes in the line connect to, now or later.
func (l *probeLine) toConnect(ip net.IP, but []net.IP) []net.IP {
	skip := make(map[string]bool, len(but))
	for _, b := range but {
		skip[b.String()] = true
	}
	var out []net.IP
	take := func(j probeJob) {
		addr := net.ParseIP(j.ip)
		if !j.connects || addr == nil || (addr.To4() == nil) != (ip.To4() == nil) || skip[addr.String()] {
			return
		}
		skip[addr.String()] = true
		out = append(out, addr)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, j := range l.probing {
		take(j)
	}
	for _, j := range l.waiting {
		take(j)
	}
	return out
}

// passProbes are the service probes one pass has put in the line, a set for
// each SYN scan. A set is finished when its probes have ended and the sets
// before it are finished.
type passProbes struct {
	line         *probeLine
	last, before chan struct{} // closed when the last set, and the one before, is finished
}

// add puts a set of probes in the line.
func (p *passProbes) add(jobs []probeJob) {
	var left sync.WaitGroup
	left.Add(len(jobs))
	for i := range jobs {
		jobs[i].ended = left.Done
	}
	p.line.add(jobs)
	p.before = p.last
	p.last = afterBoth(&left, p.last, func() {})
}

// then runs f once the sets added so far are finished, before a later one is.
func (p *passProbes) then(f func()) {
	p.last = afterBoth(&sync.WaitGroup{}, p.last, f)
}

func afterBoth(left *sync.WaitGroup, prev chan struct{}, f func()) chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		left.Wait()
		if prev != nil {
			<-prev
		}
		f()
	}()
	return done
}

// makeRoom waits until no more than the last set is still out, so that the
// probes of slow hosts do not pile up while the SYN scans go on.
func (p *passProbes) makeRoom() {
	if p.before != nil {
		<-p.before
	}
}

// wait waits until every set is finished.
func (p *passProbes) wait() {
	if p.last != nil {
		<-p.last
	}
}

// scanClock measures the time a pass, or a part of one, has a SYN scan out,
// has service probes out, and has both. Time several probes share counts once.
type scanClock struct {
	mu          sync.Mutex
	syns, hosts int // out now
	since       time.Time
	times       scanTimes
}

type scanTimes struct {
	syn, probe, both time.Duration
}

func (c *scanClock) change(syns, hosts int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	took := now.Sub(c.since)
	if c.syns > 0 {
		c.times.syn += took
	}
	if c.hosts > 0 {
		c.times.probe += took
	}
	if c.syns > 0 && c.hosts > 0 {
		c.times.both += took
	}
	c.since = now
	c.syns += syns
	c.hosts += hosts
}

func (c *scanClock) read() scanTimes {
	c.change(0, 0)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.times
}
