package scanner

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// probeLog stands in for the service probe and records what runs at once.
type probeLog struct {
	mu       sync.Mutex
	now      map[string]bool
	peak     int
	overlaps []string         // hosts probed twice at once
	ports    map[string][]int // in the order they were probed
	hold     func(ip string, ports []int)
}

func recordProbes(t *testing.T) *probeLog {
	t.Helper()
	p := &probeLog{now: map[string]bool{}, ports: map[string][]int{}}
	old := probeServicesFn
	t.Cleanup(func() { probeServicesFn = old })
	probeServicesFn = func(ip string, ports []int, _ <-chan struct{}) (string, string) {
		p.mu.Lock()
		if p.now[ip] {
			p.overlaps = append(p.overlaps, ip)
		}
		p.now[ip] = true
		p.peak = max(p.peak, len(p.now))
		p.ports[ip] = append(p.ports[ip], ports...)
		all := slices.Clone(p.ports[ip])
		p.mu.Unlock()
		if p.hold != nil {
			p.hold(ip, ports)
		}
		p.mu.Lock()
		delete(p.now, ip)
		p.mu.Unlock()
		return fmt.Sprint(all), ""
	}
	return p
}

func (p *probeLog) probed() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.ports)
}

// overlapHosts lists n hosts of the scanner's own subnets, each with a common
// port and another one open.
func overlapHosts(s *Scanner, l *synLog, own []*net.IPNet, n int) (ips []string) {
	for i := range n {
		ip := hostIn(own[i/240], 1+i%240)
		ips = append(ips, ip)
		l.open[ip] = []int{80, 40000}
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 4})
	}
	return ips
}

// The probes of one SYN scan run while the next SYN scan does.
func TestProbesRunBesideNextSYNScan(t *testing.T) {
	l := recordSYN(t)
	p := recordProbes(t)
	s, own := orderScanner(t, 0)
	ips := overlapHosts(s, l, own, 300)
	scans := []chan struct{}{nil, make(chan struct{}), make(chan struct{}), make(chan struct{})}
	l.during = func(n int) { close(scans[n]) }
	// The first host's common ports probe ends once batch 1 is being
	// scanned, and its other one once batch 2 is.
	var late sync.Map
	p.hold = func(ip string, ports []int) {
		if ip != ips[0] {
			return
		}
		next := 1
		if slices.Contains(ports, 40000) {
			next = 2
		}
		select {
		case <-scans[next]:
		case <-time.After(3 * time.Second):
			late.Store(next, true)
		}
	}

	s.resolveNotes(0, make(chan struct{}), ips, nil)

	late.Range(func(n, _ any) bool {
		t.Errorf("batch %v was not scanned while the probes of the scan before it ran", n)
		return true
	})
	l.checkOnce(t, ips)
	for _, h := range s.GetHosts() {
		if h.Note != "[80 40000]" {
			t.Fatalf("note of %s is %q, want that of both ports", h.IP, h.Note)
		}
	}
}

// However many passes and IP versions share the line, no more hosts are
// probed at once than before, and none by two probes at once: not one that is
// scanned again in between while its old probe is still out either.
func TestProbesShareOneLimit(t *testing.T) {
	l := recordSYN(t)
	p := recordProbes(t)
	s, own := orderScanner(t, 4)
	ips := overlapHosts(s, l, own, 300)
	for _, ip := range addForged(s, 4, 60) {
		ips = append(ips, ip)
		l.open[ip] = []int{22, 40000}
	}
	for i := range 40 {
		ip := fmt.Sprintf("2001:db8::%x", 0x100+i)
		ips = append(ips, ip)
		l.open[ip] = []int{443, 40000}
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 6})
	}
	var late []string
	for i := range 30 {
		ip := hostIn(own[2], 100+i)
		late = append(late, ip)
		l.open[ip] = []int{80, 40000}
	}
	again := ips[0]
	p.hold = func(string, []int) { time.Sleep(2 * time.Millisecond) }
	l.during = func(n int) {
		if n != 1 {
			return
		}
		var hosts []models.HostEntry
		for _, ip := range late {
			hosts = append(hosts, models.HostEntry{IP: ip, IPVersion: 4})
		}
		s.addHosts(0, hosts)
		s.state.Mu.Lock()
		s.forgetHosts([]string{again})
		s.queueNoteScan([]models.HostEntry{{IP: again, IPVersion: 4}})
		s.state.Mu.Unlock()
	}

	runNoteScan(t, s)
	waitNotes(t, s, len(ips)+len(late)+1)

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.peak != probeWorkers {
		t.Errorf("at most %d hosts were probed at once, want %d", p.peak, probeWorkers)
	}
	if len(p.overlaps) != 0 {
		t.Errorf("hosts probed twice at once: %v", p.overlaps)
	}
	for _, ip := range append(ips, late...) {
		got := p.ports[ip]
		if ip == again {
			got = got[max(len(got)-2, 0):]
		}
		if !slices.Equal(got, l.open[ip]) {
			t.Errorf("%s was probed on %v, want %v in that order", ip, got, l.open[ip])
		}
	}
	if total, done, _ := noteCounts(s); done != total || commonCount(s) != total {
		t.Errorf("total=%d done=%d common=%d, want them equal", total, done, commonCount(s))
	}
}

// A host whose probe is still out is not probed again until it has ended: not
// on the ports of the next SYN scan, and not by a scan in between that takes
// the host anew after it was forgotten.
func TestHostIsNotProbedTwiceAtOnce(t *testing.T) {
	l := recordSYN(t)
	p := recordProbes(t)
	s, own := orderScanner(t, 0)
	ips := overlapHosts(s, l, own, 300)
	slow := ips[0]
	scanned := []chan struct{}{nil, make(chan struct{}), make(chan struct{})}
	l.during = func(n int) {
		if n < len(scanned) {
			close(scanned[n])
		}
		if n == 1 {
			s.state.Mu.Lock()
			s.forgetHosts([]string{slow})
			s.queueNoteScan([]models.HostEntry{{IP: slow, IPVersion: 4}})
			s.state.Mu.Unlock()
		}
	}
	// Its first probe outlasts batch 1, its second the scan in between,
	// which is the second one of the other ports.
	probes := 0
	p.hold = func(ip string, _ []int) {
		if ip != slow {
			return
		}
		p.mu.Lock()
		probes++
		n := probes
		p.mu.Unlock()
		if n >= len(scanned) {
			return
		}
		select {
		case <-scanned[n]:
		case <-time.After(3 * time.Second):
			t.Errorf("SYN scan %d of the other ports did not begin while a probe ran", n)
		}
		time.Sleep(100 * time.Millisecond)
	}

	runNoteScan(t, s)
	waitNotes(t, s, len(ips)+1)

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.overlaps) != 0 {
		t.Errorf("hosts probed twice at once: %v", p.overlaps)
	}
	if want := []int{80, 40000, 80, 40000}; !slices.Equal(p.ports[slow], want) {
		t.Errorf("%s was probed on %v, want %v", slow, p.ports[slow], want)
	}
	for _, h := range s.GetHosts() {
		if h.IP == slow && h.Note != "[80 40000 80 40000]" {
			t.Errorf("note of %s is %q, want that of its last probe", slow, h.Note)
		}
	}
}

// While probes hang, one SYN scan goes on beside them and no further one, and
// a stop then ends the pass once the probes that are out have ended.
func TestHangingProbesHoldSYNScansBack(t *testing.T) {
	l := recordSYN(t)
	p := recordProbes(t)
	s, own := orderScanner(t, 0)
	ips := overlapHosts(s, l, own, 600)
	release := make(chan struct{})
	p.hold = func(string, []int) { <-release }
	bg, done := make(chan struct{}), make(chan struct{})
	go func() { s.resolveNotes(0, bg, ips, nil); close(done) }()
	for range 200 {
		if l.batchCount() > 0 && p.probed() == probeWorkers {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := l.batchCount(); n != 1 {
		t.Errorf("%d batches were scanned while the first probes hung, want 1", n)
	}
	close(bg)
	select {
	case <-done:
		t.Error("the pass returned with probes still out")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	waitSignal(t, done, "resolveNotes")
	if n := p.probed(); n != probeWorkers {
		t.Errorf("%d hosts were probed, want only the %d out at the stop", n, probeWorkers)
	}
	if n := l.batchCount(); n != 1 {
		t.Errorf("%d batches were scanned, want none after the stop", n)
	}
	if total, d, _ := noteCounts(s); total != len(ips) || d != 0 {
		t.Errorf("total=%d done=%d, want %d 0", total, d, len(ips))
	}
}

// A host the scan of the other ports could not send to while the probe of its
// common ports is still out leaves the counts right, then and afterwards.
func TestMissedHostWithProbeOutKeepsCounts(t *testing.T) {
	const missed = "192.0.2.10"
	fakeLookups(t)
	s, ips := probeTestHosts(t, 20)
	p := recordProbes(t)
	release := make(chan struct{})
	p.hold = func(ip string, _ []int) {
		if ip == missed {
			select {
			case <-release:
			case <-time.After(3 * time.Second):
				t.Error("the other ports were not scanned while a probe of the common ones ran")
			}
		}
	}
	found, scans := synScanIPv4Fn, 0
	synScanIPv4Fn = func(iface *net.Interface, src net.IP, targets []net.IP, ports []int, d time.Duration, bg <-chan struct{}) (map[string][]int, error) {
		open, _ := found(iface, src, targets, ports, d, bg)
		if scans++; scans == 1 {
			return open, nil
		}
		time.AfterFunc(100*time.Millisecond, func() {
			if total, done, _ := noteCounts(s); total != 19 || commonCount(s) != 19 || done != 19 {
				t.Errorf("with the probe out: total=%d common=%d done=%d, want 19 each", total, commonCount(s), done)
			}
			close(release)
		})
		return open, &protocol.SYNScanError{Hosts: []string{missed}, Err: syscall.EPERM}
	}

	retry := s.resolveNotes(0, make(chan struct{}), ips, nil)

	if !slices.Equal(retry, []string{missed}) {
		t.Errorf("left for a later pass: %v, want %v", retry, missed)
	}
	if total, done, _ := noteCounts(s); total != 19 || commonCount(s) != 19 || done != 19 {
		t.Errorf("total=%d common=%d done=%d, want 19 each", total, commonCount(s), done)
	}
}

// The total tells how much of the probes' time went by during SYN scans, and
// counts time two sets of probes share once.
func TestPassTimesCountOverlapOnce(t *testing.T) {
	l := recordSYN(t)
	p := recordProbes(t)
	s, own := orderScanner(t, 0)
	ips := overlapHosts(s, l, own, 300)
	p.hold = func(string, []int) { time.Sleep(20 * time.Millisecond) }
	l.during = func(int) { time.Sleep(150 * time.Millisecond) }
	buf := captureLog(t, logx.LevelInfo)

	s.resolveNotes(0, make(chan struct{}), ips, nil)

	m := logMatches(buf, regexp.MustCompile(`hosts complete in (\S+): 3 batches, 600 open ports, SYN scan (\S+), probes (\S+) \((\S+) of it during SYN scans\)$`))
	if len(m) != 1 {
		t.Fatalf("no pass line that tells the overlap:\n%s", buf.String())
	}
	took, syn, probe, both := parseDur(t, m[0][1]), parseDur(t, m[0][2]), parseDur(t, m[0][3]), parseDur(t, m[0][4])
	const slack = 100 * time.Millisecond
	if syn < 450*time.Millisecond || probe > took || both > syn || both < 200*time.Millisecond || (syn+probe-both-took).Abs() > slack {
		t.Errorf("SYN scan %v and probes %v, %v of it during SYN scans, in %v: they do not add up", syn, probe, both, took)
	}
	for i, b := range logMatches(buf, batchLineRE) {
		if atoi(t, b[2]) != i+1 || atoi(t, b[4]) != min(128, 300-i*128) {
			t.Errorf("line %d of the batches is %q", i+1, b[0])
		}
	}
}

// The hosts that probes in the line will connect to take room in the
// neighbour table beside those about to be scanned.
func TestNeighborRoomCountsProbes(t *testing.T) {
	old := neighborRoomsFn
	t.Cleanup(func() { neighborRoomsFn = old })
	const size = 60
	neighborRoomsFn = func(ips []net.IP) (int, int) { return min(len(ips), size), len(ips) }
	line := newProbeLine()
	release := make(chan struct{})
	out := passProbes{line: line}
	var jobs []probeJob
	add := func(ip string, connects bool) {
		jobs = append(jobs, probeJob{ip: ip, connects: connects, run: func() { <-release }})
	}
	var next []string
	for i := range 50 {
		next = append(next, fmt.Sprintf("192.0.2.%d", 1+i))
		add(fmt.Sprintf("198.51.100.%d", 1+i), i < 30)
		add(fmt.Sprintf("2001:db8::%x", 1+i), true)
	}
	add(next[0], true) // about to be scanned: takes room once
	out.add(jobs)
	w := neighWaiter{line: line}
	if n := w.now(parseIPs(next)); n != size-30 {
		t.Errorf("room for %d hosts beside 30 to be probed, want %d", n, size-30)
	}
	if n := w.now(parseIPs([]string{"2001:db8:1::1"})); n != 1 {
		t.Errorf("room for %d IPv6 hosts, want 1", n)
	}
	close(release)
	out.wait()
	if n := w.now(parseIPs(next)); n != len(next) {
		t.Errorf("room for %d hosts with no probe out, want %d", n, len(next))
	}
}

// A wait for room that goes on because probes are still out does not end as
// one for a table that stays full.
func TestNeighborWaitOutlastsProbes(t *testing.T) {
	oldRoom, oldMax, oldPoll := neighborRoomsFn, neighWaitMax, neighWaitPoll
	t.Cleanup(func() { neighborRoomsFn, neighWaitMax, neighWaitPoll = oldRoom, oldMax, oldPoll })
	neighWaitMax, neighWaitPoll = 400*time.Millisecond, 5*time.Millisecond
	const size = 5
	neighborRoomsFn = func(ips []net.IP) (int, int) { return min(len(ips), size), len(ips) }
	line := newProbeLine()
	out := passProbes{line: line}
	var jobs []probeJob
	for i := range size {
		jobs = append(jobs, probeJob{ip: fmt.Sprintf("198.51.100.%d", 1+i), connects: true,
			run: func() { time.Sleep(time.Duration(1+i) * 200 * time.Millisecond) }})
	}
	out.add(jobs)
	w := neighWaiter{line: line}
	next := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"}
	n := w.room(next, make(chan struct{}))
	if left := len(line.toConnect(net.ParseIP(next[0]), nil)); n != size || left != 0 || w.gaveUp {
		t.Errorf("room for %d hosts with %d probes out, gave up %v; want %d 0 false", n, left, w.gaveUp, size)
	}
}
