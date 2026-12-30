package scanner

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"net-finder/internal/hostname"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// synLog stands in for both SYN scans: it finds the ports in open, sends
// nothing and records what was asked.
type synLog struct {
	mu      sync.Mutex
	open    map[string][]int
	common  map[string]int // times a host was sent the common ports
	rest    map[string]int // times a host was sent the other ports
	batches [][]string     // the hosts of each scan of the other ports
	other   int            // scans of any other port list
	// during, when set, runs in the scan of the other ports numbered n.
	during func(n int)
}

func recordSYN(t *testing.T) *synLog {
	t.Helper()
	fakeLookups(t)
	l := &synLog{open: map[string][]int{}, common: map[string]int{}, rest: map[string]int{}}
	top, remaining := hostname.TopPorts(), hostname.RemainingPorts()
	scan := func(targets []net.IP, ports []int) (map[string][]int, error) {
		l.mu.Lock()
		found := map[string][]int{}
		var hosts []string
		for _, ip := range targets {
			hosts = append(hosts, ip.String())
			for _, p := range l.open[ip.String()] {
				if slices.Contains(ports, p) {
					found[ip.String()] = append(found[ip.String()], p)
				}
			}
		}
		var during func(int)
		n := 0
		switch {
		case slices.Equal(ports, top):
			for _, ip := range hosts {
				l.common[ip]++
			}
		case slices.Equal(ports, remaining):
			for _, ip := range hosts {
				l.rest[ip]++
			}
			l.batches = append(l.batches, hosts)
			n, during = len(l.batches), l.during
		default:
			l.other++
		}
		l.mu.Unlock()
		if during != nil {
			during(n)
		}
		return found, nil
	}
	old4, old6, oldProbe := synScanIPv4Fn, synScanIPv6Fn, probeServicesFn
	synScanIPv4Fn = func(_ *net.Interface, _ net.IP, targets []net.IP, ports []int, _ time.Duration, _ <-chan struct{}) (map[string][]int, error) {
		return scan(targets, ports)
	}
	synScanIPv6Fn = func(_ *net.Interface, _, _ net.IP, targets []net.IP, ports []int, _ time.Duration, _ <-chan struct{}) (map[string][]int, error) {
		return scan(targets, ports)
	}
	probeServicesFn = func(string, []int, <-chan struct{}) (string, string) {
		l.mu.Lock()
		defer l.mu.Unlock()
		return "", ""
	}
	t.Cleanup(func() {
		// Orders the last call of a fake before its removal.
		l.mu.Lock()
		defer l.mu.Unlock()
		synScanIPv4Fn, synScanIPv6Fn, probeServicesFn = old4, old6, oldProbe
	})
	return l
}

// batchOf returns the number of the batch, from 1, that scanned the other
// ports of ip, or 0.
func (l *synLog) batchOf(ip string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return 1 + slices.IndexFunc(l.batches, func(b []string) bool { return slices.Contains(b, ip) })
}

func (l *synLog) batchCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.batches)
}

// checkOnce checks that the hosts scanned are those of want and that each was
// sent the common ports once and the other ports once.
func (l *synLog) checkOnce(t *testing.T, want []string) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.other != 0 {
		t.Errorf("%d SYN scans of neither the common nor the other ports", l.other)
	}
	if len(l.common) != len(want) || len(l.rest) != len(want) {
		t.Errorf("common ports sent to %d hosts and the others to %d, want %d", len(l.common), len(l.rest), len(want))
	}
	for _, ip := range want {
		if l.common[ip] != 1 || l.rest[ip] != 1 {
			t.Errorf("%s: common ports sent %d times, the others %d times, want once each", ip, l.common[ip], l.rest[ip])
			return
		}
	}
}

func parseNet(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// forgedNet is the i-th subnet a device on the link makes up.
func forgedNet(i int) *net.IPNet {
	return &net.IPNet{IP: net.IPv4(198, 18, byte(i), 0).To4(), Mask: net.CIDRMask(24, 32)}
}

func hostIn(n *net.IPNet, i int) string {
	return net.IPv4(n.IP[0], n.IP[1], n.IP[2], byte(i)).String()
}

// orderScanner makes a scanner set to scan three subnets that has learned
// the first learned forgedNet subnets from ARP.
func orderScanner(t *testing.T, learned int) (*Scanner, []*net.IPNet) {
	t.Helper()
	own := []*net.IPNet{parseNet(t, "192.0.2.0/24"), parseNet(t, "198.51.100.0/24"), parseNet(t, "203.0.113.0/24")}
	s := NewScanner(nil, net.ParseIP("192.0.2.250"), net.ParseIP("2001:db8::ff"), nil, nil,
		slices.Clone(own), []*net.IPNet{parseNet(t, "2001:db8::/64")}, models.IPModeBoth, nil)
	t.Cleanup(s.nameJobs.Wait)
	for i := range learned {
		s.subnets = append(s.subnets, forgedNet(i))
		markSubnets(s, 4, fromWatch, forgedNet(i))
	}
	return s, own
}

// addForged lists perNet hosts in each of the first nets forgedNet subnets.
func addForged(s *Scanner, nets, perNet int) (ips []string) {
	for n := range nets {
		for i := range perNet {
			ip := hostIn(forgedNet(n), 1+i)
			ips = append(ips, ip)
			s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 4})
		}
	}
	return ips
}

// runNoteScan runs the note scan of generation 1 and returns how to end it.
func runNoteScan(t *testing.T, s *Scanner) (stop func()) {
	t.Helper()
	old := noteQueueDelay
	noteQueueDelay = 10 * time.Millisecond
	t.Cleanup(func() { noteQueueDelay = old })
	s.noteScanGen = 1
	sortHostsByIP(s.state.Hosts)
	bg, finished := make(chan struct{}), make(chan struct{})
	go func() {
		s.backgroundResolveNotes(1, bg)
		close(finished)
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() { close(bg) })
		select {
		case <-finished:
		case <-time.After(30 * time.Second):
			t.Error("the note scan did not end after bg closed")
		}
	}
	t.Cleanup(stop)
	return stop
}

func waitNotes(t *testing.T, s *Scanner, want int) {
	t.Helper()
	for range 4000 {
		if total, done, running := noteCounts(s); total == want && done == want && !running {
			if c := commonCount(s); c != want {
				t.Errorf("%d hosts counted as done with their common ports, want %d", c, want)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	total, done, running := noteCounts(s)
	t.Fatalf("note scan total=%d done=%d running=%v, want total and done %d", total, done, running, want)
}

// A device that answers ARP for every address of the 64 subnets it made the
// scanner learn does not hold up the hosts of the subnets set to be scanned.
func TestForgedHostsDoNotDelayRealOnes(t *testing.T) {
	const nets, perNet, realHosts = 64, 250, 300
	l := recordSYN(t)
	s, own := orderScanner(t, nets)
	all := addForged(s, nets, perNet)
	l.open[all[17]] = []int{80}
	var real []string
	for i := range realHosts {
		ip := hostIn(own[i%3], 1+i/3)
		real = append(real, ip)
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 4})
		if i%4 == 0 {
			l.open[ip] = []int{22, 40000}
		}
	}
	all = append(all, real...)

	runNoteScan(t, s)
	waitNotes(t, s, len(all))

	last := 0
	for _, ip := range real {
		last = max(last, l.batchOf(ip))
	}
	if last > 3 {
		t.Errorf("the last of the %d real hosts was in batch %d of %d, want them all in the first 3", realHosts, last, l.batchCount())
	}
	if got, want := l.batchCount(), noteBatches(len(all)); got != want {
		t.Errorf("%d batches, want %d", got, want)
	}
	l.checkOnce(t, all)
}

// The IPv6 hosts of the subnets set to be scanned do not wait for the IPv4
// hosts of learned ones.
func TestIPv6HostsAheadOfForgedIPv4(t *testing.T) {
	l := recordSYN(t)
	s, own := orderScanner(t, 8)
	all := addForged(s, 8, 200)
	v4 := hostIn(own[2], 9)
	v6 := []string{"2001:db8::21", "2001:db8::22"}
	s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: v4, IPVersion: 4})
	for _, ip := range v6 {
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 6})
	}
	all = append(append(all, v4), v6...)

	runNoteScan(t, s)
	waitNotes(t, s, len(all))

	for _, ip := range append(v6, v4) {
		if b := l.batchOf(ip); b > 2 {
			t.Errorf("%s was in batch %d of %d, want 1 or 2", ip, b, l.batchCount())
		}
	}
	l.checkOnce(t, all)
}

// A host of a subnet set to be scanned that turns up while the forged hosts
// are being scanned is scanned next, not after all of them.
func TestNewRealHostScannedNext(t *testing.T) {
	l := recordSYN(t)
	s, own := orderScanner(t, 8)
	all := addForged(s, 8, 200)
	first, forged := hostIn(own[2], 9), hostIn(forgedNet(3), 240)
	s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: first, IPVersion: 4})
	late := []models.HostEntry{{IP: hostIn(own[1], 30), IPVersion: 4}, {IP: "2001:db8::30", IPVersion: 6}, {IP: forged, IPVersion: 4}}
	all = append(all, first, late[0].IP, late[1].IP, forged)
	var idle []int
	l.during = func(n int) {
		if _, _, running := noteCounts(s); !running {
			idle = append(idle, n)
		}
		if n == 4 {
			s.addHosts(0, late)
		}
	}

	runNoteScan(t, s)
	waitNotes(t, s, len(all))

	for _, h := range late[:2] {
		if b := l.batchOf(h.IP); b != 5 && b != 6 {
			t.Errorf("%s, added during batch 4, was in batch %d of %d, want 5 or 6", h.IP, b, l.batchCount())
		}
	}
	if b := l.batchOf(forged); b != l.batchCount() {
		t.Errorf("%s of a learned subnet, added during batch 4, was in batch %d, want the last, %d", forged, b, l.batchCount())
	}
	if len(idle) > 0 {
		t.Errorf("the note scan was shown as not running during batches %v", idle)
	}
	l.checkOnce(t, all)
}

// Without learned subnets the hosts take as many batches as before, IPv4
// first and then IPv6.
func TestBatchesWithoutLearnedSubnets(t *testing.T) {
	l := recordSYN(t)
	s, own := orderScanner(t, 0)
	var all []string
	for i := range 600 {
		ip := hostIn(own[i%3], 1+i/3)
		all = append(all, ip)
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 4})
	}
	for i := range 130 {
		ip := fmt.Sprintf("2001:db8::%x", 0x1000+i)
		all = append(all, ip)
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 6})
	}

	runNoteScan(t, s)
	waitNotes(t, s, len(all))

	var sizes []int
	for _, b := range l.batches {
		sizes = append(sizes, len(b))
	}
	if want := []int{128, 128, 128, 128, 88, 128, 2}; !slices.Equal(sizes, want) {
		t.Errorf("batches of %v hosts, want %v", sizes, want)
	}
	l.checkOnce(t, all)
}

// With learned IPv6 subnets only, the hosts of the subnets set to be scanned
// go first and every host is still scanned once.
func TestForgedIPv6HostsGoLast(t *testing.T) {
	l := recordSYN(t)
	s, _ := orderScanner(t, 0)
	s.subnetsV6 = append(s.subnetsV6, parseNet(t, "2001:db8:0:1::/64"))
	markSubnets(s, 6, fromWatch, parseNet(t, "2001:db8:0:1::/64"))
	var all []string
	for i := range 300 {
		ip := fmt.Sprintf("2001:db8:0:1::%x", 0x1000+i)
		all = append(all, ip)
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 6})
	}
	real := "2001:db8::ffff:1"
	all = append(all, real)
	s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: real, IPVersion: 6})

	runNoteScan(t, s)
	waitNotes(t, s, len(all))

	if b := l.batchOf(real); b != 1 {
		t.Errorf("%s was in batch %d, want 1", real, b)
	}
	if n := l.batchCount(); n != 3 {
		t.Errorf("%d batches for %d hosts, want 3", n, len(all))
	}
	l.checkOnce(t, all)
}

// The hosts that turn up during a pass get one batch between two batches of
// the pass, so that a stream of them does not keep the pass from going on.
func TestNewHostsDoNotStopThePass(t *testing.T) {
	const late = 300
	l := recordSYN(t)
	s, own := orderScanner(t, 4)
	all := addForged(s, 4, 128)
	l.during = func(n int) {
		if n != 1 {
			return
		}
		var hosts []models.HostEntry
		for i := range late {
			hosts = append(hosts, models.HostEntry{IP: hostIn(own[i%3], 1+i/3), IPVersion: 4})
		}
		s.addHosts(0, hosts)
	}

	runNoteScan(t, s)
	waitNotes(t, s, len(all)+late)

	var forged []bool
	for _, b := range l.batches {
		forged = append(forged, slices.Contains(all, b[0]))
	}
	if want := []bool{true, false, true, false, true, false, true}; !slices.Equal(forged, want) {
		t.Errorf("batches of the pass: %v, want %v", forged, want)
	}
}

// A host whose address passed to another device during a pass is scanned
// again in between, and what is found then is kept.
func TestForgottenHostScannedAgainNext(t *testing.T) {
	l := recordSYN(t)
	s, own := orderScanner(t, 8)
	all := addForged(s, 8, 200)
	ip := hostIn(own[2], 9)
	s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 4})
	l.open[ip] = []int{22}
	l.during = func(n int) {
		if n != 4 {
			return
		}
		l.mu.Lock()
		l.open[ip] = []int{80}
		l.mu.Unlock()
		s.state.Mu.Lock()
		s.forgetHosts([]string{ip})
		s.queueNoteScan([]models.HostEntry{{IP: ip, IPVersion: 4}})
		s.state.Mu.Unlock()
	}

	runNoteScan(t, s)
	waitNotes(t, s, len(all)+2)

	if !slices.Contains(l.batches[4], ip) {
		t.Errorf("%s, forgotten during batch 4, was not scanned again in batch 5", ip)
	}
	if l.common[ip] != 2 || l.rest[ip] != 2 {
		t.Errorf("%s: common ports sent %d times, the others %d times, want twice each", ip, l.common[ip], l.rest[ip])
	}
	if got := openPortsOf(s, ip); !slices.Equal(got, []int{80}) {
		t.Errorf("open ports of %s are %v, want [80]", ip, got)
	}
	s.noteScanMu.RLock()
	defer s.noteScanMu.RUnlock()
	if len(s.noteForget) != 0 {
		t.Errorf("addresses still marked forgotten: %v", s.noteForget)
	}
}

// The hosts the scan of the new ones in between could not send to are taken
// out of the count and tried again with the next pass.
func TestNewHostMissedInBetweenIsTriedAgain(t *testing.T) {
	l := recordSYN(t)
	s, own := orderScanner(t, 4)
	all := addForged(s, 4, 200)
	late := hostIn(own[1], 30)
	scan := synScanIPv4Fn
	failed := false
	synScanIPv4Fn = func(iface *net.Interface, src net.IP, targets []net.IP, ports []int, d time.Duration, bg <-chan struct{}) (map[string][]int, error) {
		if !failed && len(targets) == 1 && targets[0].String() == late {
			failed = true
			return nil, &protocol.SYNScanError{Hosts: []string{late}, Err: syscall.ENOBUFS}
		}
		return scan(iface, src, targets, ports, d, bg)
	}
	l.during = func(n int) {
		if n == 2 {
			s.addHosts(0, []models.HostEntry{{IP: late, IPVersion: 4}})
		}
	}

	runNoteScan(t, s)
	waitNotes(t, s, len(all)+1)
	if !failed {
		t.Fatal("the new host was not scanned on its own during the pass")
	}
	l.checkOnce(t, append(all, late))
}

// A Stop and a new Start while the hosts that turned up are scanned in
// between end the note scan, and it leaves the new one's counters alone.
func TestStopDuringScanInBetween(t *testing.T) {
	l := recordSYN(t)
	s, own := orderScanner(t, 8)
	addForged(s, 8, 200)
	inBetween, release := make(chan struct{}), make(chan struct{})
	l.during = func(n int) {
		switch n {
		case 2:
			s.addHosts(0, []models.HostEntry{{IP: hostIn(own[1], 30), IPVersion: 4}})
		case 3:
			close(inBetween)
			<-release
		}
	}
	stop := runNoteScan(t, s)
	waitSignal(t, inBetween, "the scan in between")
	// As startLocked does for the next generation.
	s.noteScanMu.Lock()
	s.noteScanTotal, s.noteScanDone, s.noteScanCommon = 0, 0, 0
	s.noteScanRunning = false
	s.noteScanGen = 2
	s.noteQueue, s.noteQueueSig, s.noteForget = nil, nil, nil
	s.noteScanMu.Unlock()
	time.AfterFunc(50*time.Millisecond, func() { close(release) })
	stop()

	if n := l.batchCount(); n != 3 {
		t.Errorf("%d batches were scanned, want none after the 3rd", n)
	}
	if total, done, running := noteCounts(s); total != 0 || done != 0 || running || commonCount(s) != 0 {
		t.Errorf("the new note scan's total=%d done=%d common=%d running=%v, want 0 0 0 false", total, done, commonCount(s), running)
	}
	s.hostnameMu.RLock()
	defer s.hostnameMu.RUnlock()
	if len(s.nameLookups) != 0 {
		t.Errorf("lookups still out: %v", s.nameLookups)
	}
}

func TestNoteOrder(t *testing.T) {
	s, own := orderScanner(t, 3)
	// Heard before the start: one of its own, one a routed subnet covers.
	heard, covered := forgedNet(200), forgedNet(209)
	wide := &net.IPNet{IP: forgedNet(208).IP, Mask: net.CIDRMask(20, 32)}
	s.subnets = slices.Insert(s.subnets, 3, heard, covered, wide)
	markSubnets(s, 4, fromStart, heard, covered)
	order := s.noteOrder()

	for ip, learned := range map[string]bool{
		hostIn(own[0], 7):       false,
		hostIn(own[2], 7):       false,
		hostIn(covered, 7):      false,
		hostIn(heard, 7):        true,
		hostIn(forgedNet(0), 7): true,
		hostIn(forgedNet(2), 7): true,
		hostIn(forgedNet(3), 7): false, // in no known subnet
		"fe80::1":               false,
		"fe80::1%eth0":          false,
		"2001:db8::7":           false,
		"not an address":        false,
	} {
		if got := order.group(ip) != notLearned; got != learned {
			t.Errorf("%s in a learned subnet: %v, want %v", ip, got, learned)
		}
	}

	a, b, c := forgedNet(0), forgedNet(1), forgedNet(2)
	in := []string{hostIn(a, 1), hostIn(a, 2), hostIn(a, 3), hostIn(b, 1), hostIn(b, 2), hostIn(c, 1), hostIn(own[0], 1), hostIn(own[0], 2), hostIn(own[1], 1)}
	got, first := order.arrange(in, nil)
	want := []string{hostIn(own[0], 1), hostIn(own[0], 2), hostIn(own[1], 1), hostIn(a, 1), hostIn(b, 1), hostIn(c, 1), hostIn(a, 2), hostIn(b, 2), hostIn(a, 3)}
	if !slices.Equal(got, want) || first != 3 {
		t.Errorf("arranged as\n%v, %d first, want\n%v, 3 first", got, first, want)
	}
	got, first = order.arrange(in, map[string][]int{hostIn(own[1], 1): {80}, hostIn(b, 2): {22}, hostIn(a, 3): {22}})
	want = []string{hostIn(own[1], 1), hostIn(own[0], 1), hostIn(own[0], 2), hostIn(a, 3), hostIn(b, 2), hostIn(a, 1), hostIn(b, 1), hostIn(c, 1), hostIn(a, 2)}
	if !slices.Equal(got, want) || first != 3 {
		t.Errorf("with open ports arranged as\n%v, %d first, want\n%v, 3 first", got, first, want)
	}
}

// A real subnet among 64 learned ones is done long before the made-up ones,
// and at once when its hosts have a common port open.
func TestRealLearnedSubnetTakesItsTurn(t *testing.T) {
	const nets, perNet, realHosts = 64, 250, 40
	s, _ := orderScanner(t, nets)
	var ips, real []string
	for n := range nets {
		for i := range perNet {
			if n == nets-1 && i >= realHosts {
				break
			}
			ips = append(ips, hostIn(forgedNet(n), 1+i))
		}
	}
	real = ips[len(ips)-realHosts:]
	open := map[string][]int{}
	lastBatch := func() int {
		got, _ := s.noteOrder().arrange(ips, open)
		if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(ips))) {
			t.Error("the hosts arranged are not those given")
		}
		return 1 + slices.Index(got, real[realHosts-1])/noteBatchSize
	}
	if b := lastBatch(); b != 20 {
		t.Errorf("the last of the %d real hosts is in batch %d, want 20", realHosts, b)
	}
	for _, ip := range real {
		open[ip] = []int{22}
	}
	if b := lastBatch(); b != 1 {
		t.Errorf("with a common port open the last of the %d real hosts is in batch %d, want 1", realHosts, b)
	}
}

func BenchmarkNoteOrder(b *testing.B) {
	s := &Scanner{}
	var ips []string
	for n := range 64 {
		s.subnets = append(s.subnets, forgedNet(n))
		markSubnets(s, 4, fromWatch, forgedNet(n))
		for i := range 250 {
			ips = append(ips, hostIn(forgedNet(n), 1+i))
		}
	}
	for b.Loop() {
		s.noteOrder().arrange(ips, nil)
	}
}

// IPv6 hosts scanned ahead of the learned IPv4 ones that could not be sent
// to are logged and counted as IPv6, and tried again.
func TestMissedIPv6HostsAheadCountedApart(t *testing.T) {
	recordSYN(t)
	s, _ := orderScanner(t, 2)
	v4 := addForged(s, 2, 200)
	const reached, missed = "2001:db8::21", "2001:db8::22"
	scan := synScanIPv6Fn
	synScanIPv6Fn = func(iface *net.Interface, a, b net.IP, targets []net.IP, ports []int, d time.Duration, bg <-chan struct{}) (map[string][]int, error) {
		open, _ := scan(iface, a, b, targets, ports, d, bg)
		return open, &protocol.SYNScanError{Hosts: []string{missed}, Err: syscall.ENOBUFS}
	}
	buf := captureLog(t, logx.LevelInfo)

	retry := s.resolveNotes(0, make(chan struct{}), v4, []string{reached, missed})

	if want := []string{missed}; !slices.Equal(retry, want) {
		t.Errorf("left for a later pass: %v, want %v", retry, want)
	}
	if total, done, _ := noteCounts(s); total != len(v4)+1 || done != total || commonCount(s) != total {
		t.Errorf("total=%d done=%d common=%d, want %d each", total, done, commonCount(s), len(v4)+1)
	}
	log := buf.String()
	for _, want := range []string{
		"SYN scan could not run for 1 of 2 IPv6 hosts",
		fmt.Sprintf("service scan of %d IPv4 and 1 IPv6 hosts complete", len(v4)),
		"service scan batch 5/5 (IPv4)",
	} {
		if strings.Count(log, want) != 1 {
			t.Errorf("no single line with %q in the log:\n%s", want, log)
		}
	}
	if strings.Contains(log, "of 400 IPv4 hosts") {
		t.Errorf("IPv4 hosts logged as missed:\n%s", log)
	}
}

// Among the hosts of a subnet set to be scanned, where a device can make up
// hosts too, those with a common port open are swept first.
func TestHostsWithOpenPortsSweptFirst(t *testing.T) {
	l := recordSYN(t)
	s, own := orderScanner(t, 0)
	var all, answering []string
	for i := range 700 {
		ip := hostIn(own[i/240], 1+i%240)
		all = append(all, ip)
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 4})
		if i%7 == 6 {
			l.open[ip] = []int{443}
			answering = append(answering, ip)
		}
	}

	runNoteScan(t, s)
	waitNotes(t, s, len(all))

	for _, ip := range answering {
		if b := l.batchOf(ip); b != 1 {
			t.Errorf("%s, with a common port open, was in batch %d of %d, want 1", ip, b, l.batchCount())
			break
		}
	}
	l.checkOnce(t, all)
}

// A forged ARP sender in a subnet the routing table names, heard before the
// start or learned later, does not put the hosts there behind.
func TestRoutedSubnetHeardInARPStaysFirst(t *testing.T) {
	s, _ := orderScanner(t, 2)
	setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "test0"} })
	heard, plain := forgedNet(200), forgedNet(201)
	half := &net.IPNet{IP: net.ParseIP(hostIn(forgedNet(1), 128)).To4(), Mask: net.CIDRMask(25, 32)}
	s.subnets = slices.Insert(s.subnets, 3, heard, plain)
	markSubnets(s, 4, fromStart, heard, plain)
	s.routes = func(string) []*net.IPNet {
		return []*net.IPNet{heard, forgedNet(0), half}
	}
	order := s.noteOrder()
	for ip, learned := range map[string]bool{
		hostIn(heard, 7):          false,
		hostIn(forgedNet(0), 7):   false,
		hostIn(forgedNet(1), 200): false,
		hostIn(forgedNet(1), 7):   true,
		hostIn(plain, 7):          true,
	} {
		if got := order.group(ip) != notLearned; got != learned {
			t.Errorf("%s in a learned subnet: %v, want %v", ip, got, learned)
		}
	}
}

// smallNeighTable leaves room for size hosts in each step of the common
// ports.
func smallNeighTable(t *testing.T, size int) {
	t.Helper()
	old := neighborRoomsFn
	neighborRoomsFn = func(ips []net.IP) (int, int) { return min(size, len(ips)), len(ips) }
	t.Cleanup(func() { neighborRoomsFn = old })
}

// With more hosts than the kernel's neighbour table holds, every step of the
// common ports waits for the one before it. The hosts of the subnets set to
// be scanned do not wait for the steps of learned ones, on either IP version.
func TestStepsOfForgedHostsDoNotDelayRealOnes(t *testing.T) {
	l := recordSYN(t)
	smallNeighTable(t, 200)
	s, own := orderScanner(t, 8)
	forged := addForged(s, 8, 250)
	all := slices.Clone(forged)
	var real []string
	for i := range 90 {
		ip := hostIn(own[i%3], 1+i/3)
		real = append(real, ip)
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 4})
	}
	for i := range 30 {
		ip := fmt.Sprintf("2001:db8::%x", 1+i)
		real = append(real, ip)
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 6})
	}
	all = append(all, real...)
	var early int // learned hosts sent anything before the last real one was done
	l.during = func(n int) {
		if n != 2 {
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		for _, ip := range forged {
			early += l.common[ip]
		}
	}

	runNoteScan(t, s)
	waitNotes(t, s, len(all))

	for _, ip := range real {
		if b := l.batchOf(ip); b > 2 {
			t.Fatalf("%s was in batch %d, want the real hosts in the first 2", ip, b)
		}
	}
	if early != 0 {
		t.Errorf("%d learned hosts were scanned before the real ones were done, want none", early)
	}
	l.checkOnce(t, all)
}

// A host of the subnets set to be scanned that turns up while the common
// ports of learned hosts go in steps is scanned after the step that runs.
func TestNewRealHostScannedBetweenSteps(t *testing.T) {
	l := recordSYN(t)
	smallNeighTable(t, 200)
	s, own := orderScanner(t, 8)
	all := addForged(s, 8, 250)
	late := hostIn(own[0], 7)
	all = append(all, late)
	scan := synScanIPv4Fn
	steps, before := 0, -1
	synScanIPv4Fn = func(iface *net.Interface, src net.IP, targets []net.IP, ports []int, wait time.Duration, bg <-chan struct{}) (map[string][]int, error) {
		if slices.Equal(ports, hostname.TopPorts()) {
			steps++
			if targets[0].String() == late {
				before = steps - 1
			}
			if steps == 2 {
				s.noteScanMu.Lock()
				s.noteQueue = append(s.noteQueue, models.HostEntry{IP: late, IPVersion: 4})
				s.noteScanMu.Unlock()
			}
		}
		return scan(iface, src, targets, ports, wait, bg)
	}

	runNoteScan(t, s)
	waitNotes(t, s, len(all))

	if before != 2 {
		t.Errorf("the new host was scanned after %d steps of the common ports, want 2", before)
	}
	l.checkOnce(t, all)
}
