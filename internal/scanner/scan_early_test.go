package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// phases stands in for the scans of the scan phase. Each finds the hosts in
// found, after the channel in hold is closed.
type phases struct {
	mu     sync.Mutex
	found  map[string][]string
	hold   map[string]chan struct{}
	began  map[string]int
	arpErr error
}

const (
	phaseARP     = "ARP scan"
	phaseNDP     = "NDP scan"
	phaseRouted  = "L3 probe of the routed subnet"
	phaseHarvest = "MAC harvest"
	phaseOnLink  = "L3 probe of the secondary range"
)

// run waits for the phase to be let go, or ctx, and returns what it finds.
func (p *phases) run(ctx context.Context, phase string) []string {
	p.mu.Lock()
	p.began[phase]++
	hold, found := p.hold[phase], p.found[phase]
	p.mu.Unlock()
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return nil
		}
	}
	return found
}

func (p *phases) count(phase string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.began[phase]
}

// phaseScanner has a subnet of its own, a routed one and a secondary range on
// the link, and an IPv6 subnet, each with hosts for its phase to find.
func phaseScanner(t *testing.T) (*Scanner, *phases, *synLog) {
	t.Helper()
	s := loopbackScanner(t)
	l := recordSYN(t)
	recordNames(t, s)
	own, onLink, routed := parseNet(t, "192.0.2.0/24"), parseNet(t, "198.51.100.0/24"), parseNet(t, "203.0.113.0/24")
	s.localIP = net.IPv4(192, 0, 2, 5).To4()
	s.linkLocalIPv6 = net.ParseIP("fe80::ff")
	s.subnets = []*net.IPNet{own, onLink, routed}
	s.subnetsV6 = []*net.IPNet{parseNet(t, "2001:db8::/64")}
	s.ipMode = models.IPModeBoth
	p := &phases{hold: map[string]chan struct{}{}, began: map[string]int{}, found: map[string][]string{
		phaseARP:     {"192.0.2.20", "192.0.2.21"},
		phaseNDP:     {"2001:db8::20"},
		phaseRouted:  {"203.0.113.20"},
		phaseHarvest: {"198.51.100.20", "198.51.100.21"},
		phaseOnLink:  {"198.51.100.21", "198.51.100.22"},
	}}
	oldARP, oldNDP, oldRouted, oldL3, oldHarvest, oldHops, oldFlush, oldDelay := arpScanFn, ndpScanFn, routedSubnets, l3ProbeStream, harvestMACs, nextHops, l3FlushEvery, noteQueueDelay
	t.Cleanup(func() {
		s.Stop()
		for _, fn := range []string{"run", "backgroundNDPMonitor", "backgroundARPMonitor", "reverifyLoop", "backgroundResolveNotes"} {
			if !waitUntil(10*time.Second, func() bool { return countGoroutines("(*Scanner)."+fn+"(") == 0 }) {
				t.Errorf("%s did not end after Stop", fn)
			}
		}
		// These locks order the last use of a fake before its removal.
		s.IsRunning()
		noteCounts(s)
		p.mu.Lock()
		defer p.mu.Unlock()
		arpScanFn, ndpScanFn, routedSubnets, l3ProbeStream, harvestMACs, nextHops, l3FlushEvery, noteQueueDelay = oldARP, oldNDP, oldRouted, oldL3, oldHarvest, oldHops, oldFlush, oldDelay
	})
	noteQueueDelay = 10 * time.Millisecond
	l3FlushEvery = 10 * time.Millisecond
	routedSubnets = func(string) []*net.IPNet { return []*net.IPNet{routed} }
	nextHops = func(ips []net.IP, _ net.IP, _ int) []string { // all through a gateway
		return slices.Repeat([]string{"192.0.2.1"}, len(ips))
	}
	entries := func(ips []string) map[string][]net.HardwareAddr {
		m := map[string][]net.HardwareAddr{}
		for _, ip := range ips {
			a := net.ParseIP(ip).To16()
			m[ip] = []net.HardwareAddr{{2, 0, a[12], a[13], a[14], a[15]}}
		}
		return m
	}
	arpScanFn = func(ctx context.Context, _ *net.Interface, _ net.IP, _ net.HardwareAddr, _ []*net.IPNet, _ time.Duration) (*protocol.ARPResult, error) {
		found := p.run(ctx, phaseARP)
		if p.arpErr != nil {
			return nil, p.arpErr
		}
		res := protocol.NewARPResult()
		res.Entries = entries(found)
		return res, nil
	}
	ndpScanFn = func(ctx context.Context, _ *net.Interface, _ net.IP, _ net.HardwareAddr, _ []*net.IPNet, _ time.Duration) (*protocol.NDPResult, error) {
		return &protocol.NDPResult{Entries: entries(p.run(ctx, phaseNDP))}, nil
	}
	harvestMACs = func(ctx context.Context, _ *net.Interface, _ []*net.IPNet, _ net.IP, _ *protocol.SubnetIdentityStore, _ time.Duration) *protocol.ARPResult {
		res := protocol.NewARPResult()
		res.Entries = entries(p.run(ctx, phaseHarvest))
		return res
	}
	l3ProbeStream = func(ctx context.Context, subnets []*net.IPNet, _ net.IP, _ time.Duration, onAlive func(string)) map[string]bool {
		phase := phaseOnLink
		if subnets[0].String() == routed.String() {
			phase = phaseRouted
		}
		for _, ip := range p.run(ctx, phase) {
			onAlive(ip)
		}
		return nil
	}
	return s, p, l
}

// ownHops stands in for a kernel that reaches every address directly.
func ownHops(ips []net.IP, _ net.IP, _ int) (hops []string) {
	for _, ip := range ips {
		hops = append(hops, ip.String())
	}
	return hops
}

// scanned returns the hosts sent the common ports so far, in order.
func (l *synLog) scanned() (ips []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for ip := range l.common {
		ips = append(ips, ip)
	}
	slices.Sort(ips)
	return ips
}

func noteStatus(s *Scanner) (running bool, total, done int) {
	ns := s.GetStatus()["noteScan"].(map[string]interface{})
	return ns["running"].(bool), ns["total"].(int), ns["done"].(int)
}

// The service scan takes the hosts of the ARP and NDP scans and of the routed
// subnets while the MAC harvest still runs, and those the harvest and the L3
// probe after it find as they come. Each host is scanned once.
func TestServiceScanStartsBesideHarvest(t *testing.T) {
	s, p, l := phaseScanner(t)
	harvest, onLink := make(chan struct{}), make(chan struct{})
	p.hold[phaseHarvest], p.hold[phaseOnLink] = harvest, onLink
	s.Start()

	first := []string{"192.0.2.20", "192.0.2.21", "2001:db8::20", "203.0.113.20"}
	if !waitUntil(8*time.Second, func() bool { _, total, done := noteStatus(s); return total == 4 && done == 4 }) {
		_, total, done := noteStatus(s)
		t.Errorf("during the MAC harvest total=%d done=%d, want 4 4", total, done)
	}
	if got := l.scanned(); !slices.Equal(got, first) {
		t.Errorf("service-scanned during the MAC harvest: %v, want %v", got, first)
	}
	if st := s.GetStatus()["status"]; st != "running" || !s.IsRunning() {
		t.Errorf("status %v during the MAC harvest, want running", st)
	}

	close(harvest)
	if !waitUntil(8*time.Second, func() bool { return len(l.scanned()) == 6 }) {
		t.Errorf("service-scanned after the MAC harvest: %v, want 6 hosts", l.scanned())
	}
	if st := s.GetStatus()["status"]; st != "running" {
		t.Errorf("status %v during the L3 probe, want running", st)
	}
	close(onLink)
	waitStatus(t, s, "done")
	all := append(first, "198.51.100.20", "198.51.100.21", "198.51.100.22")
	if !waitUntil(8*time.Second, func() bool { run, total, done := noteStatus(s); return !run && total == 7 && done == 7 }) {
		run, total, done := noteStatus(s)
		t.Errorf("at the end running=%v total=%d done=%d, want false 7 7", run, total, done)
	}
	l.checkOnce(t, all)
	if n := countGoroutines("(*Scanner).backgroundResolveNotes("); n != 1 {
		t.Errorf("%d service scans run, want 1", n)
	}
}

// The ARP and NDP scans make the host list anew when they end, so the service
// scan waits for both, and for the hosts of the routed subnets.
func TestServiceScanWaitsForTheHostList(t *testing.T) {
	for _, phase := range []string{phaseARP, phaseNDP, phaseRouted} {
		t.Run(phase, func(t *testing.T) {
			s, p, l := phaseScanner(t)
			release, harvest := make(chan struct{}), make(chan struct{})
			p.hold[phase], p.hold[phaseHarvest] = release, harvest
			s.Start()
			others := func() bool {
				return p.count(phase) == 1 && (phase == phaseARP || p.count(phaseHarvest) == 1)
			}
			if !waitUntil(8*time.Second, others) {
				t.Fatal("the scan phase did not get to the held scan")
			}
			time.Sleep(150 * time.Millisecond)
			if got := l.scanned(); len(got) != 0 {
				t.Errorf("service-scanned before the end of the %s: %v", phase, got)
			}
			close(release)
			if !waitUntil(8*time.Second, func() bool { return len(l.scanned()) == 4 }) {
				t.Errorf("service-scanned after the %s: %v, want 4 hosts", phase, l.scanned())
			}
			if n := p.count(phaseHarvest); n != 1 {
				t.Errorf("%d MAC harvests, want 1", n)
			}
			close(harvest)
		})
	}
}

// A scan phase without an ARP or an NDP result starts the service scan too.
func TestServiceScanStartsWithoutARPOrNDP(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(s *Scanner, p *phases)
		want []string
	}{
		{"ARP scan failed", func(_ *Scanner, p *phases) { p.arpErr = errors.New("no socket") },
			[]string{"2001:db8::20", "203.0.113.20"}},
		{"IPv6 only", func(s *Scanner, _ *phases) { s.ipMode = models.IPModeIPv6 }, []string{"2001:db8::20"}},
		{"no IPv4 address", func(s *Scanner, _ *phases) { s.localIP = nil }, []string{"2001:db8::20"}},
		{"IPv4 only", func(s *Scanner, _ *phases) { s.ipMode = models.IPModeIPv4 },
			[]string{"192.0.2.20", "192.0.2.21", "203.0.113.20"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, p, l := phaseScanner(t)
			harvest := make(chan struct{})
			p.hold[phaseHarvest] = harvest
			defer close(harvest)
			c.set(s, p)
			s.Start()
			if !waitUntil(8*time.Second, func() bool { return len(l.scanned()) == len(c.want) }) || !slices.Equal(l.scanned(), c.want) {
				t.Errorf("service-scanned: %v, want %v", l.scanned(), c.want)
			}
		})
	}
}

// Stop ends a service scan that began in the scan phase, and one still
// finishing leaves the counts of the scan after it alone.
func TestStopDuringEarlyServiceScan(t *testing.T) {
	s, p, l := phaseScanner(t)
	harvest, syn, inSYN := make(chan struct{}), make(chan struct{}), make(chan struct{})
	p.hold[phaseHarvest] = harvest
	defer close(harvest)
	l.during = func(n int) {
		if n == 1 {
			close(inSYN)
			<-syn
		}
	}
	s.Start()
	waitSignal(t, inSYN, "the service scan")
	arp := make(chan struct{})
	p.mu.Lock()
	p.hold[phaseARP] = arp
	p.mu.Unlock()
	s.Stop()
	if st := s.GetStatus()["status"]; st != "idle" {
		t.Errorf("status %v after Stop, want idle", st)
	}
	s.Start()
	if !waitUntil(8*time.Second, func() bool { return p.count(phaseARP) == 2 }) {
		t.Fatal("the second scan did not start its ARP scan")
	}
	close(syn)
	if !waitUntil(8*time.Second, func() bool { return countGoroutines("(*Scanner).backgroundResolveNotes(") == 0 }) {
		t.Error("the service scan of the stopped scan goes on")
	}
	if run, total, done := noteStatus(s); run || total != 0 || done != 0 {
		t.Errorf("before the second service scan running=%v total=%d done=%d, want false 0 0", run, total, done)
	}
	close(arp)
	if !waitUntil(8*time.Second, func() bool { _, total, done := noteStatus(s); return total == 4 && done == 4 }) {
		_, total, done := noteStatus(s)
		t.Errorf("second service scan total=%d done=%d, want 4 4", total, done)
	}
	if n := countGoroutines("(*Scanner).backgroundResolveNotes("); n != 1 {
		t.Errorf("%d service scans run, want 1", n)
	}
}

// A service scan with hosts still in its queue is not complete.
func TestQueuedHostsKeepServiceScanRunning(t *testing.T) {
	recordSYN(t)
	s, own := orderScanner(t, 0)
	s.state.Hosts = []models.HostEntry{{IP: hostIn(own[0], 1), IPVersion: 4}}
	runNoteScan(t, s)
	waitNotes(t, s, 1)
	noteQueueDelay = 300 * time.Millisecond
	s.addHosts(0, []models.HostEntry{{IP: hostIn(own[0], 2), IPVersion: 4}})
	for {
		run, total, done := noteStatus(s)
		if total == 2 && done == 2 {
			break
		}
		if !run {
			t.Fatalf("not running with total=%d done=%d, want it to run until both hosts are done", total, done)
		}
		time.Sleep(time.Millisecond)
	}
	if !waitUntil(5*time.Second, func() bool { run, _, _ := noteStatus(s); return !run }) {
		t.Error("still running with every host done")
	}
}

// A host ends up with the same name whether the service scan reads its
// certificate before or after the name lookup asks it.
func TestNameIsTheSameWhicheverComesFirst(t *testing.T) {
	const both, certOnly = "192.0.2.20", "192.0.2.21"
	for _, certFirst := range []bool{true, false} {
		s := loopbackScanner(t)
		names := recordNames(t, s)
		names.names[both] = "from-ptr"
		s.state.Hosts = []models.HostEntry{{IP: both, IPVersion: 4}, {IP: certOnly, IPVersion: 4}}
		cert := func() {
			s.state.Mu.Lock()
			defer s.state.Mu.Unlock()
			s.setNoteLocked(both, "HTTPS 443", "from-cert")
			s.setNoteLocked(certOnly, "HTTPS 443", "from-cert")
		}
		if certFirst {
			cert()
		}
		s.resolveHostnames(context.Background())
		if !certFirst {
			cert()
		}
		hosts := hostsByIP(s)
		if a, b := hosts[both].Hostname, hosts[certOnly].Hostname; a != "from-ptr" || b != "from-cert" {
			t.Errorf("certificate first %v: names %q and %q, want from-ptr and from-cert", certFirst, a, b)
		}
	}
}

// An L3 probe whose addresses each take an entry of the kernel's neighbour
// table is kept apart from the SYN scans: it waits for the one that runs, and
// the next one waits for it. One that goes through a gateway is not.
func TestDirectL3ProbeKeptApartFromSYNScans(t *testing.T) {
	for _, direct := range []bool{true, false} {
		t.Run(fmt.Sprintf("direct %v", direct), func(t *testing.T) {
			s, p, l := phaseScanner(t)
			var list []string
			for i := range 230 {
				list = append(list, hostIn(parseNet(t, "192.0.2.0/24"), 10+i))
			}
			p.found[phaseARP] = list
			if direct {
				nextHops = ownHops
			}
			probing, inSYN, release, next := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
			p.hold[phaseOnLink], p.hold[phaseHarvest] = probing, make(chan struct{})
			l.during = func(n int) {
				switch n {
				case 1:
					close(inSYN)
					<-release
				case 2:
					close(next)
				}
			}
			s.Start()
			waitSignal(t, inSYN, "the first batch")
			close(p.hold[phaseHarvest])
			began := func() bool { return p.count(phaseOnLink) == 1 }
			if got := waitUntil(300*time.Millisecond, began); got != !direct {
				t.Errorf("probe beside a SYN scan is %v, want %v", got, !direct)
			}
			close(release)
			if !waitUntil(5*time.Second, began) {
				t.Fatal("the probe did not start after the SYN scan")
			}
			if got := waitUntil(300*time.Millisecond, func() bool { return closed(next) }); got != !direct {
				t.Errorf("next SYN scan beside the probe is %v, want %v", got, !direct)
			}
			close(probing)
			waitSignal(t, next, "the second batch")
			waitStatus(t, s, "done")
		})
	}
}

// Stop ends a direct L3 probe and the SYN scan that waits for it.
func TestStopDuringDirectL3Probe(t *testing.T) {
	s, p, l := phaseScanner(t)
	nextHops = ownHops
	p.hold[phaseOnLink] = make(chan struct{}) // until Stop
	s.Start()
	if !waitUntil(8*time.Second, func() bool { return p.count(phaseOnLink) == 1 }) {
		t.Fatal("the L3 probe did not start")
	}
	before := l.batchCount()
	s.Stop()
	for _, fn := range []string{"run", "backgroundResolveNotes"} {
		if !waitUntil(3*time.Second, func() bool { return countGoroutines("(*Scanner)."+fn+"(") == 0 }) {
			t.Errorf("%s did not end after Stop", fn)
		}
	}
	if n := l.batchCount(); n != before {
		t.Errorf("%d batches scanned after Stop, want none", n-before)
	}
}
