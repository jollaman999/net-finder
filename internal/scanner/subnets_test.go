package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/netutil"
	"net-finder/internal/protocol"
)

func learnedCount(s *Scanner, version int) int {
	mu, _, f := s.family(version)
	mu.RLock()
	defer mu.RUnlock()
	return f.learned()
}

// markSubnets records where subnets on the list come from.
func markSubnets(s *Scanner, version int, from origin, nets ...*net.IPNet) {
	_, _, f := s.family(version)
	if f.info == nil {
		f.info = make(map[string]*subnetInfo)
	}
	for _, n := range nets {
		f.info[n.String()] = &subnetInfo{from: from}
	}
}

func resetLeftScan(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		netutil.SetLeftScan(nil)
		netutil.HoldSends(false)
		netutil.SetGoneSources(nil, nil)
	})
}

// fakeLink stands in for the host's configuration.
type fakeLink struct {
	mac  net.HardwareAddr // none, so the scanner lists no host for itself
	mu   sync.Mutex
	link netutil.LinkState
	err  error
}

func (l *fakeLink) read(string) (netutil.LinkState, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.link, l.err
}

// set gives the interface the addresses (IP/len) and routes.
func (l *fakeLink) set(t *testing.T, addrs, routes []string) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.link = netutil.LinkState{Up: true, Index: 2, MAC: l.mac}
	for _, a := range addrs {
		ip, n, err := net.ParseCIDR(a)
		if err != nil {
			t.Fatal(err)
		}
		l.link.Addrs = append(l.link.Addrs, &net.IPNet{IP: ip, Mask: n.Mask})
	}
	for _, r := range routes {
		l.link.Routed = append(l.link.Routed, parseNet(t, r))
	}
}

const (
	netA, addrA = "192.0.2.0/24", "192.0.2.5/24"
	netB, addrB = "198.51.100.0/24", "198.51.100.5/24"
	netR        = "203.0.113.0/24" // routed
	net6, addr6 = "2001:db8:1::/64", "2001:db8:1::5/64"
	net7, addr7 = "2001:db8:2::/64", "2001:db8:2::5/64"
)

// learnedNet is the i-th private subnet a sender stands for.
func learnedNet(i int) *net.IPNet {
	return &net.IPNet{IP: net.IPv4(10, 77, byte(i), 0).To4(), Mask: net.CIDRMask(24, 32)}
}

// linkScanner is a scanner of generation 1, past its scan phase, whose
// subnets follow a fakeLink with addrs and routes. What it sweeps goes to
// swept, and nothing is sent.
func linkScanner(t *testing.T, addrs, routes []string, heard ...*net.IPNet) (s *Scanner, l *fakeLink, swept chan string) {
	t.Helper()
	resetLeftScan(t)
	s = loopbackScanner(t)
	fakeLookups(t)
	t.Cleanup(s.nameJobs.Wait)
	l = &fakeLink{}
	l.set(t, addrs, routes)
	s.readLink = l.read
	s.self.Store(pickIdentity(s.me(), l.link))
	s.ipMode = models.IPModeBoth
	found := Subnets{own: ownIPs(l.link)}
	found.V4, found.info4 = startSubnets(l.link.SubnetsV4(), heard, l.link.Routed, time.Now())
	found.V6, found.info6 = startSubnets(l.link.SubnetsV6(), nil, nil, time.Now())
	s.subnets, s.subnetsV6 = found.V4, found.V6
	s.SetSubnets(found)
	s.gen, s.dataGen, s.active = 1, 1, true
	s.stopCh, s.bgStopCh = make(chan struct{}), make(chan struct{})
	s.family4.taken, s.family6.taken = 1, 1
	swept = make(chan string, 1024)
	oldRouted, oldStream, oldHarvest, oldNDP, oldLen := routedSubnets, l3ProbeStream, harvestMACs, ndpScanFn, ipv4PrefixLen
	t.Cleanup(func() {
		s.sweepJobs.Wait()
		routedSubnets, l3ProbeStream, harvestMACs, ndpScanFn, ipv4PrefixLen = oldRouted, oldStream, oldHarvest, oldNDP, oldLen
	})
	ipv4PrefixLen = func(*net.Interface) int { return 24 }
	routedSubnets = func(string) []*net.IPNet { return nil }
	harvestMACs = func(context.Context, *net.Interface, []*net.IPNet, net.IP, *protocol.SubnetIdentityStore, time.Duration) *protocol.ARPResult {
		return nil
	}
	l3ProbeStream = func(_ context.Context, nets []*net.IPNet, _ net.IP, _ time.Duration, _ func(string)) map[string]bool {
		swept <- netNames(nets)
		return nil
	}
	ndpScanFn = func(_ context.Context, _ *net.Interface, _ net.IP, _ net.HardwareAddr, _ []*net.IPNet, _ time.Duration) (*protocol.NDPResult, error) {
		swept <- "ndp"
		return protocol.NewNDPResult(), nil
	}
	return s, l, swept
}

func scanned(s *Scanner) []string {
	var out []string
	for _, n := range slices.Concat(s.snapshotSubnets(), s.snapshotSubnetsV6()) {
		out = append(out, n.String())
	}
	slices.Sort(out)
	return out
}

func wantScanned(t *testing.T, s *Scanner, when string, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := scanned(s); !slices.Equal(got, want) {
		t.Errorf("%s: the subnets are %v, want %v", when, got, want)
	}
}

func noSweep(t *testing.T, swept chan string, when string) {
	t.Helper()
	select {
	case n := <-swept:
		t.Errorf("%s: %s was swept", when, n)
	case <-time.After(100 * time.Millisecond):
	}
}

func nextSweep(t *testing.T, swept chan string) string {
	t.Helper()
	select {
	case n := <-swept:
		return n
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was swept")
		return ""
	}
}

// age makes the configuration's loss of sn happen d ago.
func age(s *Scanner, version int, sn string, d time.Duration) {
	mu, _, f := s.family(version)
	mu.Lock()
	defer mu.Unlock()
	f.info[sn].gone = time.Now().Add(-d)
}

func put(s *Scanner, version int, ips ...string) {
	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	for i, ip := range ips {
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, MAC: senderMAC(i), IPVersion: version, Subnet: s.findSubnet(net.ParseIP(ip))})
	}
}

// A subnet that turns up while the scanner runs is added, and it alone is
// swept. With no scan running nothing is sent, and one whose scan phase has
// not taken the list yet sweeps it itself.
func TestNewSubnetIsAddedAndSwept(t *testing.T) {
	all := []string{netA, netB, netR, net6, net7}
	for _, c := range []struct {
		name  string
		set   func(s *Scanner)
		sweep bool
	}{
		{"running", func(*Scanner) {}, true},
		{"stopped", func(s *Scanner) { s.active = false }, false},
		{"scan phase yet to take the list", func(s *Scanner) { s.family4.taken, s.family6.taken = 0, 0 }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, l, swept := linkScanner(t, []string{addrA, addr6}, nil)
			c.set(s)
			s.matchLink(false)
			wantScanned(t, s, "before", netA, net6)
			noSweep(t, swept, "before")
			l.set(t, []string{addrA, addrB, addr6, addr7}, []string{netR})
			s.matchLink(false)
			wantScanned(t, s, "after", all...)
			if !c.sweep {
				noSweep(t, swept, "after")
				return
			}
			got := []string{nextSweep(t, swept), nextSweep(t, swept)}
			slices.Sort(got)
			if want := []string{netB + ", " + netR, "ndp"}; !slices.Equal(got, want) {
				t.Errorf("swept %v, want %v", got, want)
			}
			s.matchLink(false)
			noSweep(t, swept, "at the next reading")
		})
	}
}

// A subnet the configuration lost goes a minute later, and not at all when it
// is back by then or something else names it.
func TestLostSubnetGoesAfterTheGrace(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA, addrB, addr6, addr7}, []string{netR})
	put(s, 4, "192.0.2.10", "198.51.100.10", "203.0.113.10")
	put(s, 6, "2001:db8:2::10")
	hosts := len(s.GetHosts())
	l.set(t, []string{addrA, addr6}, nil)
	if again := s.matchLink(false); again <= 0 || again > s.times.grace {
		t.Errorf("to be read again in %v, want within the grace of %v", again, s.times.grace)
	}
	wantScanned(t, s, "just lost", netA, netB, netR, net6, net7)

	l.set(t, []string{addrA, addrB, addr6, addr7}, []string{netR})
	s.matchLink(false)
	l.set(t, []string{addrA, addr6}, []string{netB}) // still there as a routed one
	s.matchLink(false)
	for _, n := range []string{netR, netB} {
		age(s, 4, n, s.times.grace+time.Second)
	}
	age(s, 6, net7, s.times.grace-5*time.Second)
	s.matchLink(false)
	wantScanned(t, s, "one gone, one routed, one in its grace", netA, netB, net6, net7)
	if n := len(s.GetHosts()); n != hosts-1 {
		t.Errorf("%d hosts listed, want %d", n, hosts-1)
	}
	age(s, 6, net7, s.times.grace)
	s.matchLink(false)
	wantScanned(t, s, "all over", netA, netB, net6)
}

// A subnet of the interface that was heard in ARP as well stays as a heard one
// when the interface loses it, until it goes quiet.
func TestLostSubnetStaysWhileHeard(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA}, nil, parseNet(t, netB))
	l.set(t, []string{addrA, addrB}, nil)
	s.matchLink(false)
	l.set(t, []string{addrA}, nil)
	s.matchLink(false)
	age(s, 4, netB, s.times.grace)
	s.matchLink(false)
	wantScanned(t, s, "off the interface", netA, netB)
	long := time.Now().Add(-s.times.quiet - time.Second)
	in := s.family4.info[netB]
	in.heard, in.swept = long, long
	s.family4.watchSince, s.family4.watchLast = long, time.Now()
	s.matchLink(false)
	wantScanned(t, s, "quiet", netA)
}

// While the interface is down or gone nothing is taken out, and the grace
// starts over once it is back.
func TestDownInterfaceKeepsSubnets(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA, addrB}, nil)
	l.set(t, []string{addrA}, nil)
	s.matchLink(false)
	age(s, 4, netB, time.Hour)
	l.link.Up = false
	s.matchLink(false)
	s.matchLink(true)
	l.link.Up, l.err = true, errors.New("no such interface")
	s.matchLink(false)
	l.err = nil
	s.matchLink(false)
	wantScanned(t, s, "back up", netA, netB)
	age(s, 4, netB, s.times.grace)
	s.matchLink(false)
	wantScanned(t, s, "a minute later", netA)
}

// A scan the user starts begins with the subnets of now.
func TestStartMatchesSubnets(t *testing.T) {
	quietNet := learnedNet(1)
	for name, start := range map[string]func(s *Scanner){
		"start":  (*Scanner).Start,
		"switch": func(s *Scanner) { s.Restart(models.IPModeIPv4) },
	} {
		t.Run(name, func(t *testing.T) {
			s, l, _ := linkScanner(t, []string{addrA, addrB}, nil, quietNet, learnedNet(2), learnedNet(3))
			quietScan(t, s)
			s.ipMode = models.IPModeIPv4
			for i, d := range []time.Duration{s.times.quiet + time.Second, time.Second, time.Hour} {
				in := s.family4.info[learnedNet(1+i).String()]
				in.heard, in.swept = time.Now().Add(-d), time.Now().Add(-d)
			}
			put(s, 4, "198.51.100.10", net.IPv4(10, 77, 3, 9).String())
			l.set(t, []string{addrA}, nil)
			start(s)
			t.Cleanup(s.Stop)
			// The one with a host found and the one just heard stay.
			wantScanned(t, s, "scanning again", netA, learnedNet(2).String(), learnedNet(3).String())
		})
	}
}

// Everything found in a subnet goes with it and nothing is mailed; what lies
// in another subnet stays, and so does a host an SSH target sees.
func TestLostSubnetTakesItsStateAlong(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA, addrB}, nil)
	const gone, held, clash, other = "198.51.100.10", "198.51.100.20", "198.51.100.30", "192.0.2.10"
	put(s, 4, gone, held, clash, other)
	s.ObserveSSH("sw1", []models.SSHObservation{{IP: held, MAC: senderMAC(1)}, {IP: clash, MAC: senderMAC(2)}, {IP: clash, MAC: senderMAC(900)}})
	s.state.Mu.Lock()
	s.state.Conflicts = nil
	for _, ip := range []string{gone, held, clash, other} {
		s.state.Conflicts = append(s.state.Conflicts, models.ConflictEntry{IP: ip, MACs: []string{senderMAC(2), senderMAC(900)}, Subnet: s.findSubnet(net.ParseIP(ip))})
		s.state.ARPAlerts = append(s.state.ARPAlerts, models.ARPSpoofAlert{IP: ip})
		s.hostMissCount[ip] = 2
		s.hostnameMap[ip], s.certNames[ip] = "n", "c"
		s.sameHost.openPorts[ip] = []int{22}
		s.sameHost.found[ip] = sameHostFound{key: "k"}
		s.scanAnsweredLocked(ip, []string{senderMAC(1)})
	}
	s.state.ARPAlerts = append(s.state.ARPAlerts, models.ARPSpoofAlert{IP: protocol.OverflowIP, Subnet: netB}, models.ARPSpoofAlert{IP: protocol.OverflowIP, Subnet: netA})
	s.noteQueueSig = make(chan struct{}, 1)
	s.noteQueue = slices.Clone(s.state.Hosts)
	s.ssh.mails = nil
	s.state.Mu.Unlock()
	mac := s.subnetIDs.MAC(netB)

	l.set(t, []string{addrA}, nil)
	s.matchLink(true)

	var hosts, conflicts, alerts, queued []string
	for _, h := range s.GetHosts() {
		hosts = append(hosts, h.IP+" "+h.Subnet)
	}
	for _, c := range s.GetConflicts() {
		conflicts = append(conflicts, c.IP)
	}
	for _, a := range s.GetARPAlerts() {
		alerts = append(alerts, a.IP+a.Subnet)
	}
	for _, h := range s.noteQueue {
		queued = append(queued, h.IP)
	}
	slices.Sort(hosts)
	for what, c := range map[string][2][]string{
		"hosts":     {hosts, {other + " " + netA, held + " ", clash + " "}},
		"conflicts": {conflicts, {clash, other}}, // clash: the target sees both devices
		"alerts":    {alerts, {other + netA, protocol.OverflowIP + netA}},
		"queue":     {queued, {held, clash, other}},
	} {
		if slices.Sort(c[1]); !slices.Equal(slices.Sorted(slices.Values(c[0])), c[1]) {
			t.Errorf("%s left: %q, want %q", what, c[0], c[1])
		}
	}
	if s.hostnameMap[gone] != "" || s.certNames[gone] != "" || s.hostMissCount[gone] != 0 || s.sameHost.openPorts[gone] != nil || s.ssh.scanAt[gone] != nil {
		t.Error("the name, ports or misses of a host that left are kept")
	}
	if _, ok := s.sameHost.found[gone]; ok {
		t.Error("the same-host verdict of a host that left is kept")
	}
	if s.hostnameMap[other] == "" || s.sameHost.openPorts[other] == nil {
		t.Error("what is known of a host in another subnet was dropped")
	}
	if len(s.ssh.mails) != 0 {
		t.Errorf("%d mails queued, want none", len(s.ssh.mails))
	}
	if !s.subnetIDs.IsSyntheticMAC(mac.String()) || bytes.Equal(s.subnetIDs.MAC(netB), mac) {
		t.Error("the subnet's synthetic identity is to be dropped, its MAC still known as ours")
	}

	// The target's host leaves when the target no longer sees it.
	s.ForgetSSH("sw1")
	if n := len(s.GetHosts()); n != 1 {
		t.Errorf("%d hosts once the SSH target is gone, want 1", n)
	}
}

// Work begun before a subnet left sends nothing more there, and its late
// answers are not listed. Another subnet and an SSH target's host are not
// held back.
func TestNothingIsSentToALostSubnet(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA, addrB}, nil)
	const gone, held, mine = "198.51.100.10", "198.51.100.20", "192.0.2.10"
	put(s, 4, gone, held, mine)
	s.ObserveSSH("sw1", []models.SSHObservation{{IP: held}})
	check := func(when string, want map[string]bool) {
		t.Helper()
		for ip, skip := range want {
			if got := netutil.Excluded(net.ParseIP(ip)); got != skip {
				t.Errorf("%s: probes to %s held back: %v, want %v", when, ip, got, skip)
			}
			if netutil.ExcludedHost(ip, "") {
				t.Errorf("%s: %s is shown as on the exclusion list", when, ip)
			}
		}
	}
	check("before", map[string]bool{gone: false, held: false, mine: false})
	l.set(t, []string{addrA}, nil)
	s.matchLink(true)
	check("after", map[string]bool{gone: true, held: false, mine: false})

	res := protocol.NewARPResult()
	res.Add(net.ParseIP(gone), net.HardwareAddr{2, 0, 0, 0, 0, 1})
	res.Add(net.ParseIP(gone), net.HardwareAddr{4, 0, 0, 0, 0, 1})
	for _, late := range []struct {
		what string
		add  func()
	}{
		{"L3 probe", func() { s.mergeL3IPs(1, []string{gone}) }},
		{"ARP sweep", func() { s.mergeARPResult(1, res) }},
		{"ARP scan", func() { s.processARPResults(1, res) }},
	} {
		late.add()
		if slices.ContainsFunc(s.GetHosts(), func(h models.HostEntry) bool { return h.IP == gone }) {
			t.Errorf("a late answer to the %s put a host of the lost subnet back", late.what)
		}
		if c := s.GetConflicts(); len(c) != 0 {
			t.Errorf("a late answer to the %s opened conflicts %v", late.what, c)
		}
	}

	l.set(t, []string{addrA, addrB}, nil)
	s.matchLink(true)
	check("back", map[string]bool{gone: false, held: false, mine: false})
}

func ingest(s *Scanner, ip string) {
	s.ingestObserved(1, s.bgStopCh, map[string]string{ip: senderMAC(1)}, map[string][]string{})
}

// The hosts of a subnet that was just taken off the interface still answer
// what was sent to them: that does not bring it back. A sender later on does.
func TestEchoDoesNotBringALostSubnetBack(t *testing.T) {
	s, l, swept := linkScanner(t, []string{addrA, addrB}, nil)
	l.set(t, []string{addrA}, nil)
	s.matchLink(true)
	ingest(s, "198.51.100.10")
	wantScanned(t, s, "at once", netA)
	s.family4.left[0].at = time.Now().Add(-s.times.echo)
	ingest(s, "198.51.100.10")
	wantScanned(t, s, "a minute later", netA, netB)
	if n := nextSweep(t, swept); n != netB {
		t.Errorf("swept %s, want %s", n, netB)
	}
}

// A heard subnet goes once it has been silent for quiet, swept, with no host
// listed and the watch listening all the while; its place is free again.
func TestQuietLearnedSubnetGoes(t *testing.T) {
	sn := learnedNet(1)
	for _, c := range []struct {
		name  string
		set   func(s *Scanner, in *subnetInfo)
		stays bool
	}{
		{"quiet", func(*Scanner, *subnetInfo) {}, false},
		{"heard", func(_ *Scanner, in *subnetInfo) { in.heard = time.Now() }, true},
		{"has a host", func(s *Scanner, _ *subnetInfo) { put(s, 4, hostIn(sn, 9)) }, true},
		{"not swept", func(_ *Scanner, in *subnetInfo) { in.swept = time.Time{} }, true},
		{"watch only just began", func(s *Scanner, _ *subnetInfo) { s.family4.watchSince = time.Now() }, true},
		{"nobody watches", func(s *Scanner, _ *subnetInfo) { s.family4.watchLast = time.Now().Add(-time.Minute) }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _, swept := linkScanner(t, []string{addrA}, nil)
			s.ownAddrs.Store(&[]net.IP{s.me().ip})
			s.SetMaxLearnedSubnets(1)
			long := time.Now().Add(-s.times.quiet - time.Second)
			ingest(s, hostIn(sn, 9))
			nextSweep(t, swept)
			s.sweepJobs.Wait()
			s.state.Mu.Lock()
			s.state.Hosts = nil
			s.state.Mu.Unlock()
			in := s.family4.info[sn.String()]
			in.heard = long
			s.family4.watchSince, s.family4.watchLast = long, time.Now()
			c.set(s, in)
			s.matchLink(false)
			if c.stays {
				wantScanned(t, s, "after", netA, sn.String())
				return
			}
			wantScanned(t, s, "after", netA)
			ingest(s, hostIn(learnedNet(2), 9))
			wantScanned(t, s, "with the place taken by another", netA, learnedNet(2).String())
		})
	}
}

// A sender that shows up now and then in a subnet found empty does not have
// it swept each time; the sender itself is listed.
func TestEmptySubnetIsNotSweptAgain(t *testing.T) {
	sn := learnedNet(1)
	ip := hostIn(sn, 9)
	s, _, swept := linkScanner(t, []string{addrA}, nil)
	leave := func() {
		s.sweepJobs.Wait()
		s.state.Mu.Lock()
		s.state.Hosts = nil
		s.state.Mu.Unlock()
		s.subnetsMu.Lock()
		long := time.Now().Add(-s.times.quiet - time.Second)
		s.family4.info[sn.String()].heard = long
		s.family4.watchSince, s.family4.watchLast = long, time.Now()
		s.subnetsMu.Unlock()
		s.matchLink(false)
		wantScanned(t, s, "quiet", netA)
	}
	ingest(s, ip)
	nextSweep(t, swept)
	s.answeredIn(4, []string{ip}) // the sender itself answering is nobody new
	leave()
	for range 3 {
		ingest(s, ip)
		wantScanned(t, s, "heard again", netA, sn.String())
		noSweep(t, swept, "heard again")
		if h := s.GetHosts(); len(h) != 1 || h[0].IP != ip || h[0].Subnet != sn.String() {
			t.Fatalf("hosts %v, want the sender", h)
		}
		leave()
	}
	s.family4.left[0].swept = time.Now().Add(-s.times.resweep)
	ingest(s, ip)
	nextSweep(t, swept)
	s.answeredIn(4, []string{hostIn(sn, 40)})
	leave()
	ingest(s, ip)
	if n := nextSweep(t, swept); n != sn.String() {
		t.Errorf("swept %s, want %s, which had another host", n, sn)
	}
}

// Subnets that come and go do not fill the memory of those that left.
func TestLeftSubnetsAreBounded(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA}, nil)
	s.active = false
	for i := range maxLeftSubnets + 10 {
		l.set(t, []string{addrA}, []string{(&net.IPNet{IP: net.IPv4(10, byte(i>>8), byte(i), 0).To4(), Mask: net.CIDRMask(24, 32)}).String()})
		s.matchLink(true)
	}
	if n := len(s.family4.left); n != maxLeftSubnets {
		t.Errorf("%d subnets remembered as left, want %d", n, maxLeftSubnets)
	}
}

// With -s the subnets stay as given, whatever is heard and whatever changes.
func TestGivenSubnetsStay(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA}, nil)
	s.follow4, s.follow6 = false, false
	s.SetSubnets(Subnets{given: true})
	l.set(t, []string{addrB}, nil)
	s.matchForScan()
	for i := range 3 {
		ip := hostIn(learnedNet(i), 9)
		ingest(s, ip)
		s.ingestObservedV6(1, nil, map[string]string{fmt.Sprintf("2001:db8:%d::9", 7+i): senderMAC(1)}, map[string][]string{})
	}
	wantScanned(t, s, "with -s", netA)
	if h := s.GetHosts(); len(h) != 0 {
		t.Errorf("hosts outside the given subnets listed: %v", h)
	}
}

// The watch takes the subnets of public and shared-space senders by the
// addresses the interface has now, as at the start.
func TestWatchTakesSendersAsAtTheStart(t *testing.T) {
	private, public := net.IPv4(10, 1, 0, 5).String()+"/24", addrA
	shared := net.IPv4(100, 64, 1, 5).String() + "/24"
	sharedSender, publicSender := net.IPv4(100, 64, 9, 9).String(), "203.0.113.9"
	for _, c := range []struct {
		own, sender string
		taken       bool
	}{
		{private, publicSender, false}, {private, sharedSender, false}, {private, hostIn(learnedNet(1), 9), true},
		{public, publicSender, true}, {public, sharedSender, true}, {shared, sharedSender, true}, {shared, publicSender, false},
	} {
		t.Run(c.own+" "+c.sender, func(t *testing.T) {
			s, l, _ := linkScanner(t, []string{private}, nil)
			l.set(t, []string{c.own}, nil)
			s.matchLink(true)
			n := len(scanned(s))
			ingest(s, c.sender)
			if got := len(scanned(s)) > n; got != c.taken {
				t.Errorf("taken: %v, want %v", got, c.taken)
			}
		})
	}
}

// A learned /24 inside a subnet the interface gets is scanned as part of it.
func TestLearnedSubnetMergesIntoAWiderOne(t *testing.T) {
	sn := learnedNet(1)
	s, l, _ := linkScanner(t, []string{addrA}, nil, sn)
	put(s, 4, hostIn(sn, 9))
	wide := (&net.IPNet{IP: net.IPv4(10, 77, 0, 0).To4(), Mask: net.CIDRMask(16, 32)}).String()
	l.set(t, []string{addrA, net.IPv4(10, 77, 0, 5).String() + "/16"}, nil)
	s.matchLink(false)
	wantScanned(t, s, "after", netA, wide)
	if h := s.GetHosts(); len(h) != 1 || h[0].Subnet != wide {
		t.Errorf("hosts %v, want the one of %s listed in %s", h, sn, wide)
	}
}

// WatchInterface acts on a notice once things have settled, takes a burst as
// one change, and reads again by itself when none comes.
func TestWatchInterfaceSettles(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA}, nil)
	s.active = false
	s.times.settle, s.times.settleMax, s.times.poll = 150*time.Millisecond, time.Second, time.Hour
	var reads atomic.Int32
	s.readLink = func(n string) (netutil.LinkState, error) { reads.Add(1); return l.read(n) }
	notices := make(chan func(), 1)
	s.watchLink = func(ctx context.Context, _ string, changed func()) error {
		notices <- changed
		<-ctx.Done()
		return nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.WatchInterface(ctx); close(done) }()
	changed := <-notices
	l.set(t, []string{addrA, addrB}, nil)
	for range 200 {
		changed()
	}
	if !waitUntil(5*time.Second, func() bool { return len(s.snapshotSubnets()) == 2 }) {
		t.Fatal("the new subnet was not added")
	}
	time.Sleep(400 * time.Millisecond)
	// A look at the first and at those after it, and the reading once settled.
	if n := reads.Load(); n > 4 {
		t.Errorf("a burst of notices had the configuration read %d times", n)
	}
	// Notices that never pause do not put it off for good.
	stop := make(chan struct{})
	go func() {
		for !closed(stop) {
			changed()
			time.Sleep(10 * time.Millisecond)
		}
	}()
	l.set(t, []string{addrA, addrB}, []string{netR})
	if !waitUntil(5*time.Second, func() bool { return len(s.snapshotSubnets()) == 3 }) {
		t.Error("nothing was read while notices kept coming")
	}
	close(stop)
	cancel()
	waitSignal(t, done, "WatchInterface")

	// No notices at all.
	s.times.poll = 50 * time.Millisecond
	s.watchLink = func(context.Context, string, func()) error { return errors.New("no netlink") }
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	done = make(chan struct{})
	go func() { s.WatchInterface(ctx); close(done) }()
	l.set(t, []string{addrA}, nil)
	for _, n := range []string{netB, netR} {
		if !waitUntil(5*time.Second, func() bool {
			s.subnetsMu.RLock()
			defer s.subnetsMu.RUnlock()
			return !s.family4.info[n].gone.IsZero()
		}) {
			t.Fatal("the configuration was not read without notices")
		}
	}
	cancel()
	waitSignal(t, done, "WatchInterface")
}

// What is found before the start goes in the order it is scanned in, each
// subnet once, with all its origins.
func TestStartSubnets(t *testing.T) {
	a, b, r := parseNet(t, netA), parseNet(t, netB), parseNet(t, netR)
	half := parseNet(t, "203.0.113.128/25")
	inA := parseNet(t, "192.0.2.128/25")
	list, info := startSubnets([]*net.IPNet{a}, []*net.IPNet{inA, b}, []*net.IPNet{b, r, half, inA}, time.Now())
	var got []string
	for _, n := range list {
		got = append(got, n.String())
	}
	if want := []string{netA, netB, netR}; !slices.Equal(got, want) {
		t.Errorf("subnets %v, want %v", got, want)
	}
	if f := info[netA].from; f != fromAddr {
		t.Errorf("origin of %s %b", netA, f)
	}
	if f := info[netB].from; f != fromStart|fromRoute {
		t.Errorf("origin of %s %b", netB, f)
	}
	if f := info[netR].from; f != fromRoute {
		t.Errorf("origin of %s %b", netR, f)
	}
}

// A host an SSH target saw is held back like the others of a lost subnet once
// no target sees it, also when the scan had found it itself.
func TestLostSubnetForgetsWhatSSHSawBefore(t *testing.T) {
	const mine, other = "192.0.2.10", "192.0.2.11"
	sees := []models.SSHObservation{{IP: mine, MAC: senderMAC(1)}, {IP: other, MAC: senderMAC(2)}}
	for _, c := range []struct {
		what string
		drop func(s *Scanner)
	}{
		{"forgotten", func(s *Scanner) { s.ForgetSSH("sw1") }},
		{"aged", func(s *Scanner) {
			s.state.Mu.Lock()
			s.sshAgeLocked(time.Now().Add(2 * sshAge))
			s.state.Mu.Unlock()
		}},
	} {
		t.Run(c.what, func(t *testing.T) {
			s, l, _ := linkScanner(t, []string{addrA, addrB, "203.0.113.5/24"}, nil)
			put(s, 4, mine, other)
			// One subnet has left before the target saw the host.
			l.set(t, []string{addrA, addrB}, nil)
			s.matchLink(true)
			s.ObserveSSH("sw1", sees)
			c.drop(s)
			s.ObserveSSH("sw2", sees[1:])
			l.set(t, []string{addrB}, nil)
			s.matchLink(true)
			if got := hostMACs(s); len(got) != 1 || got[other] == "" {
				t.Fatalf("hosts = %v, want only %s, which a target sees", got, other)
			}
			s.mergeL3IPs(1, []string{mine})
			if _, back := hostMACs(s)[mine]; back {
				t.Error("a late answer put the host back")
			}
			if !netutil.Excluded(net.ParseIP(mine)) {
				t.Error("it is still sent to")
			}
			if netutil.Excluded(net.ParseIP(other)) {
				t.Error("the host a target sees is held back")
			}
		})
	}
}
