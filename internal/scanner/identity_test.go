package scanner

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/netutil"
	"net-finder/internal/protocol"
)

// genOf is the generation live now, 0 for none.
func genOf(s *Scanner) uint64 {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if !s.active {
		return 0
	}
	return s.gen
}

// quietScan has the scans of s send nothing, whatever it sends from.
func quietScan(t *testing.T, s *Scanner) {
	t.Helper()
	old := arpScanFn
	arpScanFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, time.Duration) (*protocol.ARPResult, error) {
		return protocol.NewARPResult(), nil
	}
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
		arpScanFn = old
	})
}

// A change of what the scan sends from has it begin anew, and only that.
func TestIdentityChange(t *testing.T) {
	const mac2 = "00:11:22:00:00:77"
	start := []string{addrA, addr6, "fe80::5/64"}
	for _, c := range []struct {
		what  string
		addrs []string
		mac   string
		index int
		anew  bool
		ip    string // sent from after it, "" for none
		ip6   string
	}{
		{"nothing", start, "", 0, false, "192.0.2.5", "2001:db8:1::5"},
		{"another address beside", []string{"192.0.2.4/24", addrA, addrB, "2001:db8:1::4/64", addr6, "fe80::4/64", "fe80::5/64"}, "", 0, false, "192.0.2.5", "2001:db8:1::5"},
		{"another IPv4 address", []string{"192.0.2.6/24", addr6, "fe80::5/64"}, "", 0, true, "192.0.2.6", "2001:db8:1::5"},
		{"another IPv6 address of the subnet", []string{addrA, "2001:db8:1::6/64", "fe80::5/64"}, "", 0, false, "192.0.2.5", "2001:db8:1::6"},
		{"an IPv6 address of another subnet", []string{addrA, "2001:db8:9::6/64", "fe80::5/64"}, "", 0, true, "192.0.2.5", "2001:db8:9::6"},
		{"another link-local address", []string{addrA, addr6, "fe80::6/64"}, "", 0, true, "192.0.2.5", "2001:db8:1::5"},
		{"another MAC", start, mac2, 0, true, "192.0.2.5", "2001:db8:1::5"},
		{"made anew", start, "", 9, true, "192.0.2.5", "2001:db8:1::5"},
	} {
		t.Run(c.what, func(t *testing.T) {
			s, l, _ := linkScanner(t, start, nil)
			quietScan(t, s)
			s.gen, s.dataGen, s.genSelf = 1, 1, s.me()
			before := s.me()
			if c.mac != "" {
				l.mac = mustMAC(t, c.mac)
			}
			l.set(t, c.addrs, nil)
			if c.index != 0 {
				l.link.Index = c.index
			}
			s.matchLink(false)
			if got := genOf(s) != 1; got != c.anew {
				t.Errorf("scanning anew: %v, want %v", got, c.anew)
			}
			me := s.me()
			if me.ip.String() != c.ip || me.ip6.String() != c.ip6 || !sameMAC(me.mac, l.mac) || me.iface.Index != l.link.Index {
				t.Errorf("it sends from %v on %d, want %s and %s", me, me.iface.Index, c.ip, c.ip6)
			}
			if !c.anew && me != before && c.ip6 == before.ip6.String() {
				t.Error("the identity was replaced for nothing")
			}
			if before.ip.String() != "192.0.2.5" || before.iface.Index == 9 {
				t.Error("the identity a job may hold was changed")
			}
			// Once is enough.
			gen := genOf(s)
			s.matchLink(false)
			if genOf(s) != gen {
				t.Error("it began anew again with nothing changed")
			}
		})
	}
}

// While an address is missing with none in its place, as while DHCP renews
// it, nothing begins anew and nothing is counted against the hosts.
func TestLostAddressIsWaitedFor(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA, addr6}, nil)
	quietScan(t, s)
	s.genSelf = s.me()
	before := s.me()
	l.set(t, []string{addr6}, nil)
	if again := s.matchLink(false); again > s.times.grace {
		t.Errorf("looked at again in %v", again)
	}
	if s.me() != before || genOf(s) != 1 || s.holdsLink(before) {
		t.Errorf("after the loss it sends from %v in scan %d", s.me(), genOf(s))
	}
	l.set(t, []string{addrA, addr6}, nil)
	s.matchLink(false)
	if s.me() != before || genOf(s) != 1 || !s.link.lost.IsZero() || !s.holdsLink(before) {
		t.Errorf("back again, it sends from %v in scan %d", s.me(), genOf(s))
	}

	// Gone for good: what is left is sent from, without a new scan.
	l.set(t, []string{addr6}, nil)
	s.matchLink(false)
	s.link.lost = s.link.lost.Add(-s.times.grace)
	s.matchLink(false)
	if me := s.me(); me.ip != nil || me.ip6 == nil || genOf(s) != 1 {
		t.Errorf("given up, it sends from %v in scan %d", me, genOf(s))
	}
	if s.holdsLink(before) {
		t.Error("jobs of the old identity still go on")
	}

	// Another in its place begins one new scan, however often it changes.
	for i, a := range []string{"192.0.2.6/24", "192.0.2.7/24", "192.0.2.8/24"} {
		l.set(t, []string{a, addr6}, nil)
		s.matchLink(false)
		if g := genOf(s); g != 2 {
			t.Fatalf("change %d: scan %d, want 2", i, g)
		}
	}
	s.link.switched = s.link.switched.Add(-s.times.grace)
	s.matchLink(false)
	if me := s.me(); genOf(s) != 3 || me.ip.String() != "192.0.2.8" {
		t.Errorf("later it sends from %v in scan %d", me, genOf(s))
	}
}

// The system retires a temporary IPv6 address every few days. The next one of
// the subnet is taken up without a new scan, but for one that is still in its
// scan phase, whose NDP scan sends from the address.
func TestRetiredTemporaryAddress(t *testing.T) {
	const next = "2001:db8:1::6/64"
	for _, c := range []struct {
		what    string
		running bool
		scan    uint64
	}{{"after the scan phase", false, 1}, {"in the scan phase", true, 2}} {
		t.Run(c.what, func(t *testing.T) {
			s, l, _ := linkScanner(t, []string{addrA, next, addr6}, nil)
			quietScan(t, s)
			l.set(t, []string{addrA, addr6, next}, nil)
			s.self.Store(&identity{iface: s.me().iface, mac: s.me().mac, ip: s.me().ip, ip6: net.ParseIP("2001:db8:1::5")})
			s.genSelf, s.running = s.me(), c.running
			old := s.me()
			l.set(t, []string{addrA, next}, nil)
			s.matchLink(false)
			if s.me().ip6.String() != "2001:db8:1::6" || genOf(s) != c.scan {
				t.Errorf("it sends from %v in scan %d, want scan %d", s.me(), genOf(s), c.scan)
			}
			if !netutil.SourceGone(old.ip6) || held() {
				t.Errorf("old address gone: %v, sends held: %v", netutil.SourceGone(old.ip6), held())
			}
		})
	}
}

// With no scan there the change is taken up, and none is started.
func TestIdentityChangeWhileStopped(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA}, nil)
	s.active = false
	l.set(t, []string{"192.0.2.6/24"}, nil)
	s.matchLink(false)
	if s.me().ip.String() != "192.0.2.6" || genOf(s) != 0 {
		t.Errorf("it sends from %v in scan %d", s.me(), genOf(s))
	}
}

// A scan of one IP version is not begun anew for the other.
func TestIdentityChangeOfTheOtherVersion(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA, addr6}, nil)
	quietScan(t, s)
	s.genSelf = s.me()
	s.SetIPMode(models.IPModeIPv4)
	l.set(t, []string{addrA, "2001:db8:1::6/64"}, nil)
	s.matchLink(false)
	if s.me().ip6.String() != "2001:db8:1::6" || genOf(s) != 1 {
		t.Errorf("it sends from %v in scan %d", s.me(), genOf(s))
	}
}

// With -s the subnets stay, and the address the scan sends from is followed
// all the same.
func TestGivenSubnetsFollowTheIdentity(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA}, nil)
	quietScan(t, s)
	s.follow, s.follow4, s.follow6 = false, false, false
	s.SetSubnets(Subnets{given: true, own: ownIPs(l.link)})
	s.genSelf = s.me()
	if !s.follow {
		t.Fatal("the interface is not watched with -s")
	}
	l.set(t, []string{"192.0.2.6/24", addrB}, nil)
	s.matchLink(false)
	wantScanned(t, s, "with -s", netA)
	if s.me().ip.String() != "192.0.2.6" || genOf(s) != 2 || !s.isSelf("198.51.100.5") {
		t.Errorf("it sends from %v in scan %d", s.me(), genOf(s))
	}
}

// While the link is down the silence of the hosts counts for nothing, also
// when it goes down in the middle of a re-check. It is told once.
func TestSilenceWhileTheLinkIsDown(t *testing.T) {
	for _, c := range []struct {
		what string
		down func(l *fakeLink)
	}{
		{"down", func(l *fakeLink) { l.link.Up = false }},
		{"not there", func(l *fakeLink) { l.err = errors.New("no such device") }},
		{"without its address", func(l *fakeLink) { l.link.Addrs = nil }},
		{"another", func(l *fakeLink) { l.link.Index = 9 }},
	} {
		t.Run(c.what, func(t *testing.T) {
			s, l, _ := linkScanner(t, []string{addrA}, nil)
			put(s, 4, "192.0.2.10")
			asked, during := 0, false
			old, oldL3 := probeIPsFn, l3ProbeIPsFn
			t.Cleanup(func() { probeIPsFn, l3ProbeIPsFn = old, oldL3 })
			set := func() { l.mu.Lock(); defer l.mu.Unlock(); c.down(l) }
			probeIPsFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, []net.IP, time.Duration) (*protocol.ARPResult, error) {
				asked++
				if during {
					set()
				}
				return protocol.NewARPResult(), nil
			}
			l3ProbeIPsFn = func(context.Context, []net.IP, time.Duration) map[string]bool { return nil }
			recheck := func() { s.reverifyHostsAndConflicts(context.Background(), 1) }

			recheck()
			if asked != 1 || s.hostMissCount["192.0.2.10"] != 1 {
				t.Fatalf("asked %d times, %d misses with the link up", asked, s.hostMissCount["192.0.2.10"])
			}
			during = true
			recheck()
			for range 2 * maxHostMisses {
				recheck()
			}
			if asked != 2 || s.hostMissCount["192.0.2.10"] != 1 || len(s.GetHosts()) != 1 {
				t.Errorf("asked %d times, %d misses, %d hosts left", asked, s.hostMissCount["192.0.2.10"], len(s.GetHosts()))
			}
		})
	}
}

func TestLinkDownIsToldOnce(t *testing.T) {
	s, l, _ := linkScanner(t, []string{addrA}, nil)
	log := captureLog(t, logx.LevelInfo)
	for _, up := range []bool{true, false, false, false, true, true} {
		l.link.Up = up
		s.matchLink(false)
	}
	if n := strings.Count(log.String(), "[WARN]"); n != 2 || strings.Count(log.String(), "is down") != 1 || strings.Count(log.String(), "is back after") != 1 {
		t.Errorf("%d warnings, want one as it went down and one as it came back:\n%s", n, log)
	}
}

// A SYN scan waits for the link, and is made again when the link went while
// it ran: every port looked closed. It is given up with the identity.
func TestSYNScanWaitsForTheLink(t *testing.T) {
	s := loopbackScanner(t)
	me := s.me()
	holds := []bool{false, true, false, true, true} // before, then around each scan
	s.linkHolds = func(*identity) bool {
		h := holds[0]
		if len(holds) > 1 {
			holds = holds[1:]
		}
		return h
	}
	scans := 0
	open, err := whileLinkHolds(s, me, nil, func() (map[string][]int, error) {
		scans++
		return map[string][]int{"192.0.2.9": {scans}}, nil
	})
	if err != nil || scans != 2 || open["192.0.2.9"][0] != 2 {
		t.Errorf("%d scans gave %v, %v; want the second", scans, open, err)
	}

	holds = []bool{false}
	stop := make(chan struct{})
	close(stop)
	if _, err := whileLinkHolds(s, me, stop, func() (map[string][]int, error) { t.Error("scanned"); return nil, nil }); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	setSelf(s, func(me *identity) { me.ip = nil })
	if _, err := whileLinkHolds(s, me, nil, func() (map[string][]int, error) { t.Error("scanned"); return nil, nil }); err == nil {
		t.Error("the hosts of an identity given up are not left to be tried again")
	}
}

func TestPickIdentity(t *testing.T) {
	addrs := func(cidrs ...string) (l netutil.LinkState) {
		for _, c := range cidrs {
			ip, n, err := net.ParseCIDR(c)
			if err != nil {
				t.Fatal(err)
			}
			l.Addrs = append(l.Addrs, &net.IPNet{IP: ip, Mask: n.Mask})
		}
		return l
	}
	me := pickIdentity(&identity{iface: &net.Interface{Name: "x0"}}, addrs(addrB, addrA, "fe80::1/64", addr7, addr6))
	if me.ip.String() != "198.51.100.5" || len(me.ip) != net.IPv4len || me.ip6.String() != "2001:db8:2::5" || me.ll6.String() != "fe80::1" {
		t.Errorf("picked %v", me)
	}
	if n := pickIdentity(me, addrs(addrA, addrB, addr6)); n.ip.String() != "198.51.100.5" || n.ip6.String() != "2001:db8:1::5" || n.ll6 != nil {
		t.Errorf("then %v", n)
	}
	if n := me.only(true, false); n.ip == nil || n.ip6 != nil || n.ll6 != nil || me.ip6 == nil {
		t.Errorf("IPv4 only: %v of %v", n, me)
	}
}

// held reports whether what the scan sends waits now.
func held() bool {
	ch := make(chan struct{})
	close(ch)
	return !netutil.WaitSends(ch)
}

// What the scan sends waits from the first notice of a change until it is
// known what became of the interface, and nothing is sent from what it has no
// more after that.
func TestSendsWaitForTheInterface(t *testing.T) {
	const mac2 = "00:11:22:00:00:77"
	s, l, _ := linkScanner(t, []string{addrA, addr6}, nil)
	quietScan(t, s)
	l.mac = mustMAC(t, selfMAC)
	l.set(t, []string{addrA, addr6}, nil)
	s.self.Store(pickIdentity(s.me(), l.link))
	s.genSelf = s.me()
	was := s.me()
	step := func(when string, up bool, addrs []string, look func(), want bool) {
		t.Helper()
		l.set(t, addrs, nil)
		l.link.Up = up
		look()
		if held() != want {
			t.Errorf("%s: sends wait: %v, want %v", when, !want, want)
		}
	}
	match := func() { s.matchLink(false) }
	both := []string{addrA, addr6}
	step("nothing changed", true, both, s.peekLink, false)
	step("another address beside", true, []string{addrB, addrA, addr6}, s.peekLink, false)
	step("lost", true, []string{addr6}, s.peekLink, true)
	step("back", true, both, s.peekLink, false)
	step("lost for longer", true, []string{addr6}, match, true)
	step("back", true, both, match, false)
	step("down", false, both, s.peekLink, true)
	step("down for longer", false, both, match, true)
	step("up", true, both, match, false)
	if netutil.SourceGone(was.ip) || s.me() != was {
		t.Error("the address is given up though it came back")
	}
	l.mac = mustMAC(t, mac2)
	step("another address and MAC", true, []string{"192.0.2.6/24", addr6}, s.peekLink, true)
	step("taken up", true, []string{"192.0.2.6/24", addr6}, match, false)
	if !netutil.SourceGone(was.ip) || netutil.SourceGone(was.ip6) || netutil.SourceGone(s.me().ip) {
		t.Error("the old address alone must not be sent from")
	}
	s.link.switched = time.Time{}
	step("the old one again", true, both, match, false)
	if netutil.SourceGone(was.ip) || !netutil.SourceGone(net.IPv4(192, 0, 2, 6)) {
		t.Error("an address that came back must be sent from again")
	}
	// A user who starts a scan is not kept waiting.
	step("lost as a scan is started", true, []string{addr6}, s.Start, false)
}
