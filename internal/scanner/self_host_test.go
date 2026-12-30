package scanner

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// The scanner does not answer its own ARP, so it used to be missing from
// the host list; it is listed like any other host, left out of the service
// scan.
func TestScannerListsItself(t *testing.T) {
	_, sn, _ := net.ParseCIDR("192.0.2.0/24")
	own := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x05}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	s := NewScanner(lo, net.ParseIP("192.0.2.5").To4(), nil, nil, own, []*net.IPNet{sn}, nil, models.IPModeIPv4, nil)

	arp := &protocol.ARPResult{Entries: map[string][]net.HardwareAddr{
		"192.0.2.9": {net.HardwareAddr{0x02, 0, 0, 0, 0, 0x09}},
	}}
	s.processARPResults(0, arp)

	hosts := s.GetHosts()
	var self *models.HostEntry
	for i := range hosts {
		if hosts[i].IP == "192.0.2.5" {
			self = &hosts[i]
		}
	}
	if len(hosts) != 2 || self == nil {
		t.Fatalf("hosts = %+v, want 192.0.2.9 and the scanner's 192.0.2.5", hosts)
	}
	if self.MAC != own.String() || self.Subnet != "192.0.2.0/24" || self.IPVersion != 4 {
		t.Fatalf("scanner's entry = %+v, want MAC %s, subnet 192.0.2.0/24, IPv4", *self, own)
	}

	v4, v6 := s.noteTargets(hosts, map[string]bool{})
	if len(v4) != 1 || v4[0] != "192.0.2.9" || len(v6) != 0 {
		t.Fatalf("service scan targets = %v %v, want only 192.0.2.9", v4, v6)
	}
}

// Outside every scanned subnet the scanner is not listed.
func TestScannerNotListedOutsideSubnets(t *testing.T) {
	_, sn, _ := net.ParseCIDR("198.51.100.0/24")
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	s := NewScanner(lo, net.ParseIP("192.0.2.5").To4(), nil, nil, net.HardwareAddr{2, 0, 0, 0, 0, 5}, []*net.IPNet{sn}, nil, models.IPModeIPv4, nil)
	if h := s.selfHosts(4); len(h) != 0 {
		t.Fatalf("selfHosts = %+v, want none", h)
	}
}

const (
	selfMAC  = "00:11:22:00:00:05"
	otherNIC = "00:11:22:00:00:06" // this machine's, on another interface
	thiefMAC = "00:aa:bb:00:00:09"
)

// selfScanner is a scanner with two IPv4 and two global IPv6 addresses.
func selfScanner(t *testing.T) (*Scanner, *fakeLink) {
	t.Helper()
	s, l, _ := linkScanner(t, []string{addrA, addrB, addr6, "2001:db8:1::6/64", "fe80::5/64"}, nil)
	l.mac = mustMAC(t, selfMAC)
	l.link.MAC = l.mac
	s.self.Store(pickIdentity(s.me(), l.link))
	s.interfaceMACs = func() map[string]bool { return map[string]bool{selfMAC: true, otherNIC: true} }
	s.readMachineMACs()
	return s, l
}

func hostMACs(s *Scanner) map[string]string {
	out := make(map[string]string)
	for _, h := range s.GetHosts() {
		if _, twice := out[h.IP]; twice {
			out[h.IP] = "twice"
			continue
		}
		out[h.IP] = h.MAC
	}
	return out
}

func answers(t *testing.T, of map[string][]string) *protocol.ARPResult {
	t.Helper()
	res := protocol.NewARPResult()
	for ip, macs := range of {
		for _, m := range macs {
			hw, err := net.ParseMAC(m)
			if err != nil {
				t.Fatal(err)
			}
			res.Add(net.ParseIP(ip), hw)
		}
	}
	return res
}

// Every address of the scan interface is the scanner's own, listed with its
// MAC. Those but the one the scan sends from were listed as hosts without a
// MAC, as the L3 probe found them, and mailed.
func TestScannerListsAllItsAddresses(t *testing.T) {
	s, _ := selfScanner(t)
	s.state.Hosts = []models.HostEntry{{IP: "198.51.100.5", IPVersion: 4, Sources: []string{"a target"}}}
	s.processARPResults(1, answers(t, map[string][]string{"192.0.2.9": {thiefMAC}, "192.0.2.5": {otherNIC}}))
	s.processNDPResults(1, &protocol.NDPResult{Entries: map[string][]net.HardwareAddr{}})
	if added := s.mergeL3IPs(1, []string{"198.51.100.5", "198.51.100.30"}); len(added) != 1 || added[0].IP != "198.51.100.30" {
		t.Errorf("the L3 probe added %+v, want only 198.51.100.30", added)
	}
	want := map[string]string{
		"192.0.2.5": selfMAC, "198.51.100.5": selfMAC, "192.0.2.9": thiefMAC, "198.51.100.30": "",
		"2001:db8:1::5": selfMAC, "2001:db8:1::6": selfMAC,
	}
	if got := hostMACs(s); len(got) != len(want) {
		t.Errorf("hosts = %v, want %v", got, want)
	} else {
		for ip, mac := range want {
			if got[ip] != mac {
				t.Errorf("%s is listed with %q, want %q", ip, got[ip], mac)
			}
		}
	}
	if c := s.GetConflicts(); len(c) != 0 {
		t.Errorf("the answer of another interface of this machine opened %+v", c)
	}
	if v4, v6 := s.noteTargets(s.GetHosts(), map[string]bool{}); slices.Contains(v4, "198.51.100.5") || len(v6) != 0 {
		t.Errorf("service scan targets %v %v hold the scanner's own", v4, v6)
	}
}

// Another device that uses one of the scanner's addresses is a genuine
// conflict, though the scanner's MAC is at its other addresses too. It stays
// while the device answers and is resolved once it does not.
func TestConflictOnOwnAddress(t *testing.T) {
	for _, ip := range []string{"192.0.2.5", "198.51.100.5"} {
		t.Run(ip, func(t *testing.T) {
			s, _ := selfScanner(t)
			s.processARPResults(1, answers(t, nil))
			put(s, 4, "192.0.2.30") // one to ask at every re-check
			s.mergeARPResult(1, answers(t, map[string][]string{ip: {thiefMAC}}))
			check := func(when string) {
				t.Helper()
				c := s.GetConflicts()
				if len(c) != 1 || c[0].IP != ip || c[0].Kind != "conflict" || !slices.Equal(c[0].MACs, []string{selfMAC, thiefMAC}) {
					t.Fatalf("%s: conflicts = %+v, want one at %s with both MACs", when, c, ip)
				}
				if got := hostMACs(s)[ip]; got != selfMAC {
					t.Fatalf("%s: %s is listed with %q", when, ip, got)
				}
			}
			check("found")

			oldProbe, oldL3, oldRemote := probeIPsFn, l3ProbeIPsFn, reprobeRemoteFn
			t.Cleanup(func() { probeIPsFn, l3ProbeIPsFn, reprobeRemoteFn = oldProbe, oldL3, oldRemote })
			there := map[string][]string{ip: {thiefMAC}}
			probeIPsFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, []net.IP, time.Duration) (*protocol.ARPResult, error) {
				return answers(t, there), nil
			}
			reprobeRemoteFn = func(context.Context, *net.Interface, []*net.IPNet, []net.IP, []net.IP, *protocol.SubnetIdentityStore, time.Duration) *protocol.ARPResult {
				return answers(t, there)
			}
			l3ProbeIPsFn = func(context.Context, []net.IP, time.Duration) map[string]bool { return nil }
			s.reverifyIPv4(context.Background(), 1, s.me())
			check("re-checked")
			// Opened while a re-check that did not ask there was under way.
			there = nil
			conflicts, probed := s.state.Conflicts, probeIPsFn
			s.state.Conflicts = nil
			probeIPsFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, []net.IP, time.Duration) (*protocol.ARPResult, error) {
				s.state.Conflicts = conflicts
				return answers(t, nil), nil
			}
			s.reverifyIPv4(context.Background(), 1, s.me())
			check("not asked")
			probeIPsFn = probed
			s.reverifyIPv4(context.Background(), 1, s.me())
			if c := s.GetConflicts(); len(c) != 0 {
				t.Fatalf("the other device is gone, still %+v", c)
			}
		})
	}
}

// An address given to the interface while a scan is there is listed as the
// scanner's, also when another device had it.
func TestNewOwnAddressIsListed(t *testing.T) {
	s, l := selfScanner(t)
	s.processARPResults(1, answers(t, map[string][]string{"192.0.2.9": {thiefMAC}}))
	l.set(t, []string{addrA, addrB, addr6, "192.0.2.9/24", "192.0.2.8/24"}, nil)
	s.matchLink(false)
	got := hostMACs(s)
	if got["192.0.2.9"] != selfMAC || got["192.0.2.8"] != selfMAC {
		t.Errorf("hosts = %v, want the scanner at 192.0.2.8 and .9", got)
	}
	s.active = false
	l.set(t, []string{addrA, addrB, addr6, "192.0.2.7/24"}, nil)
	s.matchLink(false)
	if _, listed := hostMACs(s)["192.0.2.7"]; listed {
		t.Error("an address is listed while no scan is there")
	}
}

// The watch reports another device at the scanner's address, not another
// interface of this machine.
func TestWatchKnowsItself(t *testing.T) {
	s, _ := selfScanner(t)
	s.processARPResults(1, answers(t, nil))
	old := monitorARPFn
	t.Cleanup(func() { monitorARPFn = old })
	round := 0
	monitorARPFn = func(_ string, baseline map[string][]string, _ string, _ func(string) string, _ time.Duration, _ <-chan struct{}) ([]models.ARPSpoofAlert, map[string]string, error) {
		round++
		if round == 2 {
			close(s.bgStopCh)
			return nil, nil, nil
		}
		if !slices.Equal(baseline["198.51.100.5"], []string{selfMAC}) {
			t.Errorf("the watch goes by %v", baseline)
		}
		alert := func(mac string) models.ARPSpoofAlert {
			return models.ARPSpoofAlert{IP: "198.51.100.5", OldMACs: []string{selfMAC}, NewMAC: mac, AlertType: "spoof", Severity: "warning", Count: 1}
		}
		return []models.ARPSpoofAlert{alert(otherNIC), alert(thiefMAC)}, nil, nil
	}
	s.backgroundARPMonitor(1, s.bgStopCh)
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if a := s.state.ARPAlerts; len(a) != 1 || a[0].NewMAC != thiefMAC {
		t.Errorf("alerts = %+v, want one for %s", a, thiefMAC)
	}
	if c := s.state.Conflicts; len(c) != 1 || c[0].Kind != "conflict" {
		t.Errorf("conflicts = %+v, want a genuine one", c)
	}
}

// Two devices of one vendor that take two of our addresses are two genuine
// conflicts, not the pair of a redundant deployment as at others' addresses.
func TestTwoOwnAddressesTaken(t *testing.T) {
	mine := func(_, mac string) bool { return mac == selfMAC }
	for _, c := range []struct {
		selfAt func(ip, mac string) bool
		kind   string
	}{{mine, "conflict"}, {nil, "likely"}} {
		conflicts := []models.ConflictEntry{
			{IP: "192.0.2.5", MACs: []string{selfMAC, "00:11:33:00:00:09"}},
			{IP: "198.51.100.5", MACs: []string{selfMAC, "00:11:33:00:00:0a"}},
		}
		if c.selfAt == nil { // the MAC alone would do as well
			conflicts[1].MACs[0] = otherNIC
		}
		classifyConflicts(conflicts, nil, c.selfAt)
		for _, e := range conflicts {
			if e.Kind != c.kind {
				t.Errorf("%s: %s (%s), want %s", e.IP, e.Kind, e.Reason, c.kind)
			}
		}
	}
}
