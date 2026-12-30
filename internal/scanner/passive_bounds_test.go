package scanner

import (
	"context"
	"net"
	"testing"
	"time"

	"net-finder/internal/models"
)

func passiveScanner(t *testing.T, subnet *net.IPNet) *Scanner {
	t.Helper()
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	fakeLookups(t)
	own := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x05}
	local := subnet.IP.To4()
	local = net.IPv4(local[0], local[1], local[2], 5).To4()
	s := NewScanner(lo, local, nil, nil, own, []*net.IPNet{subnet}, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	return s
}

func senderMAC(i int) string {
	return net.HardwareAddr{0x02, 0x10, 0, 0, byte(i >> 8), byte(i)}.String()
}

// Any device on the link can send ARP from any address. A burst of forged
// senders used to make the scanner learn and sweep a subnet for each and list
// every sender; now public senders outside the known subnets are ignored and
// private ones are learned a few subnets at a time.
func TestPassiveLearningIsBounded(t *testing.T) {
	_, known, _ := net.ParseCIDR("192.0.2.0/24")
	s := passiveScanner(t, known)
	s.ownAddrs.Store(&[]net.IP{net.IPv4(10, 1, 0, 5)}) // no public address
	defer func(f func(*net.Interface) int) { ipv4PrefixLen = f }(ipv4PrefixLen)
	ipv4PrefixLen = func(*net.Interface) int { return 24 }
	// The learned subnets are swept: behind a router (nothing to harvest)
	// and by a probe that sends nothing.
	oldRouted, oldProbe := routedSubnets, l3ProbeStream
	t.Cleanup(func() { routedSubnets, l3ProbeStream = oldRouted, oldProbe })
	routedSubnets = func(string) []*net.IPNet {
		return []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}}
	}
	probed := make(chan struct{}, 1)
	l3ProbeStream = func(context.Context, []*net.IPNet, net.IP, time.Duration, func(string)) map[string]bool {
		select {
		case probed <- struct{}{}:
		default:
		}
		return nil
	}

	observed := make(map[string]string)
	for i := 0; i < 1000; i++ { // public senders, each in its own /24
		observed[net.IPv4(198, 18, byte(i>>2), byte(i)).String()] = senderMAC(i)
	}
	for i := 0; i < 10; i++ { // private senders in ten /24s
		observed[net.IPv4(10, 77, byte(i), 9).String()] = senderMAC(2000 + i)
	}
	s.ingestObserved(0, nil, observed, map[string][]string{})
	waitSignal(t, probed, "the sweep of the learned subnets")
	if !waitUntil(5*time.Second, func() bool { return !s.bgScanning() }) {
		t.Fatal("the sweep of the learned subnets did not end")
	}

	s.subnetsMu.RLock()
	learned, total := s.family4.learned(), len(s.subnets)
	s.subnetsMu.RUnlock()
	if learned != maxNewSubnetsWindow || total != 1+maxNewSubnetsWindow {
		t.Fatalf("learned %d subnets (%d in all), want %d", learned, total, maxNewSubnetsWindow)
	}
	for _, h := range s.GetHosts() {
		if ip := net.ParseIP(h.IP); !ip.IsPrivate() || s.findSubnet(ip) == "" {
			t.Errorf("host %s listed outside the learned subnets", h.IP)
		}
	}
	if n := len(s.GetHosts()); n != maxNewSubnetsWindow {
		t.Errorf("%d hosts listed, want one per learned subnet (%d)", n, maxNewSubnetsWindow)
	}
}

// Over many watch windows, passive ARP and passive NDP each add as many
// subnets as SetMaxLearnedSubnets says, 64 when it was not called.
func TestLearnedSubnetsLimit(t *testing.T) {
	defer func(f func(*net.Interface) int) { ipv4PrefixLen = f }(ipv4PrefixLen)
	ipv4PrefixLen = func(*net.Interface) int { return 24 }
	oldRouted, oldProbe := routedSubnets, l3ProbeStream
	t.Cleanup(func() { routedSubnets, l3ProbeStream = oldRouted, oldProbe })
	routedSubnets = func(string) []*net.IPNet {
		return []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}}
	}
	l3ProbeStream = func(context.Context, []*net.IPNet, net.IP, time.Duration, func(string)) map[string]bool { return nil }

	_, known, _ := net.ParseCIDR("192.0.2.0/24")
	for _, limit := range []int{0, 1, 6, 70} { // 0: not set
		s := passiveScanner(t, known)
		want := 64
		if limit > 0 {
			s.SetMaxLearnedSubnets(limit)
			want = limit
		}
		for i := range 100 {
			v4 := net.IPv4(10, 77, byte(i), 9).String()
			v6 := net.IP{0x20, 0x01, 0x0d, 0xb8, 0, byte(i), 15: 9}.String()
			s.ingestObserved(0, nil, map[string]string{v4: senderMAC(i)}, map[string][]string{})
			s.ingestObservedV6(0, nil, map[string]string{v6: senderMAC(i)}, map[string][]string{})
		}
		if !waitUntil(5*time.Second, func() bool { return !s.bgScanning() }) {
			t.Fatal("the sweep of the learned subnets did not end")
		}
		if v4, v6 := len(s.snapshotSubnets())-1, len(s.snapshotSubnetsV6()); v4 != want || v6 != want {
			t.Errorf("limit %d: learned %d IPv4 and %d IPv6 subnets, want %d of each", limit, v4, v6, want)
		}
		s.nameJobs.Wait()
	}
}

// Inside a known subnet, a watch window lists at most maxNewHostsWindow new
// hosts; the rest are taken in later windows.
func TestPassiveHostsPerWindowBounded(t *testing.T) {
	known := &net.IPNet{IP: net.IPv4(10, 9, 0, 0).To4(), Mask: net.CIDRMask(16, 32)}
	s := passiveScanner(t, known)
	observed := make(map[string]string)
	for i := 0; i < 600; i++ {
		observed[net.IPv4(10, 9, byte(1+i/200), byte(1+i%200)).String()] = senderMAC(i)
	}
	s.ingestObserved(0, nil, observed, map[string][]string{})
	if n := len(s.GetHosts()); n != maxNewHostsWindow {
		t.Fatalf("%d hosts listed in one window, want %d", n, maxNewHostsWindow)
	}
	s.ingestObserved(0, nil, observed, map[string][]string{})
	if n := len(s.GetHosts()); n != 2*maxNewHostsWindow {
		t.Fatalf("%d hosts after two windows, want %d", n, 2*maxNewHostsWindow)
	}
}

// A device sending LLDP with a new chassis ID each time no longer grows the
// neighbour list past maxProtoEntries; known neighbours still update.
func TestProtoListsBounded(t *testing.T) {
	var list []models.LLDPNeighbor
	key := func(e models.LLDPNeighbor) string { return e.ChassisID + "-" + e.PortID }
	for round := 0; round < 3; round++ {
		var entries []models.LLDPNeighbor
		for i := 0; i < 600; i++ {
			entries = append(entries, models.LLDPNeighbor{ChassisID: senderMAC(round*600 + i), PortID: "1"})
		}
		added := newEntries(list, entries, key)
		list = deduplicateLLDP(append(list, entries...))
		list, added = capEntries(list, added)
		want := min(600, max(0, maxProtoEntries-round*600))
		if len(added) != want {
			t.Fatalf("round %d: %d mailed as new, want %d", round, len(added), want)
		}
	}
	if len(list) != maxProtoEntries {
		t.Fatalf("list holds %d, want %d", len(list), maxProtoEntries)
	}
	first := list[0]
	first.SysName = "renamed"
	list = deduplicateLLDP(append(list, first))
	list, _ = capEntries(list, nil)
	if list[0].SysName != "renamed" {
		t.Errorf("known neighbour not updated past the bound")
	}
}

// A watch of a scan that was stopped and replaced still returns the frames it
// caught in its last window; what it found is not written into the new scan.
func TestOldScanWritesNothingIntoTheNewOne(t *testing.T) {
	_, known, _ := net.ParseCIDR("192.0.2.0/24")
	s := passiveScanner(t, known)
	s.state.Mu.Lock()
	s.dataGen = 2
	s.state.Mu.Unlock()

	old := uint64(1)
	s.ingestObserved(old, nil, map[string]string{"192.0.2.7": senderMAC(7)}, map[string][]string{})
	if got := s.addHosts(old, []models.HostEntry{{IP: "192.0.2.8", IPVersion: 4}}); got != nil {
		t.Errorf("old scan added hosts %v", got)
	}
	if got := s.addConflicts(old, []models.ConflictEntry{{IP: "192.0.2.9", MACs: []string{senderMAC(1), senderMAC(2)}}}); got != nil {
		t.Errorf("old scan added conflicts %v", got)
	}
	if hosts := s.GetHosts(); len(hosts) != 0 {
		t.Fatalf("new scan's hosts = %v, want none", hosts)
	}
	s.ingestObserved(2, nil, map[string]string{"192.0.2.7": senderMAC(7)}, map[string][]string{})
	if hosts := s.GetHosts(); len(hosts) != 1 {
		t.Fatalf("current scan's own write lost: %v", hosts)
	}
}
