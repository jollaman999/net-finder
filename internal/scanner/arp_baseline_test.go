package scanner

import (
	"net"
	"slices"
	"testing"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// newBaselineScanner returns a scanner whose name lookups find nothing and
// send nothing. The lookups it starts in the background end before the
// test does.
func newBaselineScanner(t *testing.T) *Scanner {
	t.Helper()
	_, sn, _ := net.ParseCIDR("192.0.2.0/24")
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	fakeLookups(t)
	own := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x05}
	s := NewScanner(lo, net.ParseIP("192.0.2.5").To4(), nil, nil, own, []*net.IPNet{sn}, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	return s
}

// An address DHCP hands to another device used to stay at the first MAC in
// the ARP watch's table, so every re-check reported the new device again and
// the conflict it opened was resolved and reopened every 30 seconds. The
// re-check now takes the new MAC, and the next watch window accepts it.
func TestReprobedMACIsAdopted(t *testing.T) {
	s := newBaselineScanner(t)
	const (
		oldMAC  = "02:00:00:00:00:60"
		newMAC  = "02:00:00:00:01:60"
		bondA   = "02:00:00:00:00:70"
		bondB   = "02:00:00:00:00:71"
		twoA    = "02:00:00:00:00:80"
		twoB    = "02:00:00:00:01:80"
		silentM = "02:00:00:00:00:90"
	)
	s.state.Hosts = []models.HostEntry{
		{IP: "192.0.2.60", MAC: oldMAC, Vendor: "Old", IPVersion: 4},
		{IP: "192.0.2.70", MAC: bondA, IsBond: true, BondMACs: []string{bondA, bondB}, IPVersion: 4},
		{IP: "192.0.2.80", MAC: twoA, IPVersion: 4},
		{IP: "192.0.2.90", MAC: silentM, IPVersion: 4},
		{IP: "192.0.2.5", MAC: "02:00:00:00:00:05", IPVersion: 4},
	}

	if got := s.hostBaseline(4)["192.0.2.60"]; !slices.Equal(got, []string{oldMAC}) {
		t.Fatalf("baseline before = %v, want [%s]", got, oldMAC)
	}

	current := map[string]map[string]bool{
		"192.0.2.60": {newMAC: true},              // moved to another device
		"192.0.2.70": {bondB: true},               // the bond's other port
		"192.0.2.80": {twoA: true, twoB: true},    // two devices: a conflict, not a move
		"192.0.2.5":  {"02:00:00:00:09:99": true}, // the scanner's own entry is left alone
	}
	s.state.Mu.Lock()
	s.adoptReprobedMACs(4, current, map[string]string{newMAC: "New"})
	s.state.Mu.Unlock()

	want := map[string]string{
		"192.0.2.60": newMAC,
		"192.0.2.70": bondA,
		"192.0.2.80": twoA,
		"192.0.2.90": silentM,
		"192.0.2.5":  "02:00:00:00:00:05",
	}
	for _, h := range s.GetHosts() {
		if h.MAC != want[h.IP] {
			t.Errorf("%s MAC = %s, want %s", h.IP, h.MAC, want[h.IP])
		}
		if h.IP == "192.0.2.60" && h.Vendor != "New" {
			t.Errorf("192.0.2.60 vendor = %q, want New", h.Vendor)
		}
		if h.IP == "192.0.2.70" && !h.IsBond {
			t.Errorf("192.0.2.70 lost its bond")
		}
	}

	if got := s.hostBaseline(4)["192.0.2.60"]; !slices.Equal(got, []string{newMAC}) {
		t.Fatalf("baseline after = %v, want [%s]", got, newMAC)
	}
}

// The watch's table holds every MAC of a bond and of an open conflict, so
// neither is reported as a change while it lasts.
func TestARPBaselineHoldsBondAndConflictMACs(t *testing.T) {
	s := newBaselineScanner(t)
	s.state.Hosts = []models.HostEntry{
		{IP: "192.0.2.70", MAC: "02:00:00:00:00:70", IsBond: true, BondMACs: []string{"02:00:00:00:00:70", "02:00:00:00:00:71"}, IPVersion: 4},
		{IP: "192.0.2.80", MAC: "02:00:00:00:00:80", IPVersion: 4},
		{IP: "2001:db8::80", MAC: "02:00:00:00:00:80", IPVersion: 6},
	}
	s.state.Conflicts = []models.ConflictEntry{
		{IP: "192.0.2.80", MACs: []string{"02:00:00:00:00:80", "02:00:00:00:01:80"}},
	}
	b := s.hostBaseline(4)
	if got := b["192.0.2.70"]; !slices.Equal(got, []string{"02:00:00:00:00:70", "02:00:00:00:00:71"}) {
		t.Errorf("bond baseline = %v", got)
	}
	if got := b["192.0.2.80"]; !slices.Equal(got, []string{"02:00:00:00:00:80", "02:00:00:00:01:80"}) {
		t.Errorf("conflict baseline = %v", got)
	}
	if _, ok := b["2001:db8::80"]; ok {
		t.Errorf("IPv6 host in the ARP baseline")
	}
}

// IPv6 hosts move the same way. The NDP watch's table keeps every MAC the
// scan saw for an address still listed with one of them, as an address
// answered from two MACs that are not one bond is listed with only the
// first, and drops the scan's MACs once the address has moved or its host
// is gone.
func TestNDPBaselineFollowsMovedHost(t *testing.T) {
	s := newBaselineScanner(t)
	const (
		oldMAC = "02:00:00:00:00:60"
		newMAC = "02:00:00:00:01:60"
		first  = "02:00:00:00:00:70"
		second = "02:00:00:00:01:70"
	)
	s.state.Hosts = []models.HostEntry{
		{IP: "2001:db8::60", MAC: oldMAC, IPVersion: 6},
		{IP: "2001:db8::70", MAC: first, IPVersion: 6},
		{IP: "192.0.2.60", MAC: oldMAC, IPVersion: 4},
	}
	s.ndpResult = &protocol.NDPResult{Entries: map[string][]net.HardwareAddr{
		"2001:db8::60": {mustMAC(t, oldMAC)},
		"2001:db8::70": {mustMAC(t, first), mustMAC(t, second)},
		"2001:db8::80": {mustMAC(t, "02:00:00:00:00:80")}, // its host is gone
	}}

	s.state.Mu.Lock()
	s.adoptReprobedMACs(6, map[string]map[string]bool{
		"2001:db8::60": {newMAC: true},
		"192.0.2.60":   {newMAC: true}, // an IPv4 host is not touched by the IPv6 re-check
	}, nil)
	s.state.Mu.Unlock()

	b := s.ndpBaseline()
	if got := b["2001:db8::60"]; !slices.Equal(got, []string{newMAC}) {
		t.Errorf("moved host baseline = %v, want [%s]", got, newMAC)
	}
	if got := b["2001:db8::70"]; !slices.Equal(got, []string{first, second}) {
		t.Errorf("two-MAC address baseline = %v, want both", got)
	}
	if _, ok := b["192.0.2.60"]; ok {
		t.Errorf("IPv4 host in the NDP baseline")
	}
	if got, ok := b["2001:db8::80"]; ok {
		t.Errorf("gone host's address in the NDP baseline: %v", got)
	}
	for _, h := range s.GetHosts() {
		if h.IP == "192.0.2.60" && h.MAC != oldMAC {
			t.Errorf("IPv4 host changed by the IPv6 re-check: %s", h.MAC)
		}
	}
}

func mustMAC(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	m, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// When an address goes to another device, the old device's name and services
// are dropped from the host and from the caches, so the new device is named
// and service-scanned instead of showing the old one's.
func TestAdoptedHostForgetsOldDevice(t *testing.T) {
	s := newBaselineScanner(t)
	const newMAC = "02:00:00:00:01:60"
	s.state.Hosts = []models.HostEntry{
		{IP: "192.0.2.60", MAC: "02:00:00:00:00:60", Hostname: "old-pc", Note: "HTTP old (80)", IPVersion: 4},
	}
	s.hostnameMu.Lock()
	s.hostnameMap["192.0.2.60"] = "old-pc"
	s.hostnameMu.Unlock()
	s.noteScanMu.Lock()
	s.noteQueueSig = make(chan struct{}, 1) // a note scan takes queued hosts
	s.noteScanMu.Unlock()

	s.state.Mu.Lock()
	s.adoptReprobedMACs(4, map[string]map[string]bool{"192.0.2.60": {newMAC: true}}, nil)
	h := s.state.Hosts[0]
	s.state.Mu.Unlock()

	if h.MAC != newMAC || h.Hostname != "" || h.Note != "" || h.Vendor != "Unknown" {
		t.Fatalf("host = %+v, want new MAC, no hostname, no note, vendor Unknown", h)
	}
	s.noteScanMu.RLock()
	forgot := s.noteForget["192.0.2.60"]
	s.noteScanMu.RUnlock()
	if !forgot {
		t.Errorf("192.0.2.60 not marked to be service-scanned again")
	}
}
