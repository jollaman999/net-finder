package scanner

import (
	"net"
	"slices"
	"testing"

	"net-finder/internal/models"
)

func newBaselineScanner(t *testing.T) *Scanner {
	t.Helper()
	_, sn, _ := net.ParseCIDR("192.0.2.0/24")
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	own := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x05}
	return NewScanner(lo, net.ParseIP("192.0.2.5").To4(), nil, nil, own, []*net.IPNet{sn}, nil, models.IPModeIPv4, nil)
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

	if got := s.arpBaseline()["192.0.2.60"]; !slices.Equal(got, []string{oldMAC}) {
		t.Fatalf("baseline before = %v, want [%s]", got, oldMAC)
	}

	current := map[string]map[string]bool{
		"192.0.2.60": {newMAC: true},              // moved to another device
		"192.0.2.70": {bondB: true},               // the bond's other port
		"192.0.2.80": {twoA: true, twoB: true},    // two devices: a conflict, not a move
		"192.0.2.5":  {"02:00:00:00:09:99": true}, // the scanner's own entry is left alone
	}
	s.state.Mu.Lock()
	s.adoptReprobedMACs(current, map[string]string{newMAC: "New"})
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

	if got := s.arpBaseline()["192.0.2.60"]; !slices.Equal(got, []string{newMAC}) {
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
	b := s.arpBaseline()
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
