package scanner

import (
	"strings"
	"testing"
	"time"

	"net-finder/internal/models"
)

func TestClassifyConflicts(t *testing.T) {
	conflicts := []models.ConflictEntry{
		// 130.132-134: OpenStack VM MAC + a systematic 02:01:3f responder.
		// Same OUI set {02:01:3f, fa:16:3e} across 3 IPs -> oui_pair.
		{IP: "192.168.130.132", MACs: []string{"02:01:3f:e2:41:7d", "fa:16:3e:f3:30:9d"}},
		{IP: "192.168.130.133", MACs: []string{"02:01:3f:e2:41:7f", "fa:16:3e:13:6d:6a"}},
		{IP: "192.168.130.134", MACs: []string{"02:01:3f:e2:41:81", "fa:16:3e:9f:3c:1f"}},
		// 140.56/57: identical LAA MAC pair on both IPs -> shared_mac.
		{IP: "192.168.140.56", MACs: []string{"6a:ad:e8:86:9e:b4", "76:e0:fc:cd:be:c8"}},
		{IP: "192.168.140.57", MACs: []string{"6a:ad:e8:86:9e:b4", "76:e0:fc:cd:be:c8"}},
		// 140.180-183: Realtek + LCFC dual-NIC fleet. .180/.183 identical (shared_mac),
		// .181/.182 unique full MACs but same OUI set across the group (oui_pair).
		{IP: "192.168.140.180", MACs: []string{"00:e0:4c:a0:b4:48", "74:5d:22:f9:b4:56"}},
		{IP: "192.168.140.181", MACs: []string{"00:e0:4c:a0:b3:4c", "74:5d:22:f9:b3:dd"}},
		{IP: "192.168.140.182", MACs: []string{"00:e0:4c:a0:b4:29", "74:5d:22:f9:b4:13"}},
		{IP: "192.168.140.183", MACs: []string{"00:e0:4c:a0:b4:48", "74:5d:22:f9:b4:56"}},
		// Genuine collision: two unrelated global-vendor MACs, unique OUI set,
		// single IP -> stays "conflict".
		{IP: "10.0.0.5", MACs: []string{"00:11:22:33:44:55", "08:00:27:ab:cd:ef"}},
	}

	classifyConflicts(conflicts, nil, nil)

	want := map[string][2]string{
		"192.168.130.132": {"likely", "oui_pair"},
		"192.168.130.133": {"likely", "oui_pair"},
		"192.168.130.134": {"likely", "oui_pair"},
		"192.168.140.56":  {"likely", "shared_mac"},
		"192.168.140.57":  {"likely", "shared_mac"},
		"192.168.140.180": {"likely", "shared_mac"},
		"192.168.140.181": {"likely", "oui_pair"},
		"192.168.140.182": {"likely", "oui_pair"},
		"192.168.140.183": {"likely", "shared_mac"},
		"10.0.0.5":        {"conflict", ""},
	}
	for _, c := range conflicts {
		w := want[c.IP]
		if c.Kind != w[0] || c.Reason != w[1] {
			t.Errorf("%s: got kind=%q reason=%q, want kind=%q reason=%q",
				c.IP, c.Kind, c.Reason, w[0], w[1])
		}
	}
}

// A machine with two NICs of different makers on one LAN answers ARP for its
// address on both. Its second NIC is listed as a host at another address, so
// the conflict is that one machine, not two devices on one address. A MAC
// listed only for an address of the other IP version says nothing about it.
func TestClassifyConflictsHostListedMAC(t *testing.T) {
	const (
		nic1  = "00:11:22:00:00:10"
		nic2  = "00:aa:bb:00:00:11"
		other = "00:cc:dd:00:00:20"
		v6mac = "00:ee:ff:00:00:30"
	)
	hosts := []models.HostEntry{
		{IP: "192.0.2.10", MAC: nic1, IPVersion: 4},
		{IP: "192.0.2.11", MAC: nic2, IPVersion: 4},
		{IP: "192.0.2.20", MAC: other, IPVersion: 4},
		{IP: "2001:db8::30", MAC: v6mac, IPVersion: 6},
	}
	conflicts := []models.ConflictEntry{
		{IP: "192.0.2.10", MACs: []string{nic1, strings.ToUpper(nic2)}},
		// Two devices with no other address: a genuine collision.
		{IP: "192.0.2.20", MACs: []string{other, "00:12:34:00:00:21"}},
		{IP: "192.0.2.30", MACs: []string{v6mac, "00:56:78:00:00:31"}},
	}
	classifyConflicts(conflicts, hosts, nil)

	want := map[string][2]string{
		"192.0.2.10": {"likely", "shared_mac"},
		"192.0.2.20": {"conflict", ""},
		"192.0.2.30": {"conflict", ""},
	}
	for _, c := range conflicts {
		if w := want[c.IP]; c.Kind != w[0] || c.Reason != w[1] {
			t.Errorf("%s: got kind=%q reason=%q, want kind=%q reason=%q", c.IP, c.Kind, c.Reason, w[0], w[1])
		}
	}
}

// A PC that had 192.0.2.61 by DHCP and is set by hand to 192.0.2.60, an
// address in use, is still listed at .61 when the conflict opens, which marks
// the conflict as one machine's second NIC. The re-check finds .61 silent and
// makes it a genuine conflict again, to be mailed once. While .61 still
// answers from that MAC, the conflict stays likely.
func TestReclassifyLiveDropsGoneHosts(t *testing.T) {
	s := newBaselineScanner(t)
	const (
		a = "00:11:22:00:00:60"
		b = "00:aa:bb:00:00:61"
	)
	s.state.Hosts = []models.HostEntry{
		{IP: "192.0.2.60", MAC: a, IPVersion: 4},
		{IP: "192.0.2.61", MAC: b, IPVersion: 4},
	}
	s.state.Conflicts = []models.ConflictEntry{{IP: "192.0.2.60", MACs: []string{a, b}}}
	classifyConflicts(s.state.Conflicts, s.state.Hosts, nil)
	if c := s.state.Conflicts[0]; c.Kind != "likely" || c.Reason != "shared_mac" {
		t.Fatalf("on add: kind=%q reason=%q, want likely shared_mac", c.Kind, c.Reason)
	}

	now := time.Now()
	stillThere := map[string]map[string]bool{"192.0.2.60": {a: true, b: true}, "192.0.2.61": {b: true}}
	if got := s.reclassifyLive(stillThere, now); len(got) != 0 || s.state.Conflicts[0].Kind != "likely" {
		t.Fatalf(".61 answering: flipped=%v kind=%q, want none and likely", got, s.state.Conflicts[0].Kind)
	}

	gone := map[string]map[string]bool{"192.0.2.60": {a: true, b: true}}
	got := s.reclassifyLive(gone, now)
	if len(got) != 1 || got[0].IP != "192.0.2.60" || s.state.Conflicts[0].Kind != "conflict" {
		t.Fatalf(".61 silent: flipped=%v kind=%q, want 192.0.2.60 and conflict", got, s.state.Conflicts[0].Kind)
	}

	// Back to likely and genuine again: not mailed a second time.
	s.reclassifyLive(stillThere, now)
	if got := s.reclassifyLive(gone, now.Add(time.Minute)); len(got) != 0 {
		t.Fatalf("second flip mailed again: %v", got)
	}
}
