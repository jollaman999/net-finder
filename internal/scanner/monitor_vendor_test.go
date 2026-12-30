package scanner

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// The IPv4 re-check and the ARP and NDP watches used to look up online, and
// wait for, the vendor of each MAC whose prefix the tables do not hold: up
// to 2 x 5s a prefix, with no watching meanwhile. They now write what they
// found at once with vendor Unknown, fill the vendor in when the lookup
// answers, and their mails wait for it.
func TestMonitorsDoNotWaitForOnlineVendor(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const (
		v4      = "192.0.2.60"
		v4b     = "192.0.2.61"
		v6      = "2001:db8::60"
		listed  = "00:11:22:00:00:60"
		listed2 = "00:11:22:00:00:61"
		moved   = "00:1d:d8:00:00:61"
	)
	vt := &delayedVendors{open: make(chan struct{}), bodies: map[string]string{
		"00-1b-21": "Acme Networks", "00-25-90": "Acme Networks", "00-1d-d8": "Acme Networks",
	}}
	useDelayedVendors(t, vt)
	var once sync.Once
	open := func() { once.Do(func() { close(vt.open) }) }
	t.Cleanup(open)
	s, mails := sshMailSetup(t)
	t.Cleanup(s.nameJobs.Wait)
	setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "nf-test0"} })
	s.arpResult = protocol.NewARPResult()
	s.ndpResult = protocol.NewNDPResult()
	s.state.Hosts = []models.HostEntry{
		{IP: v4, MAC: listed, Vendor: "Vendor A", IPVersion: 4},
		{IP: v4b, MAC: listed2, Vendor: "Vendor A", IPVersion: 4},
		{IP: v6, MAC: listed, Vendor: "Vendor A", IPVersion: 6},
	}

	fakeARPWatch(t, arpWindow{alerts: []models.ARPSpoofAlert{
		{IP: v4, OldMACs: []string{listed}, NewMAC: unknownMAC1, AlertType: "arp_spoof", Count: 1},
	}})
	fakeNDPWatch(t, ndpWindow{alerts: []models.NDPSpoofAlert{
		{IP: v6, OldMACs: []string{listed}, NewMAC: unknownMAC2, AlertType: "ndp_spoof", Count: 1},
	}})
	stopARP := startWatch(s.backgroundARPMonitor)
	stopNDP := startWatch(s.backgroundNDPMonitor)
	t.Cleanup(func() { open(); stopARP(); stopNDP() })

	if !waitUntil(time.Second, func() bool { return len(s.GetARPAlerts()) == 1 && len(s.GetNDPAlerts()) == 1 }) {
		t.Fatalf("the watches did not write their alerts while the vendor lookup was out: arp %+v ndp %+v", s.GetARPAlerts(), s.GetNDPAlerts())
	}
	if a := s.GetARPAlerts()[0]; a.NewVendor != "Unknown" || !slices.Equal(a.OldVendors, []string{"Vendor A"}) {
		t.Fatalf("ARP alert before the lookup answered: %+v", a)
	}
	if a := s.GetNDPAlerts()[0]; a.NewVendor != "Unknown" {
		t.Fatalf("NDP alert before the lookup answered: %+v", a)
	}

	oldProbe, oldL3 := probeIPsFn, l3ProbeIPsFn
	probeIPsFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, []net.IP, time.Duration) (*protocol.ARPResult, error) {
		r := protocol.NewARPResult()
		r.Entries[v4] = []net.HardwareAddr{mustMAC(t, listed), mustMAC(t, unknownMAC1)}
		r.Entries[v4b] = []net.HardwareAddr{mustMAC(t, moved)}
		return r, nil
	}
	l3ProbeIPsFn = func(context.Context, []net.IP, time.Duration) map[string]bool { return nil }
	t.Cleanup(func() { probeIPsFn, l3ProbeIPsFn = oldProbe, oldL3 })
	start := time.Now()
	s.reverifyIPv4(context.Background(), 0, s.me())
	took := time.Since(start)
	t.Logf("reverifyIPv4 took %v while the vendor lookup was out", took)
	if took > time.Second {
		t.Fatalf("reverifyIPv4 took %v: it waited for the online vendor lookup", took)
	}
	if h := hostsByIP(s)[v4b]; h.MAC != moved || h.Vendor != "Unknown" {
		t.Fatalf("re-checked host before the lookup answered: %+v", h)
	}
	vt.mu.Lock()
	n := vt.calls
	vt.mu.Unlock()
	if n == 0 {
		t.Fatal("no online vendor lookup was started")
	}
	for _, m := range mails() {
		if strings.Contains(m, unknownMAC1) || strings.Contains(m, unknownMAC2) {
			t.Fatalf("an alert mail went before the lookup answered:\n%s", m)
		}
	}

	open()
	filled := func() bool {
		arp, ndp := s.GetARPAlerts(), s.GetNDPAlerts()
		c := conflictsByIP(s)[v4]
		return len(arp) == 1 && arp[0].NewVendor == "Acme Networks" &&
			len(ndp) == 1 && ndp[0].NewVendor == "Acme Networks" &&
			hostsByIP(s)[v4b].Vendor == "Acme Networks" &&
			slices.Contains(c.Vendors, "Acme Networks") && slices.Contains(c.Vendors, "Vendor A")
	}
	if !waitUntil(20*time.Second, filled) {
		t.Fatalf("vendors not filled in: arp %+v ndp %+v hosts %+v conflicts %+v",
			s.GetARPAlerts(), s.GetNDPAlerts(), s.GetHosts(), s.GetConflicts())
	}

	mailWith := func(mac string) string {
		for _, m := range mails() {
			if strings.Contains(m, mac) {
				return m
			}
		}
		return ""
	}
	if !waitUntil(20*time.Second, func() bool { return mailWith(unknownMAC1) != "" && mailWith(unknownMAC2) != "" }) {
		t.Fatalf("alert mails not sent: %d mails", len(mails()))
	}
	for _, mac := range []string{unknownMAC1, unknownMAC2} {
		m := mailWith(mac)
		if !strings.Contains(m, "Acme Networks") {
			t.Errorf("mail naming %s has no vendor from the lookup:\n%s", mac, m)
		}
	}
}
