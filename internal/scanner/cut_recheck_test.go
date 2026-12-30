package scanner

import (
	"context"
	"net"
	"testing"
	"time"

	"net-finder/internal/alert"
	"net-finder/internal/db"
	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// Stop can end a re-check when only one of the two devices at an address has
// answered. That used to resolve the conflict, mail it as resolved and clear
// the spoof alert. A re-check that was not cut short still does.
func TestStoppedReverifySettlesNothing(t *testing.T) {
	const (
		a = "00:11:22:00:00:60"
		b = "00:aa:bb:00:00:60"
	)
	t.Setenv("HOME", t.TempDir())
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	am, err := alert.NewAlertManager(store, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	oldProbe, oldNDP := probeIPsFn, ndpScanFromFn
	t.Cleanup(func() { probeIPsFn, ndpScanFromFn = oldProbe, oldNDP })

	for _, c := range []struct {
		name     string
		version  int
		answer   string
		stop     bool
		wantOpen bool
		wantMAC  string
	}{
		{"arp, listed device answered, stopped", 4, a, true, true, a},
		{"arp, other device answered, stopped", 4, b, true, true, a},
		{"arp, listed device answered", 4, a, false, false, a},
		{"arp, other device answered", 4, b, false, false, b},
		{"ndp, listed device answered, stopped", 6, a, true, true, a},
		{"ndp, other device answered, stopped", 6, b, true, true, a},
		{"ndp, listed device answered", 6, a, false, false, a},
		{"ndp, other device answered", 6, b, false, false, b},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _ := sshScanner(t, am, nil)
			t.Cleanup(s.nameJobs.Wait)
			setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "lo"} })
			s.ssh.mailing = true // the mails stay queued
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			ip := "192.0.2.60"
			if c.version == 6 {
				ip = "2001:db8::60"
			}
			s.state.Hosts = []models.HostEntry{{IP: ip, MAC: a, Hostname: "printer", IPVersion: c.version}}
			open := func() int { return len(s.state.NDPAlerts) }
			if c.version == 4 {
				s.state.Conflicts = []models.ConflictEntry{{IP: ip, MACs: []string{a, b}, Kind: "conflict"}}
				s.state.ARPAlerts = []models.ARPSpoofAlert{{IP: ip, OldMACs: []string{a}, NewMAC: b}}
				open = func() int { return min(len(s.state.Conflicts), len(s.state.ARPAlerts)) }
				probeIPsFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, []net.IP, time.Duration) (*protocol.ARPResult, error) {
					res := protocol.NewARPResult()
					res.Add(net.ParseIP(ip), mustMAC(t, c.answer))
					if c.stop {
						stop()
					}
					return res, nil
				}
				s.reverifyIPv4(ctx, 0, s.me())
			} else {
				s.state.NDPAlerts = []models.NDPSpoofAlert{{IP: ip, OldMACs: []string{a}, NewMAC: b}}
				ndpScanFromFn = func(context.Context, *net.Interface, []net.IP, net.HardwareAddr, []*net.IPNet, time.Duration) (*protocol.NDPResult, error) {
					res := protocol.NewNDPResult()
					res.Add(net.ParseIP(ip), mustMAC(t, c.answer))
					if c.stop {
						stop()
					}
					return res, nil
				}
				s.reverifyIPv6(ctx, 0, s.me())
			}
			s.nameJobs.Wait()

			if got := open() == 1; got != c.wantOpen {
				t.Errorf("still open = %v, want %v (%d conflicts, %d ARP alerts, %d NDP alerts)", got, c.wantOpen,
					len(s.state.Conflicts), len(s.state.ARPAlerts), len(s.state.NDPAlerts))
			}
			mails := 0
			for _, m := range s.ssh.mails {
				mails += len(m.ch.resolved)
			}
			if want := map[bool]int{true: 1}[c.version == 4 && !c.wantOpen]; mails != want {
				t.Errorf("%d conflicts mailed as resolved, want %d", mails, want)
			}
			if h := s.state.Hosts[0]; h.MAC != c.wantMAC || (h.Hostname == "") != (c.wantMAC == b) {
				t.Errorf("host listed with %s and name %q, want %s", h.MAC, h.Hostname, c.wantMAC)
			}
		})
	}
}
