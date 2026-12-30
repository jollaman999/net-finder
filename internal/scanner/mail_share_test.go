package scanner

import (
	"net"
	"testing"

	"net-finder/internal/alert"
	"net-finder/internal/db"
	"net-finder/internal/models"
	"net-finder/internal/oui"
	"net-finder/internal/protocol"
)

// A mail waits for the vendor lookups while the lists go on being written.
// The DHCP and DHCPv6 mails used to hold the listed entries themselves, so
// a late vendor was written into them while they were being sent. Nothing
// written into a list may reach a mail that is already queued.
func TestQueuedMailsShareNothingWithTheLists(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	am, err := alert.NewAlertManager(store, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const (
		srv = "00:1b:21:00:00:01"
		a   = "00:1b:21:00:00:0a"
		b   = "00:25:90:00:00:0b"
	)
	entries := func() map[string][]net.HardwareAddr {
		return map[string][]net.HardwareAddr{"192.0.2.10": hwList(t, a, b)}
	}
	for _, c := range []struct {
		name string
		run  func(s *Scanner)
		// vendors returns the vendors the mail names and those listed.
		vendors func(s *Scanner, ch sshChanges) (mailed, listed []string)
	}{
		{"dhcp", func(s *Scanner) {
			s.processDHCPResults(0, []models.DHCPServerInfo{{ServerIP: net.IPv4(192, 0, 2, 1), ServerMAC: mustMAC(t, srv)}})
		}, func(s *Scanner, ch sshChanges) (mailed, listed []string) {
			return []string{ch.dhcp[0].Vendor}, []string{s.state.DHCPServers[0].Vendor}
		}},
		{"dhcpv6", func(s *Scanner) {
			s.processDHCPv6Results(0, []models.DHCPv6ServerInfo{{ServerIP: net.ParseIP("2001:db8::1"), ServerMAC: mustMAC(t, srv)}})
		}, func(s *Scanner, ch sshChanges) (mailed, listed []string) {
			return []string{ch.dhcpv6[0].Vendor}, []string{s.state.DHCPv6Servers[0].Vendor}
		}},
		{"arp scan", func(s *Scanner) {
			s.processARPResults(0, &protocol.ARPResult{Entries: entries()})
		}, func(s *Scanner, ch sshChanges) (mailed, listed []string) {
			return []string{ch.added[0].Vendor, ch.conflicts[0].Vendors[0]}, []string{s.state.Hosts[0].Vendor, s.state.Conflicts[0].Vendors[0]}
		}},
		{"sweep", func(s *Scanner) {
			s.mergeARPResult(0, &protocol.ARPResult{Entries: entries()})
		}, func(s *Scanner, ch sshChanges) (mailed, listed []string) {
			return []string{ch.added[0].Vendor, ch.conflicts[0].Vendors[0]}, []string{s.state.Hosts[0].Vendor, s.state.Conflicts[0].Vendors[0]}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _ := sshScanner(t, am, nil)
			// Known to have no vendor, so no lookup is made here.
			s.ouiPtr.Store(&oui.OUIDatabase{Vendors: map[string]string{"00:1B:21": "Unknown", "00:25:90": "Unknown"}})
			setSelf(s, func(me *identity) { me.ip = net.IPv4(198, 51, 100, 5).To4() }) // keeps the scanner itself off the list
			s.ssh.mailing = true                                                       // the mails stay queued
			c.run(s)
			if len(s.ssh.mails) != 1 {
				t.Fatalf("%d mails queued, want 1", len(s.ssh.mails))
			}
			s.scanVendorFound(0, map[string]bool{"192.0.2.10": true}, []string{srv, a, b}, "Acme Networks")
			mailed, listed := c.vendors(s, s.ssh.mails[0].ch)
			for i := range mailed {
				if listed[i] != "Acme Networks" {
					t.Errorf("vendor %d listed is %q, want the one found", i, listed[i])
				}
				if mailed[i] != "Unknown" {
					t.Errorf("vendor %d of the queued mail became %q", i, mailed[i])
				}
			}
		})
	}
}

// The HSRP, VRRP, LLDP and CDP entries that are mailed are not the listed
// ones: a later round that updates the list leaves them alone.
func TestNewProtocolEntriesShareNothingWithTheList(t *testing.T) {
	key := func(e models.HSRPEntry) string { return e.SourceIP }
	heard := []models.HSRPEntry{{Version: 2, Group: 1, SourceIP: "192.0.2.2", State: "Standby"}}
	added := newEntries(nil, heard, key)
	list := deduplicateHSRP(append([]models.HSRPEntry(nil), heard...))
	list, added = capEntries(list, added)
	heard[0].State = "Active"
	list = deduplicateHSRP(append(list, heard...))
	if list[0].State != "Active" {
		t.Errorf("listed state = %q, want the later one", list[0].State)
	}
	if added[0].State != "Standby" {
		t.Errorf("state to be mailed became %q", added[0].State)
	}
}
