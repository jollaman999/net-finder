package scanner

import (
	"net"
	"slices"
	"time"

	"net-finder/internal/oui"
)

// ouiRefresh is the download of vendor lists past their age, which a scan
// does not wait for. Guarded by state.Mu.
type ouiRefresh struct {
	running bool
	// swapped is when the database made of the new lists replaced the old
	// one.
	swapped time.Time
}

// lateVendorWindow is how long after the vendor database was replaced a
// result may still be listed with names read from the old one. A result is
// listed right after its names are read, well within it.
const lateVendorWindow = time.Minute

// refreshOUI downloads the vendor lists that are due, in the background, and
// then lists everything with the names in them. One download runs at a time,
// whichever scan started it and whether or not that one still runs: it
// serves the scan that is there when it ends.
func (s *Scanner) refreshOUI() {
	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	db := s.ouiDB()
	if s.ouiRefresh.running || db == nil || !db.NeedsRefresh() {
		return
	}
	s.ouiRefresh.running = true
	go func() {
		next := db.Refresh()
		s.state.Mu.Lock()
		defer s.state.Mu.Unlock()
		s.ouiRefresh.running = false
		if next == nil {
			return
		}
		s.ouiPtr.Store(next)
		s.ouiRefresh.swapped = time.Now()
		s.renameVendorsLocked(next)
	}()
}

// renameLateVendors gives what was just listed the names of the new vendor
// database when they may have been read from the one it replaced. The caller
// holds no lock.
func (s *Scanner) renameLateVendors() {
	s.state.Mu.RLock()
	t := s.ouiRefresh.swapped
	s.state.Mu.RUnlock()
	if t.IsZero() || time.Since(t) > lateVendorWindow {
		return
	}
	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	s.renameVendorsLocked(s.ouiDB())
}

// renameVendorsLocked gives the hosts, conflicts, servers, alerts and SSH
// sightings the vendor names in db. A name db cannot tell without asking
// online stays. Nothing is mailed for it. The caller holds s.state.Mu.
func (s *Scanner) renameVendorsLocked(db *oui.OUIDatabase) {
	known := make(map[string]string) // MAC -> its name in db, "" for none
	name := func(mac, old string) string {
		v, ok := known[mac]
		if !ok {
			if hw, err := net.ParseMAC(mac); err == nil {
				if found, final := db.LookupCached(hw); final {
					v = found
				}
			}
			known[mac] = v
		}
		if v == "" {
			return old
		}
		return v
	}
	// A list handed out shares its vendor slices with the state, so they
	// are replaced rather than written to.
	names := func(macs, old []string) []string {
		out := slices.Clone(old)
		for i := range out {
			if i < len(macs) {
				out[i] = name(macs[i], out[i])
			}
		}
		return out
	}

	for i := range s.state.Hosts {
		h := &s.state.Hosts[i]
		h.Vendor, h.BondVendors = name(h.MAC, h.Vendor), names(h.BondMACs, h.BondVendors)
	}
	for i := range s.state.Conflicts {
		c := &s.state.Conflicts[i]
		c.Vendors = names(c.MACs, c.Vendors)
	}
	for i := range s.state.DHCPServers {
		d := &s.state.DHCPServers[i]
		d.Vendor = name(d.ServerMAC, d.Vendor)
	}
	for i := range s.state.DHCPv6Servers {
		d := &s.state.DHCPv6Servers[i]
		d.Vendor = name(d.ServerMAC, d.Vendor)
	}
	for i := range s.state.ARPAlerts {
		a := &s.state.ARPAlerts[i]
		a.OldVendors, a.NewVendor = names(a.OldMACs, a.OldVendors), name(a.NewMAC, a.NewVendor)
	}
	for i := range s.state.NDPAlerts {
		a := &s.state.NDPAlerts[i]
		a.OldVendors, a.NewVendor = names(a.OldMACs, a.OldVendors), name(a.NewMAC, a.NewVendor)
	}
	for _, seen := range s.ssh.seen {
		for _, sg := range seen {
			for mac, x := range sg.macs {
				x.vendor = name(mac, x.vendor)
				sg.macs[mac] = x
			}
		}
	}
}
