package scanner

import (
	"net"
	"slices"
	"strings"

	"net-finder/internal/models"
	"net-finder/internal/netutil"
)

// isSelf reports whether ip is one of the scan interface's own addresses.
func (s *Scanner) isSelf(ip string) bool {
	addr := net.ParseIP(ip)
	return addr != nil && s.isSelfIP(addr)
}

func (s *Scanner) isSelfIP(ip net.IP) bool {
	me := s.me()
	for _, own := range []net.IP{me.ip, me.ip6, me.ll6} {
		if own != nil && own.Equal(ip) {
			return true
		}
	}
	if p := s.ownAddrs.Load(); p != nil {
		return slices.ContainsFunc(*p, ip.Equal)
	}
	return false
}

// selfAddrs are the interface's own addresses of IP version v, the one the
// scan sends from first. Link-local IPv6 ones are left out when there is a
// global one, as the NDP results drop a host's link-local address when it
// has a global one.
func (s *Scanner) selfAddrs(v int) []net.IP {
	me := s.me()
	all := []net.IP{me.ip, me.ip6, me.ll6}
	if p := s.ownAddrs.Load(); p != nil {
		all = append(all, *p...)
	}
	var out, local []net.IP
	for _, ip := range all {
		if ip == nil || (ip.To4() != nil) != (v == 4) {
			continue
		}
		to := &out
		if v == 6 && ip.IsLinkLocalUnicast() {
			to = &local
		}
		if !slices.ContainsFunc(*to, ip.Equal) {
			*to = append(*to, ip)
		}
	}
	if len(out) == 0 {
		return local
	}
	return out
}

// selfHosts returns the scanner's own host entries for IP version v: its
// addresses inside a scanned subnet. The scanner does not answer its own ARP
// or NDP probes, so without this they are missing from the host list, or
// listed without a MAC by the L3 probe. The vendor is what is known without
// asking online; the caller looks the rest up as for the hosts it lists.
func (s *Scanner) selfHosts(v int) []models.HostEntry {
	me := s.me()
	if me.mac == nil {
		return nil
	}
	vendor := "Unknown"
	if db := s.ouiDB(); db != nil {
		vendor, _ = db.LookupCached(me.mac)
	}
	var hosts []models.HostEntry
	for _, ip := range s.selfAddrs(v) {
		subnet := s.findSubnet(ip)
		if subnet == "" {
			continue
		}
		hosts = append(hosts, models.HostEntry{
			IP:        ip.String(),
			MAC:       me.mac.String(),
			Vendor:    vendor,
			Subnet:    subnet,
			IPVersion: v,
		})
	}
	return hosts
}

// readMachineMACs notes the MACs of this machine's interfaces: another of
// them on the same link answers ARP for the scan interface's address as
// well. The caller holds no lock.
func (s *Scanner) readMachineMACs() {
	macs := s.interfaceMACs()
	s.machineMACs.Store(&macs)
}

// isSelfMAC reports whether mac is this machine's.
func (s *Scanner) isSelfMAC(mac string) bool {
	me := s.me()
	if me.mac != nil && strings.EqualFold(mac, me.mac.String()) {
		return true
	}
	p := s.machineMACs.Load()
	return p != nil && (*p)[strings.ToLower(mac)]
}

// isSelfAt reports whether mac at ip is the scanner itself.
func (s *Scanner) isSelfAt(ip, mac string) bool { return s.isSelfMAC(mac) && s.isSelf(ip) }

// claimSelf puts the scanner's own MAC first among the answers for its own
// addresses, which come from others only: a device that uses one of them is
// a conflict, not the host there.
func (s *Scanner) claimSelf(entries map[string][]net.HardwareAddr) {
	me := s.me()
	if me.mac == nil {
		return
	}
	for ip, macs := range entries {
		if !s.isSelf(ip) {
			continue
		}
		claimed := []net.HardwareAddr{me.mac}
		for _, m := range macs {
			if !s.isSelfMAC(m.String()) {
				claimed = append(claimed, m)
			}
		}
		entries[ip] = claimed
	}
}

// claimSelfConflictsLocked adds the scanner's own MAC to the answers a
// re-check had at the conflicts on its own addresses: it does not answer
// itself, so the other device alone looked like the one left, and no answer
// at all like nobody asked. asked are the addresses it did ask: a conflict
// may have been opened since. The caller holds state.Mu.
func (s *Scanner) claimSelfConflictsLocked(currentMACs map[string]map[string]bool, asked []net.IP) {
	me := s.me()
	if me.mac == nil {
		return
	}
	for _, c := range s.state.Conflicts {
		ip := net.ParseIP(c.IP)
		if ip == nil || !s.isSelfIP(ip) {
			continue
		}
		if len(currentMACs[c.IP]) == 0 && (netutil.Excluded(ip) || !slices.ContainsFunc(asked, ip.Equal)) {
			continue
		}
		set := map[string]bool{strings.ToLower(me.mac.String()): true}
		for m := range currentMACs[c.IP] {
			if !s.isSelfMAC(m) {
				set[m] = true
			}
		}
		currentMACs[c.IP] = set
	}
}

// listSelfLocked lists the scanner's own addresses that are not listed yet,
// or listed as the device that had them before, as when the interface is
// given one while a scan is there. Nothing is mailed. The caller holds
// state.Mu.
func (s *Scanner) listSelfLocked() {
	index := make(map[string]int, len(s.state.Hosts))
	for i, h := range s.state.Hosts {
		index[h.IP] = i
	}
	var fresh []models.HostEntry
	var replaced []string
	for _, v := range []int{4, 6} {
		if v == 4 && s.mode() == models.IPModeIPv6 || v == 6 && s.mode() == models.IPModeIPv4 {
			continue
		}
		for _, self := range s.selfHosts(v) {
			i, listed := index[self.IP]
			if !listed {
				fresh = append(fresh, self)
				continue
			}
			if h := &s.state.Hosts[i]; !s.isSelfMAC(h.MAC) {
				self.Sources = h.Sources
				*h = self
				replaced = append(replaced, self.IP)
			}
		}
	}
	s.forgetHosts(replaced)
	s.addHostsLocked(fresh)
}

// notSelf is hosts without the scanner's own addresses, which are not mailed.
func (s *Scanner) notSelf(hosts []models.HostEntry) []models.HostEntry {
	return slices.DeleteFunc(slices.Clone(hosts), func(h models.HostEntry) bool { return s.isSelf(h.IP) })
}
