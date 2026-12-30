package scanner

import (
	"context"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"net-finder/internal/models"
	"net-finder/internal/netutil"
)

// sshAge is how long a host stays credited to an SSH target that has stopped
// reporting it. The collector on a target reports a host it still sees again
// every 10 minutes.
const sshAge = 30 * time.Minute

// sshTogether is how recently two MACs must both have been seen for one
// address to open a conflict, as two answers to one ARP scan do. A MAC seen
// only before that is an address that moved to another device, not a
// conflict.
const sshTogether = 2 * time.Minute

// sshAgeEvery is the least time ObserveSSH leaves between two aging passes;
// the re-check loop runs one every reverifyInterval as well.
const sshAgeEvery = time.Minute

// maxSSHHostsPerTarget bounds the addresses kept for one target. Its
// collector hears ARP from any sender on its links, so a burst of forged
// senders would otherwise list hosts without end.
const maxSSHHostsPerTarget = 65536

// sshMAC is one MAC a target saw for an address.
type sshMAC struct {
	at     time.Time
	vendor string
}

// sshSighting is what one target saw of one address.
type sshSighting struct {
	at   time.Time
	macs map[string]sshMAC // lower-case MAC -> when last seen
	// name is the last name heard for the address, from the device with
	// nameMAC (empty when the sighting had no MAC).
	name    string
	nameMAC string
}

// sshState is what the SSH targets see. All but the name lookup fields are
// guarded by state.Mu.
type sshState struct {
	seen map[string]map[string]*sshSighting // target -> IP -> sighting
	// only holds the IPs listed only because an SSH target sees them: this
	// machine's own scan has not found them since they were listed.
	only map[string]bool
	// macs holds the MAC an SSH sighting wrote into a host's entry, for as
	// long as the scan has not found the host with that MAC itself.
	macs map[string]string
	// opened holds the IPs whose conflict SSH sightings opened.
	opened map[string]bool
	// scanAt holds when the scan last had an answer from each MAC of an
	// address (IP -> MAC -> time), to weigh against what the targets see.
	scanAt map[string]map[string]time.Time
	agedAt time.Time
	now    func() time.Time // replaced in tests

	// mails holds the mails of the SSH updates in the order the updates
	// were made, each waiting for the vendor lookups it needs; mailing is
	// whether a goroutine sends them. Both are guarded by mailMu, which is
	// taken after state.Mu.
	mailMu  sync.Mutex
	mails   []*sshMail
	mailing bool
}

func (st *sshState) init() {
	if st.seen == nil {
		st.seen = make(map[string]map[string]*sshSighting)
		st.only = make(map[string]bool)
		st.macs = make(map[string]string)
		st.opened = make(map[string]bool)
		st.scanAt = make(map[string]map[string]time.Time)
	}
}

// sshChanges is what an SSH update did that is acted on once state.Mu is
// released. conflicts holds copies of the conflicts it opened that are to
// be mailed, as they were classified then. The scan puts its mails in one
// too, the DHCP and DHCPv6 servers it found among them.
type sshChanges struct {
	added     []models.HostEntry
	adopted   []models.HostEntry
	opened    map[string]bool
	resolved  []models.ConflictResolvedEntry
	conflicts []models.ConflictEntry
	dhcp      []models.DHCPServerJSON
	dhcpv6    []models.DHCPv6ServerJSON
	arp       []models.ARPSpoofAlert
	ndp       []models.NDPSpoofAlert
}

// mails reports whether ch has anything to mail.
func (ch sshChanges) mails() bool {
	return len(ch.added) > 0 || len(ch.conflicts) > 0 || len(ch.resolved) > 0 || len(ch.dhcp) > 0 || len(ch.dhcpv6) > 0 || len(ch.arp) > 0 || len(ch.ndp) > 0
}

// mailMACs returns the MACs the mails of ch name.
func (ch sshChanges) mailMACs() []string {
	var out []string
	for _, h := range ch.added {
		out = append(append(out, h.MAC), h.BondMACs...)
	}
	for _, c := range ch.conflicts {
		out = append(out, c.MACs...)
	}
	for _, e := range ch.resolved {
		out = append(append(out, e.CurrentMAC), e.PrevMACs...)
	}
	for _, d := range ch.dhcp {
		out = append(out, d.ServerMAC)
	}
	for _, d := range ch.dhcpv6 {
		out = append(out, d.ServerMAC)
	}
	for _, a := range ch.arp {
		out = append(append(out, a.OldMACs...), a.NewMAC)
	}
	for _, a := range ch.ndp {
		out = append(append(out, a.OldMACs...), a.NewMAC)
	}
	return out
}

// sshObs is an observation checked and put in canonical form.
type sshObs struct {
	ip      string
	version int
	mac     string
	name    string
	subnet  string
}

// sshAddr parses an observed address. It takes the addresses a host can be
// reached at: no link-local, loopback, multicast or broadcast one. An IPv6
// link-local address names nothing without the link it is on.
func sshAddr(s string) (net.IP, int, bool) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return nil, 0, false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4, 4, netutil.SweepableIPv4(v4)
	}
	return ip, 6, ip.IsGlobalUnicast()
}

// sshHWAddr returns mac in canonical form, or "" for one that names no
// device: empty, malformed, all zeros (an incomplete neighbour entry) or
// multicast.
func sshHWAddr(mac string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) != 6 || hw[0]&1 != 0 || slices.Equal(hw, make(net.HardwareAddr, 6)) {
		return ""
	}
	return hw.String()
}

// maxSSHName is the longest host name kept from an SSH target, in bytes:
// the longest a DNS name can be.
const maxSSHName = 255

// sshName returns the first line of a host name an SSH target reports, with
// control characters dropped and cut to maxSSHName bytes on a character
// boundary.
func sshName(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > maxSSHName {
		n := maxSSHName
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = strings.TrimSpace(s[:n])
	}
	return s
}

// ObserveSSH takes the hosts the SSH target named target sees now. A host
// not listed yet is listed, as the scan lists a host it finds; a listed one
// gets target among its sources, and its MAC, vendor and name when it has
// none. MACs that differ for one address go through the conflict and bond
// rules the ARP scan's do.
func (s *Scanner) ObserveSSH(target string, obs []models.SSHObservation) {
	if target == "" || len(obs) == 0 {
		return
	}
	list := make([]sshObs, 0, len(obs))
	var macs []string
	for _, o := range obs {
		ip, v, ok := sshAddr(o.IP)
		if !ok {
			continue
		}
		mac := sshHWAddr(o.MAC)
		if mac != "" {
			macs = append(macs, mac)
		}
		list = append(list, sshObs{ip: ip.String(), version: v, mac: mac, name: sshName(o.Name), subnet: s.findSubnet(ip)})
	}
	if len(list) == 0 {
		return
	}
	// The caller may hold its own lock while this runs: vendors only an
	// online lookup knows are looked up in the background, after the
	// sightings are in, and filled in when the answer comes.
	db := s.ouiDB()
	vendors, unknown := s.sshVendors(macs)

	s.state.Mu.Lock()
	// A scan that loaded the OUI database meanwhile has filled in the Unknown
	// vendors listed then, which leaves these out.
	if s.ouiDB() != db {
		vendors, unknown = s.sshVendors(macs)
	}
	ch := s.observeSSHLocked(target, list, vendors)
	m := s.queueSSHMailLocked(ch)
	s.state.Mu.Unlock()
	s.sshAfter(ch, m, unknown)
}

// sshMailWait bounds how long the mails of an SSH update wait for the online
// vendor lookups they need: two requests of 5s each, and some to spare for
// the lookups queued before them. They go with what is known by then. A
// variable so tests can set it.
var sshMailWait = 30 * time.Second

// maxSSHMails bounds the SSH updates whose mails wait. The mails of one
// past that go at once with the vendors known by then. A variable so tests
// can set it.
var maxSSHMails = 256

// sshMail is the mails of one SSH update, waiting until ready is closed or
// deadline has passed.
type sshMail struct {
	ch       sshChanges
	deadline time.Time
	// pending counts the lookups not over yet and one more until they are
	// all started; ready is closed once it is down to 0. Guarded by
	// sshState.mailMu.
	pending int
	ready   chan struct{}
	queued  bool
}

// queueSSHMailLocked queues the mails of ch, if any, behind those of the
// updates made before. The caller holds state.Mu, so the mails go in the
// order the updates were made.
func (s *Scanner) queueSSHMailLocked(ch sshChanges) *sshMail {
	if !ch.mails() || s.alertMgr == nil {
		return nil
	}
	m := &sshMail{ch: ch, deadline: time.Now().Add(sshMailWait), pending: 1, ready: make(chan struct{})}
	st := &s.ssh
	st.mailMu.Lock()
	defer st.mailMu.Unlock()
	if len(st.mails) >= maxSSHMails {
		return m
	}
	m.queued = true
	st.mails = append(st.mails, m)
	if !st.mailing {
		st.mailing = true
		go s.sendSSHMails()
	}
	return m
}

// sshMailDone notes that one lookup m waits for is over.
func (s *Scanner) sshMailDone(m *sshMail) {
	s.ssh.mailMu.Lock()
	defer s.ssh.mailMu.Unlock()
	if m.pending--; m.pending == 0 {
		close(m.ready)
	}
}

// sendSSHMails starts the sending of the queued mails in order, each once
// the lookups it waits for are over or its deadline has passed, until none
// is left.
func (s *Scanner) sendSSHMails() {
	st := &s.ssh
	for {
		st.mailMu.Lock()
		if len(st.mails) == 0 {
			st.mails = nil
			st.mailing = false
			st.mailMu.Unlock()
			return
		}
		m := st.mails[0]
		st.mails = st.mails[1:]
		st.mailMu.Unlock()

		t := time.NewTimer(time.Until(m.deadline))
		select {
		case <-m.ready:
		case <-t.C:
		}
		t.Stop()
		s.sendSSHMail(m.ch)
	}
}

// sendSSHMail sends the mails of ch, with the vendors the lookups found by
// now in place of Unknown: the hosts it added, the conflicts it opened and
// the ones it resolved, and the DHCP and DHCPv6 servers. Each goes from a
// goroutine of its own, so an SMTP server that does not answer holds none of
// the others.
func (s *Scanner) sendSSHMail(ch sshChanges) {
	db := s.ouiDB()
	vendor := func(mac, v string) string {
		if v != "Unknown" || db == nil {
			return v
		}
		hw, err := net.ParseMAC(mac)
		if err != nil {
			return v
		}
		if found, final := db.LookupCached(hw); final {
			return found
		}
		return v
	}
	vendors := func(macs, vs []string) []string {
		out := slices.Clone(vs)
		for k := range out {
			if k < len(macs) {
				out[k] = vendor(macs[k], out[k])
			}
		}
		return out
	}
	added := slices.Clone(ch.added)
	for i := range added {
		h := &added[i]
		h.Vendor = vendor(h.MAC, h.Vendor)
		h.BondVendors = vendors(h.BondMACs, h.BondVendors)
	}
	conflicts := slices.Clone(ch.conflicts)
	for i := range conflicts {
		conflicts[i].Vendors = vendors(conflicts[i].MACs, conflicts[i].Vendors)
	}
	resolved := slices.Clone(ch.resolved)
	for i := range resolved {
		e := &resolved[i]
		e.CurrentVendor = vendor(e.CurrentMAC, e.CurrentVendor)
		e.PrevVendors = vendors(e.PrevMACs, e.PrevVendors)
	}
	dhcp := slices.Clone(ch.dhcp)
	for i := range dhcp {
		dhcp[i].Vendor = vendor(dhcp[i].ServerMAC, dhcp[i].Vendor)
	}
	dhcpv6 := slices.Clone(ch.dhcpv6)
	for i := range dhcpv6 {
		dhcpv6[i].Vendor = vendor(dhcpv6[i].ServerMAC, dhcpv6[i].Vendor)
	}
	arp := slices.Clone(ch.arp)
	for i := range arp {
		arp[i].OldVendors = vendors(arp[i].OldMACs, arp[i].OldVendors)
		arp[i].NewVendor = vendor(arp[i].NewMAC, arp[i].NewVendor)
	}
	ndp := slices.Clone(ch.ndp)
	for i := range ndp {
		ndp[i].OldVendors = vendors(ndp[i].OldMACs, ndp[i].OldVendors)
		ndp[i].NewVendor = vendor(ndp[i].NewMAC, ndp[i].NewVendor)
	}
	am := s.alertMgr
	if len(added) > 0 {
		go am.SendHostAlerts(added)
	}
	if len(conflicts) > 0 {
		go am.SendConflictAlerts(conflicts)
	}
	if len(resolved) > 0 {
		go am.SendConflictResolvedAlerts(resolved)
	}
	if len(dhcp) > 0 {
		go am.SendDHCPAlerts(dhcp)
	}
	if len(dhcpv6) > 0 {
		go am.SendDHCPv6Alerts(dhcpv6)
	}
	if len(arp) > 0 {
		go am.SendSecurityAlerts(arp, nil)
	}
	if len(ndp) > 0 {
		go am.SendNDPAlerts(ndp)
	}
}

// sshVendors returns the vendor of each MAC in macs as far as the OUI
// database knows it without asking online, and the MACs only an online
// lookup could tell, by prefix.
func (s *Scanner) sshVendors(macs []string) (map[string]string, map[[3]byte][]string) {
	out := make(map[string]string, len(macs))
	var unknown map[[3]byte][]string
	db := s.ouiDB()
	for _, m := range macs {
		if _, ok := out[m]; ok {
			continue
		}
		hw, err := net.ParseMAC(m)
		if db == nil || err != nil {
			out[m] = "Unknown"
			continue
		}
		v, final := db.LookupCached(hw)
		out[m] = v
		if !final {
			if unknown == nil {
				unknown = make(map[[3]byte][]string)
			}
			k := [3]byte{hw[0], hw[1], hw[2]}
			unknown[k] = append(unknown[k], m)
		}
	}
	return out, unknown
}

// sshLookupVendors starts the online lookup of each prefix in unknown, whose
// answer fills in the vendor of its MACs, and has m, when not nil, wait for
// them.
func (s *Scanner) sshLookupVendors(unknown map[[3]byte][]string, m *sshMail) {
	s.lookupVendorsLater(unknown, m, s.sshVendorFound)
}

// lookupVendorsLater starts the online lookup of each prefix in unknown,
// whose answer is handed to found with the prefix's MACs, and has m, when
// not nil, wait for them.
func (s *Scanner) lookupVendorsLater(unknown map[[3]byte][]string, m *sshMail, found func(macs []string, vendor string)) {
	s.renameLateVendors()
	db := s.ouiDB()
	for _, macs := range unknown {
		hw, err := net.ParseMAC(macs[0])
		if err != nil || db == nil {
			continue
		}
		if m != nil {
			s.ssh.mailMu.Lock()
			m.pending++
			s.ssh.mailMu.Unlock()
		}
		queued := db.LookupOnline(hw, func(vendor string) {
			found(macs, vendor)
			if m != nil {
				s.sshMailDone(m)
			}
		})
		if !queued && m != nil {
			s.sshMailDone(m)
		}
	}
	if m != nil {
		s.sshMailDone(m)
	}
}

// sshVendorFound gives the MACs in macs the vendor an online lookup found,
// where an SSH sighting put one of them with vendor Unknown: in the
// sightings, the hosts whose MAC a sighting wrote, the bond MACs and the
// conflicts sightings opened.
func (s *Scanner) sshVendorFound(macs []string, vendor string) {
	if vendor == "" || vendor == "Unknown" {
		return
	}
	set := make(map[string]bool, len(macs))
	for _, m := range macs {
		set[strings.ToLower(m)] = true
	}
	placeholder := func(v string) bool { return v == "Unknown" }
	fill := func(macs, vendors []string) []string {
		var out []string
		for k, m := range macs {
			if k < len(vendors) && set[strings.ToLower(m)] && placeholder(vendors[k]) {
				if out == nil {
					out = slices.Clone(vendors)
				}
				out[k] = vendor
			}
		}
		return out
	}

	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	st := &s.ssh
	st.init()
	for _, m := range st.seen {
		for _, sg := range m {
			for mac, x := range sg.macs {
				if set[mac] && placeholder(x.vendor) {
					x.vendor = vendor
					sg.macs[mac] = x
				}
			}
		}
	}
	for i := range s.state.Hosts {
		h := &s.state.Hosts[i]
		if m := strings.ToLower(h.MAC); set[m] && m == st.macs[h.IP] && placeholder(h.Vendor) {
			h.Vendor = vendor
		}
		if v := fill(h.BondMACs, h.BondVendors); v != nil {
			h.BondVendors = v
		}
	}
	for i := range s.state.Conflicts {
		c := &s.state.Conflicts[i]
		if !st.opened[c.IP] {
			continue
		}
		if v := fill(c.MACs, c.Vendors); v != nil {
			c.Vendors = v
		}
	}
}

// fillUnknownVendors gives what scan generation gen lists with vendor
// Unknown the vendor the OUI database now knows for its MAC, and starts the
// online lookup of those only one could tell. It runs once the scan has
// loaded the database: what came before, such as the hosts an SSH target
// reported meanwhile, was listed Unknown with no lookup started, and an SSH
// host is carried into each new scan as it is.
func (s *Scanner) fillUnknownVendors(gen uint64) {
	var macs []string
	s.state.Mu.RLock()
	if gen != s.dataGen {
		s.state.Mu.RUnlock()
		return
	}
	for _, h := range s.state.Hosts {
		if h.MAC != "" && h.Vendor == "Unknown" {
			macs = append(macs, h.MAC)
		}
		for k, m := range h.BondMACs {
			if k < len(h.BondVendors) && h.BondVendors[k] == "Unknown" {
				macs = append(macs, m)
			}
		}
	}
	for _, m := range s.ssh.seen {
		for _, sg := range m {
			for mac, x := range sg.macs {
				if x.vendor == "Unknown" {
					macs = append(macs, mac)
				}
			}
		}
	}
	s.state.Mu.RUnlock()
	if len(macs) == 0 {
		return
	}

	vendors, unknown := s.sshVendors(macs)
	found := func(macs []string, vendor string) {
		s.monitorVendorFound(gen, macs, vendor)
		s.sshVendorFound(macs, vendor)
	}
	byVendor := make(map[string][]string)
	for m, v := range vendors {
		if v != "" && v != "Unknown" {
			byVendor[v] = append(byVendor[v], m)
		}
	}
	for v, ms := range byVendor {
		found(ms, v)
	}
	s.lookupVendorsLater(unknown, nil, found)
}

func (s *Scanner) observeSSHLocked(target string, list []sshObs, vendors map[string]string) sshChanges {
	st := &s.ssh
	st.init()
	now := s.sshClock()
	seen := st.seen[target]
	if seen == nil {
		seen = make(map[string]*sshSighting)
		st.seen[target] = seen
	}
	index := make(map[string]int, len(s.state.Hosts))
	for i, h := range s.state.Hosts {
		index[h.IP] = i
	}
	// A name the lookup or a certificate gave wins over a heard one (lock
	// order state.Mu, then hostnameMu, as resolveHostnames takes them).
	named := make(map[string]bool)
	s.hostnameMu.RLock()
	for _, o := range list {
		_, looked := s.hostnameMap[o.ip]
		named[o.ip] = looked || s.certNames[o.ip] != ""
	}
	s.hostnameMu.RUnlock()

	touched := make(map[string]bool)
	var fresh []models.HostEntry
	freshAt := make(map[string]int)
	for _, o := range list {
		sg := seen[o.ip]
		if sg == nil {
			if len(seen) >= maxSSHHostsPerTarget {
				continue
			}
			sg = &sshSighting{macs: make(map[string]sshMAC)}
			seen[o.ip] = sg
		}
		sg.at = now
		if s.limits.Load() != nil {
			s.sshHeld.Store(o.ip, true)
		}
		if o.mac != "" {
			sg.macs[o.mac] = sshMAC{at: now, vendor: vendors[o.mac]}
		}
		if o.name != "" {
			sg.name, sg.nameMAC = o.name, o.mac
		}
		touched[o.ip] = true

		var h *models.HostEntry
		if i, ok := index[o.ip]; ok {
			h = &s.state.Hosts[i]
			h.Sources = withSource(h.Sources, target)
		} else if j, ok := freshAt[o.ip]; ok {
			h = &fresh[j]
		} else {
			freshAt[o.ip] = len(fresh)
			fresh = append(fresh, models.HostEntry{
				IP:        o.ip,
				Subnet:    o.subnet,
				IPVersion: o.version,
				Sources:   []string{target},
			})
			h = &fresh[len(fresh)-1]
		}
		if h.MAC == "" && o.mac != "" {
			// A host behind a router, found with no MAC, gets one, and
			// with it the MAC rules of the exclusion list.
			h.MAC, h.Vendor = o.mac, vendors[o.mac]
			st.macs[o.ip] = o.mac
			if _, isNew := freshAt[o.ip]; !isNew {
				noteMAC(o.ip, o.mac)
			}
		} else if o.mac != "" && h.Vendor == "Unknown" && strings.EqualFold(h.MAC, o.mac) {
			// Listed before the vendor was known, as when the sighting came
			// while the scan was still loading the OUI database.
			if v := vendors[o.mac]; v != "" && v != "Unknown" {
				h.Vendor = v
			}
		}
		if o.name != "" && h.Hostname == "" && !named[o.ip] && (o.mac == "" || strings.EqualFold(o.mac, h.MAC)) {
			h.Hostname = o.name
		}
	}

	var ch sshChanges
	ch.added = s.addHostsLocked(fresh)
	for _, h := range ch.added {
		st.only[h.IP] = true
	}
	if now.Sub(st.agedAt) >= sshAgeEvery {
		for ip := range s.sshAgeLocked(now) {
			touched[ip] = true
		}
	}
	s.sshReconcileLocked(touched, now, &ch)
	return ch
}

// ForgetSSH takes target out of every host's sources, as when it is removed
// or turned off. A host no other target sees and the scan has not found
// leaves the list.
func (s *Scanner) ForgetSSH(target string) {
	s.state.Mu.Lock()
	st := &s.ssh
	st.init()
	saw := st.seen[target]
	delete(st.seen, target)
	for ip := range saw {
		s.sshReleaseLocked(ip)
	}
	drops := make(map[string][]string)
	for _, h := range s.state.Hosts {
		if slices.Contains(h.Sources, target) {
			drops[h.IP] = append(drops[h.IP], target)
		}
	}
	touched := s.sshDropLocked(drops)
	var ch sshChanges
	s.sshReconcileLocked(touched, s.sshClock(), &ch)
	m := s.queueSSHMailLocked(ch)
	s.state.Mu.Unlock()
	s.sshAfter(ch, m, nil)
}

// ageSSH runs an aging pass: see sshAgeLocked.
func (s *Scanner) ageSSH() {
	s.state.Mu.Lock()
	s.ssh.init()
	now := s.sshClock()
	var ch sshChanges
	s.sshReconcileLocked(s.sshAgeLocked(now), now, &ch)
	m := s.queueSSHMailLocked(ch)
	s.state.Mu.Unlock()
	s.sshAfter(ch, m, nil)
}

// sshAgeLocked forgets what a target has not seen for sshAge: a MAC it no
// longer sees for an address, and an address it no longer sees at all, which
// takes the target out of the host's sources. It returns the addresses
// whose sightings changed. The caller holds state.Mu.
func (s *Scanner) sshAgeLocked(now time.Time) map[string]bool {
	st := &s.ssh
	st.agedAt = now
	touched := make(map[string]bool)
	drops := make(map[string][]string)
	for target, m := range st.seen {
		for ip, sg := range m {
			for mac, x := range sg.macs {
				if now.Sub(x.at) >= sshAge {
					delete(sg.macs, mac)
					touched[ip] = true
				}
			}
			if now.Sub(sg.at) >= sshAge {
				delete(m, ip)
				s.sshReleaseLocked(ip)
				drops[ip] = append(drops[ip], target)
			}
		}
		if len(m) == 0 {
			delete(st.seen, target)
		}
	}
	for ip, m := range st.scanAt {
		for mac, at := range m {
			if now.Sub(at) >= sshAge {
				delete(m, mac)
			}
		}
		if len(m) == 0 {
			delete(st.scanAt, ip)
		}
	}
	for ip := range s.sshDropLocked(drops) {
		touched[ip] = true
	}
	return touched
}

// sshReleaseLocked has ip held back like the others of a subnet that left the
// scan, unless a target still sees it. The caller holds state.Mu.
func (s *Scanner) sshReleaseLocked(ip string) {
	for _, m := range s.ssh.seen {
		if m[ip] != nil {
			return
		}
	}
	s.sshHeld.Delete(ip)
}

// sshDropLocked takes the targets in drops (IP -> targets) out of the hosts'
// sources. A host left with none that the scan has not found itself leaves
// the list. It returns the addresses it changed. The caller holds state.Mu.
func (s *Scanner) sshDropLocked(drops map[string][]string) map[string]bool {
	touched := make(map[string]bool, len(drops))
	if len(drops) == 0 {
		return touched
	}
	st := &s.ssh
	var removed []string
	kept := s.state.Hosts[:0:0]
	for _, h := range s.state.Hosts {
		if targets, ok := drops[h.IP]; ok {
			touched[h.IP] = true
			for _, t := range targets {
				h.Sources = withoutSource(h.Sources, t)
			}
			// A host on the exclusion list stays as it was found.
			if len(h.Sources) == 0 && st.only[h.IP] && !netutil.ExcludedHost(h.IP, h.MAC) {
				removed = append(removed, h.IP)
				continue
			}
		}
		kept = append(kept, h)
	}
	s.state.Hosts = kept
	for _, ip := range removed {
		delete(st.only, ip)
		delete(st.macs, ip)
	}
	s.forgetHosts(removed)
	return touched
}

// sshReconcileLocked brings the hosts and conflicts at ips (and at the
// conflicts SSH sightings opened) in line with the MACs the targets and the
// scan itself have seen there:
//   - MACs of more than one device (GroupMACsByDevice) seen within
//     sshTogether of now open an IPv4 conflict, classified by
//     classifyConflicts; IPv6 opens none, as for the NDP scan;
//   - one device's MACs seen within sshTogether mark the host a bond, as
//     the ARP scan does;
//   - a conflict they opened is resolved once the MACs seen within sshAge
//     are one device's, and dropped silently once there are none;
//   - a MAC an SSH sighting wrote into a host gives way to the one MAC every
//     target that still sees the address saw last, as adoptReprobedMACs does
//     for a re-probe.
//
// The conflicts it opened that are classified as conflicts are noted in ch,
// as copies, to be mailed. The caller holds state.Mu.
func (s *Scanner) sshReconcileLocked(ips map[string]bool, now time.Time, ch *sshChanges) {
	st := &s.ssh
	check := make(map[string]bool, len(ips)+len(st.opened))
	for ip := range ips {
		check[ip] = true
	}
	for ip := range st.opened {
		check[ip] = true
	}
	if len(check) == 0 {
		return
	}
	index := make(map[string]int, len(s.state.Hosts))
	for i, h := range s.state.Hosts {
		index[h.IP] = i
	}
	// conflicts holds the listed conflicts by address; the ones resolved go
	// from the list in one pass at the end.
	conflicts := make(map[string]models.ConflictEntry, len(s.state.Conflicts))
	for _, c := range s.state.Conflicts {
		if _, ok := conflicts[c.IP]; !ok {
			conflicts[c.IP] = c
		}
	}
	ended := make(map[string]bool)
	conflictAt := func(ip string) bool { _, ok := conflicts[ip]; return ok }
	var resolvedRaw []models.ConflictResolvedEntry
	for _, ip := range sortedKeys(check) {
		var h *models.HostEntry
		if i, ok := index[ip]; ok {
			h = &s.state.Hosts[i]
		}
		recent, recentVendors := s.seenMACsLocked(ip, h, now, sshTogether)
		devices := macDevices(recent)
		switch {
		case devices > 1:
			if net.ParseIP(ip).To4() != nil && !conflictAt(ip) {
				c := models.ConflictEntry{IP: ip, MACs: recent, Vendors: recentVendors}
				if h != nil {
					c.Hostname, c.Subnet = h.Hostname, h.Subnet
				}
				s.state.Conflicts = append(s.state.Conflicts, c)
				conflicts[ip] = c
				st.opened[ip] = true
				if ch.opened == nil {
					ch.opened = make(map[string]bool)
				}
				ch.opened[ip] = true
			}
		default:
			if len(recent) > 1 && h != nil {
				s.sshBondLocked(h, recent, recentVendors)
			}
			if st.opened[ip] {
				if e, over, mail := s.sshResolveLocked(conflicts[ip], ip, h, now); over {
					delete(conflicts, ip)
					ended[ip] = true
					if mail {
						resolvedRaw = append(resolvedRaw, e)
					}
				}
			}
		}

		if h != nil && devices <= 1 && !conflictAt(ip) && h.MAC != "" && strings.EqualFold(h.MAC, st.macs[ip]) {
			if m, v, ok := s.sshLatestLocked(ip, now); ok && !strings.EqualFold(h.MAC, m) &&
				!slices.ContainsFunc(h.BondMACs, func(b string) bool { return strings.EqualFold(b, m) }) {
				s.sshAdoptLocked(h, m, v)
				ch.adopted = append(ch.adopted, *h)
			}
		}
	}
	if len(ended) > 0 {
		s.state.Conflicts = slices.DeleteFunc(slices.Clone(s.state.Conflicts), func(c models.ConflictEntry) bool { return ended[c.IP] })
	}
	if len(ch.opened) > 0 {
		s.classifyLocked(s.state.Conflicts, s.state.Hosts)
	}
	if len(ch.adopted) > 0 {
		ips := make([]string, len(ch.adopted))
		for i, h := range ch.adopted {
			ips[i] = h.IP
		}
		s.forgetHosts(ips)
		s.queueNoteScan(ch.adopted)
	}
	pruneMailed(s.emailedResolvedKeys, now)
	for _, e := range resolvedRaw {
		if mailDue(s.emailedResolvedKeys, resolvedMailKey(e), now) {
			ch.resolved = append(ch.resolved, e)
		}
	}
	for _, c := range s.state.Conflicts {
		if ch.opened[c.IP] && c.Kind == "conflict" {
			c.MACs, c.Vendors = slices.Clone(c.MACs), slices.Clone(c.Vendors)
			ch.conflicts = append(ch.conflicts, c)
		}
	}
}

// sshResolveLocked ends the conflict SSH sightings opened at ip once the
// MACs seen there within sshAge are one device's: over says it has ended,
// and the caller takes it off the list. mail says e is to be mailed, which it
// is not when the list no longer held c or no MAC is seen any more. h is the
// host at ip, or nil. The caller holds state.Mu.
func (s *Scanner) sshResolveLocked(c models.ConflictEntry, ip string, h *models.HostEntry, now time.Time) (e models.ConflictResolvedEntry, over, mail bool) {
	held, heldVendors := s.seenMACsLocked(ip, h, now, sshAge)
	if macDevices(held) > 1 {
		return e, false, false
	}
	delete(s.ssh.opened, ip)
	if c.IP == "" || len(held) == 0 {
		return e, true, false
	}
	e = models.ConflictResolvedEntry{
		IP:            c.IP,
		Hostname:      c.Hostname,
		PrevMACs:      c.MACs,
		PrevVendors:   c.Vendors,
		CurrentMAC:    held[0],
		CurrentVendor: heldVendors[0],
		RemovedNewIPs: make(map[string]string),
		Subnet:        c.Subnet,
	}
	for _, m := range c.MACs {
		if strings.EqualFold(m, e.CurrentMAC) {
			continue
		}
		for _, o := range s.state.Hosts {
			if strings.EqualFold(o.MAC, m) && o.IP != c.IP {
				e.RemovedNewIPs[m] = o.IP
				break
			}
		}
	}
	return e, true, true
}

// keepSSHConflictsLocked puts back the conflicts of prev that SSH sightings
// opened and the conflict list no longer holds: the ARP scan rebuilds the
// list from its own answers, and a conflict it dropped would be opened, and
// mailed, again at the next sighting. The caller holds state.Mu.
func (s *Scanner) keepSSHConflictsLocked(prev []models.ConflictEntry) {
	carried := false
	listed := make(map[string]bool, len(s.state.Conflicts))
	for _, c := range s.state.Conflicts {
		listed[c.IP] = true
	}
	for _, c := range prev {
		if s.ssh.opened[c.IP] && !listed[c.IP] {
			listed[c.IP] = true
			s.state.Conflicts = append(s.state.Conflicts, c)
			carried = true
		}
	}
	if carried {
		s.classifyLocked(s.state.Conflicts, s.state.Hosts)
	}
}

// sshAdoptLocked gives h the MAC mac in place of the one an SSH sighting
// wrote in before. The name and services were the old device's.
func (s *Scanner) sshAdoptLocked(h *models.HostEntry, mac, vendor string) {
	h.MAC = mac
	h.Vendor = vendor
	if h.Vendor == "" {
		h.Vendor = "Unknown"
	}
	h.IsBond, h.BondMACs, h.BondVendors = false, nil, nil
	h.Hostname, h.Note = "", ""
	s.ssh.macs[h.IP] = mac
	noteMAC(h.IP, mac)
}

// seenMACsLocked returns the MACs the targets saw for ip, and those the scan
// had an answer from, within within of now, with their vendors. The host's
// own MAC comes first, as the ARP scan lists a conflict; the rest are sorted.
// h is the host at ip, or nil. The caller holds state.Mu.
func (s *Scanner) seenMACsLocked(ip string, h *models.HostEntry, now time.Time, within time.Duration) (macs, vendors []string) {
	vendorOf := make(map[string]string)
	for _, m := range s.ssh.seen {
		if sg := m[ip]; sg != nil {
			for mac, x := range sg.macs {
				if now.Sub(x.at) < within {
					vendorOf[mac] = x.vendor
				}
			}
		}
	}
	for mac, at := range s.ssh.scanAt[ip] {
		if now.Sub(at) < within {
			if _, ok := vendorOf[mac]; !ok {
				vendorOf[mac] = ""
			}
		}
	}
	if h != nil {
		if mac := strings.ToLower(h.MAC); vendorOf[mac] == "" {
			if _, ok := vendorOf[mac]; ok {
				vendorOf[mac] = h.Vendor
			}
		}
		for k, b := range h.BondMACs {
			if b = strings.ToLower(b); k < len(h.BondVendors) && vendorOf[b] == "" {
				if _, ok := vendorOf[b]; ok {
					vendorOf[b] = h.BondVendors[k]
				}
			}
		}
	}
	macs = sortedKeys(vendorOf)
	if h != nil {
		if k := slices.Index(macs, strings.ToLower(h.MAC)); k > 0 {
			macs = append(append([]string{macs[k]}, macs[:k]...), macs[k+1:]...)
		}
	}
	vendors = make([]string, len(macs))
	for k, m := range macs {
		vendors[k] = vendorOf[m]
	}
	return macs, vendors
}

// sshLatestLocked returns the MAC each target that has seen ip within
// sshAge saw it with last, when that is one MAC for all of them. The caller
// holds state.Mu.
func (s *Scanner) sshLatestLocked(ip string, now time.Time) (mac, vendor string, ok bool) {
	for _, m := range s.ssh.seen {
		sg := m[ip]
		if sg == nil || now.Sub(sg.at) >= sshAge {
			continue
		}
		var last string
		var lastAt time.Time
		for mm, x := range sg.macs {
			if x.at.After(lastAt) || (x.at.Equal(lastAt) && mm < last) {
				last, lastAt, vendor = mm, x.at, x.vendor
			}
		}
		if last == "" {
			continue
		}
		if mac != "" && mac != last {
			return "", "", false
		}
		mac = last
	}
	return mac, vendor, mac != ""
}

// scanSawLocked records that the scan itself found the host h: it stays
// when no SSH target sees it any more, its MACs answered now, and a MAC the
// scan found the same as an SSH sighting's is the scan's own. The caller
// holds state.Mu.
func (s *Scanner) scanSawLocked(h models.HostEntry) {
	delete(s.ssh.only, h.IP)
	if h.MAC != "" && strings.EqualFold(s.ssh.macs[h.IP], h.MAC) {
		delete(s.ssh.macs, h.IP)
	}
	s.scanAnsweredLocked(h.IP, append([]string{h.MAC}, h.BondMACs...))
}

// scanAnsweredSetLocked records the answers of a re-check (IP -> MACs) for
// the addresses listed as a host or a conflict. A re-check hears others too,
// and forged ones without end. The caller holds state.Mu.
func (s *Scanner) scanAnsweredSetLocked(current map[string]map[string]bool) {
	record := func(ip string) {
		if set := current[ip]; len(set) > 0 {
			s.scanAnsweredLocked(ip, slices.Collect(maps.Keys(set)))
		}
	}
	for _, h := range s.state.Hosts {
		record(h.IP)
	}
	for _, c := range s.state.Conflicts {
		record(c.IP)
	}
}

// scanAnsweredLocked records that the scan had an answer from each of macs
// for ip now. The caller holds state.Mu.
func (s *Scanner) scanAnsweredLocked(ip string, macs []string) {
	st := &s.ssh
	st.init()
	now := s.sshClock()
	for _, m := range macs {
		if m = sshHWAddr(m); m == "" {
			continue
		}
		if st.scanAt[ip] == nil {
			st.scanAt[ip] = make(map[string]time.Time)
		}
		st.scanAt[ip][m] = now
	}
}

func macDevices(macs []string) int {
	var hws []net.HardwareAddr
	for _, m := range macs {
		if hw, err := net.ParseMAC(m); err == nil {
			hws = append(hws, hw)
		}
	}
	return len(netutil.GroupMACsByDevice(hws))
}

// sshAfter does what an SSH update leaves for after state.Mu: the name
// lookup, as the scan does for the hosts it adds, and the online vendor
// lookups of unknown and of the MACs the mails m queued name. The mails go
// once those are over.
func (s *Scanner) sshAfter(ch sshChanges, m *sshMail, unknown map[[3]byte][]string) {
	if len(ch.added) > 0 || len(ch.adopted) > 0 {
		s.resolveSSHNames()
	}
	if m != nil {
		_, more := s.sshVendors(ch.mailMACs())
		for k, macs := range more {
			if unknown == nil {
				unknown = make(map[[3]byte][]string)
			}
			unknown[k] = append(unknown[k], macs...)
		}
	}
	s.sshLookupVendors(unknown, m)
	if m != nil && !m.queued {
		go s.sendSSHMail(m.ch)
	}
}

// resolveSSHNames looks up the names of the hosts SSH sightings added, in
// the background: the lookups can take minutes on many silent hosts, and the
// collector that reports them must not wait for that.
func (s *Scanner) resolveSSHNames() {
	s.sshNames.request(&s.nameJobs, s.liveStop(), nil, func(ctx context.Context, _ []models.HostEntry) {
		s.resolveHostnames(ctx)
	})
}

// sshNameLocked returns a name one of h's sources heard for its address
// from the device listed there. The caller holds state.Mu.
func (s *Scanner) sshNameLocked(h models.HostEntry) string {
	for _, t := range h.Sources {
		sg := s.ssh.seen[t][h.IP]
		if sg != nil && sg.name != "" && (sg.nameMAC == "" || h.MAC == "" || strings.EqualFold(sg.nameMAC, h.MAC)) {
			return sg.name
		}
	}
	return ""
}

// carrySourcesLocked gives the entries of a scan's rebuilt list the sources
// the hosts at their addresses had, and records that the scan found them.
// The caller holds state.Mu.
func (s *Scanner) carrySourcesLocked(entries []models.HostEntry) {
	sources := make(map[string][]string)
	for _, h := range s.state.Hosts {
		if len(h.Sources) > 0 {
			sources[h.IP] = h.Sources
		}
	}
	for i := range entries {
		s.scanSawLocked(entries[i])
		if src, ok := sources[entries[i].IP]; ok {
			entries[i].Sources = src
		}
	}
}

// keptSSHLocked adds to kept, the hosts a new scan keeps from list, those
// an SSH target sees: the collectors go on reporting them, and the new scan
// has not found any of them yet, so they leave once no target sees them. A
// host kept for the exclusion list stays as it was found. It returns the
// list sorted. The caller holds state.Mu.
func (s *Scanner) keptSSHLocked(list, kept []models.HostEntry) []models.HostEntry {
	st := &s.ssh
	st.init()
	in := make(map[string]bool, len(kept))
	for _, h := range kept {
		in[h.IP] = true
	}
	only := make(map[string]bool)
	seen := make(map[string]bool)
	for _, h := range list {
		if len(h.Sources) == 0 {
			continue
		}
		seen[h.IP] = true
		if !in[h.IP] {
			only[h.IP] = true
			kept = append(kept, h)
		}
	}
	st.only = only
	for ip := range st.macs {
		if !seen[ip] {
			delete(st.macs, ip)
		}
	}
	// The new scan starts with no conflicts.
	st.opened = make(map[string]bool)
	sortHostsByIP(kept)
	return kept
}

func (s *Scanner) sshClock() time.Time {
	if s.ssh.now != nil {
		return s.ssh.now()
	}
	return time.Now()
}

func noteMAC(ip, mac string) {
	if hw, err := net.ParseMAC(mac); err == nil {
		netutil.NoteMAC(net.ParseIP(ip), hw)
	}
}

// withSource returns sources with target added, sorted. It never writes
// into sources: GetHosts hands out copies that share it.
func withSource(sources []string, target string) []string {
	i, found := slices.BinarySearch(sources, target)
	if found {
		return sources
	}
	out := make([]string, 0, len(sources)+1)
	out = append(out, sources[:i]...)
	out = append(out, target)
	return append(out, sources[i:]...)
}

// withoutSource returns sources without target, never writing into it.
func withoutSource(sources []string, target string) []string {
	i := slices.Index(sources, target)
	if i < 0 {
		return sources
	}
	if len(sources) == 1 {
		return nil
	}
	out := make([]string, 0, len(sources)-1)
	out = append(out, sources[:i]...)
	return append(out, sources[i+1:]...)
}

// sshBondLocked marks h a bond of macs, one device's MACs, keeping the bond
// MACs it already has. It never writes into the slices it replaces: GetHosts
// hands out copies that share them. The caller holds state.Mu.
func (s *Scanner) sshBondLocked(h *models.HostEntry, macs, vendors []string) {
	bond, bondVendors := slices.Clone(h.BondMACs), slices.Clone(h.BondVendors)
	if len(bond) == 0 && h.MAC != "" {
		bond, bondVendors = []string{strings.ToLower(h.MAC)}, []string{h.Vendor}
	}
	for len(bondVendors) < len(bond) {
		bondVendors = append(bondVendors, "")
	}
	grew := false
	for k, m := range macs {
		if !slices.ContainsFunc(bond, func(b string) bool { return strings.EqualFold(b, m) }) {
			bond = append(bond, m)
			bondVendors = append(bondVendors, vendors[k])
			grew = true
		}
	}
	if grew || !h.IsBond {
		h.IsBond, h.BondMACs, h.BondVendors = true, bond, bondVendors
	}
}

func sameMACs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, m := range a {
		if !slices.ContainsFunc(b, func(x string) bool { return strings.EqualFold(x, m) }) {
			return false
		}
	}
	return true
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
