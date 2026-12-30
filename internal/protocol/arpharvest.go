package protocol

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"net"
	"slices"
	"sync"
	"time"

	"net-finder/internal/netutil"
)

// subnetIdentity is the synthetic host identity the scanner presents on a single
// L2-reachable secondary subnet (Case A): a stable random MAC plus a free source
// IP inside that subnet. Reusing the same identity across scans makes each subnet
// look like its own steady host to the switch/firewall rather than one host
// straddling many ranges.
type subnetIdentity struct {
	mac   net.HardwareAddr
	srcIP net.IP // nil until a free source IP has been found
}

// SubnetIdentityStore holds the per-subnet synthetic identities in memory for the
// lifetime of the process, or until the subnet leaves the scan (Forget).
// Identities are created lazily and never rotated so they stay stable across
// re-scans and background sweeps.
type SubnetIdentityStore struct {
	mu      sync.Mutex
	ids     map[string]*subnetIdentity
	ouiPool [][3]byte // real vendor OUI prefixes for realistic synthetic MACs
	// retired holds the MACs of forgotten identities and when they were
	// forgotten: a watch may still hear what was sent from them.
	retired map[string]time.Time
}

// retiredKept is how long a forgotten identity's MAC is still known as ours.
const retiredKept = 10 * time.Minute

// Forget drops the identity of a subnet that is no longer scanned.
func (s *SubnetIdentityStore) Forget(subnet string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for mac, at := range s.retired {
		if now.Sub(at) > retiredKept {
			delete(s.retired, mac)
		}
	}
	id := s.ids[subnet]
	if id == nil {
		return
	}
	delete(s.ids, subnet)
	if s.retired == nil {
		s.retired = make(map[string]time.Time)
	}
	s.retired[id.mac.String()] = now
}

// NewSubnetIdentityStore creates an empty identity store.
func NewSubnetIdentityStore() *SubnetIdentityStore {
	return &SubnetIdentityStore{ids: make(map[string]*subnetIdentity)}
}

// SetOUIPool supplies the pool of real vendor OUI prefixes used to synthesize
// MACs. When set, each subnet's synthetic MAC carries a genuine vendor prefix so
// it is indistinguishable from a real device; when empty, a locally-administered
// random MAC is used as a fallback.
func (s *SubnetIdentityStore) SetOUIPool(prefixes [][3]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ouiPool = prefixes
}

// MAC returns the stable synthetic MAC for a subnet, creating a fresh
// locally-administered random MAC on first use.
func (s *SubnetIdentityStore) MAC(subnet string) net.HardwareAddr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getLocked(subnet).mac
}

// SrcIP returns the chosen free source IP for a subnet, or nil if none has been
// assigned yet.
func (s *SubnetIdentityStore) SrcIP(subnet string) net.IP {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getLocked(subnet).srcIP
}

// SetSrcIP records the free source IP discovered for a subnet.
func (s *SubnetIdentityStore) SetSrcIP(subnet string, ip net.IP) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getLocked(subnet).srcIP = ip
}

// claimSrcIP records ip as the source IP of subnet unless another subnet, which
// overlaps this one, has it. It reports whether subnet has it now.
func (s *SubnetIdentityStore) claimSrcIP(subnet string, ip net.IP) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, id := range s.ids {
		if key != subnet && ip.Equal(id.srcIP) {
			return false
		}
	}
	s.getLocked(subnet).srcIP = ip
	return true
}

// IsSyntheticMAC reports whether macStr belongs to one of our synthetic
// identities, so passive monitors can ignore our own probe traffic.
func (s *SubnetIdentityStore) IsSyntheticMAC(macStr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range s.ids {
		if id.mac.String() == macStr {
			return true
		}
	}
	_, retired := s.retired[macStr]
	return retired
}

// IsSyntheticIP reports whether ipStr is one of our synthetic source IPs.
func (s *SubnetIdentityStore) IsSyntheticIP(ipStr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range s.ids {
		if id.srcIP != nil && id.srcIP.String() == ipStr {
			return true
		}
	}
	return false
}

func (s *SubnetIdentityStore) getLocked(subnet string) *subnetIdentity {
	id, ok := s.ids[subnet]
	if !ok {
		id = &subnetIdentity{mac: randomMAC(s.ouiPool)}
		s.ids[subnet] = id
	}
	return id
}

// randomMAC generates a random unicast MAC. When an OUI pool is supplied it uses
// a genuine vendor prefix (first 3 octets) plus a random 3-octet suffix, so the
// address looks like a real device. With no pool it falls back to a
// locally-administered random MAC.
func randomMAC(ouiPool [][3]byte) net.HardwareAddr {
	b := make([]byte, 6)
	_, _ = crand.Read(b)
	if n := len(ouiPool); n > 0 {
		idx := binary.BigEndian.Uint32(b[:4]) % uint32(n)
		p := ouiPool[idx]
		b[0], b[1], b[2] = p[0], p[1], p[2] // real vendor OUI; already global unicast
		return net.HardwareAddr(b)
	}
	b[0] = (b[0] & 0xfc) | 0x02 // fallback: locally-administered unicast
	return net.HardwareAddr(b)
}

// HarvestRemoteMACs discovers real MACs for hosts in L2-reachable "remote"
// subnets - secondary IP ranges that live on the same broadcast domain as us but
// outside our own subnet (Case A). For each such subnet it presents a synthetic
// identity (random MAC + free in-subnet source IP) and ARP-scans the range from
// it, so each subnet appears as its own distinct host instead of one host
// touching many ranges.
//
// This only works on flat L2 networks. On networks with Dynamic ARP Inspection
// or port security the spoofed ARP is dropped and logged. Truly routed subnets
// yield no replies; the scanner leaves out those the routing table sends
// through a gateway and finds their hosts with the routed L3 probe.
//
// Up to harvestAtOnce subnets are worked on at a time. They share the global
// ARP limit, so no more is sent than for one after another: while one waits
// for its answers the others send.
//
// Once ctx is done it sends nothing more and returns what has answered so far.
func HarvestRemoteMACs(ctx context.Context, iface *net.Interface, subnets []*net.IPNet, localIP net.IP, store *SubnetIdentityStore, timeout time.Duration) *ARPResult {
	var remote []*net.IPNet
	for _, sn := range subnets {
		if localIP == nil || !sn.Contains(localIP) {
			remote = append(remote, sn)
		}
	}
	if len(remote) == 0 || store == nil {
		return nil
	}

	sock, err := netutil.NewRawSocket(iface.Name)
	if err != nil {
		return nil
	}
	defer sock.Close()
	if err := sock.SetBPFFilter(netutil.BPFFilterARP()); err != nil {
		return nil
	}

	result := NewARPResult()
	result.within = remote
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		readARPResponses(sock, result, done)
	}()
	sleepContext(ctx, 100*time.Millisecond)

	harvestEach(ctx, remote, func(sn *net.IPNet) { harvestSubnet(ctx, sock, iface, sn, store, result, timeout) })

	close(done)
	wg.Wait()

	// Strip our own synthetic identities: our ARP requests are observed on the
	// wire and self-recorded as {srcIP -> synthetic MAC}.
	result.Mu.Lock()
	for ip, macs := range result.Entries {
		var kept []net.HardwareAddr
		for _, m := range macs {
			if !store.IsSyntheticMAC(m.String()) {
				kept = append(kept, m)
			}
		}
		if len(kept) == 0 {
			delete(result.Entries, ip)
		} else {
			result.Entries[ip] = kept
		}
	}
	for _, sn := range remote {
		if src := store.SrcIP(sn.String()); src != nil {
			delete(result.Entries, src.String())
		}
	}
	result.Mu.Unlock()

	return result
}

// harvestAtOnce is how many subnets one harvest works on at a time.
const harvestAtOnce = 4

// harvestExtra holds a token for each subnet being harvested beside the first
// of its harvest, so that several harvests at once (the scan's and those of
// subnets learned meanwhile) go no further beyond one subnet each than one
// harvest does.
var harvestExtra = make(chan struct{}, harvestAtOnce-1)

// harvestEach runs harvest for each of subnets, up to harvestAtOnce at a time,
// taking them in order. It starts none once ctx is done, and returns when all
// it started have ended.
func harvestEach(ctx context.Context, subnets []*net.IPNet, harvest func(*net.IPNet)) {
	next := make(chan *net.IPNet, len(subnets))
	for _, sn := range subnets {
		next <- sn
	}
	close(next)
	allTaken := make(chan struct{})
	var wg sync.WaitGroup
	for range min(harvestAtOnce, len(subnets)) - 1 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				select {
				case harvestExtra <- struct{}{}:
				case <-allTaken:
					return
				case <-ctx.Done():
					return
				}
				sn, ok := <-next
				if ok {
					harvest(sn)
				}
				<-harvestExtra
				if !ok {
					return
				}
			}
		}()
	}
	for sn := range next {
		if ctx.Err() != nil {
			break
		}
		harvest(sn)
	}
	close(allTaken)
	wg.Wait()
}

// harvestSubnet is the harvest of one subnet: it settles on a free source
// address, sweeps the subnet from it and asks those that did not answer once
// more. Requests of other subnets go out between its own.
func harvestSubnet(ctx context.Context, sock *netutil.RawSocket, iface *net.Interface, sn *net.IPNet, store *SubnetIdentityStore, result *ARPResult, timeout time.Duration) {
	targets := netutil.FilterExcluded(netutil.ExpandCIDR(sn))
	if len(targets) == 0 {
		return
	}
	key := sn.String()
	mac := store.MAC(key)

	srcIP := store.SrcIP(key)
	if srcIP != nil && (netutil.Excluded(srcIP) || !stillFree(ctx, sock, iface, mac, srcIP, result, timeout)) {
		if ctx.Err() != nil {
			return
		}
		// The address was free when it was picked, but a device has
		// taken it since. Requests sent from it now would make every
		// host that hears them map it to our synthetic MAC and cut that
		// device off until their ARP entries expire. Pick another.
		store.SetSrcIP(key, nil)
		srcIP = nil
	}
	if srcIP == nil {
		srcIP = pickFreeIP(ctx, sock, iface, mac, sn, store, result, timeout)
		if srcIP == nil {
			// No free source IP found - skip harvesting this subnet rather
			// than risk claiming an in-use address.
			return
		}
	}

	send := func(ips []net.IP) {
		var to []net.IP
		for _, t := range ips {
			if !t.Equal(srcIP) && !netutil.IsGateway(t) {
				to = append(to, t)
			}
		}
		sendEach(ctx, to, func(t net.IP) { sendARPRequest(sock, iface, srcIP, mac, t) })
	}

	send(targets)
	if !sleepContext(ctx, timeout) {
		return
	}

	// One retry for hosts that didn't answer the first sweep.
	if missing := harvestRetryTargets(result, targets, srcIP); len(missing) > 0 {
		send(missing)
		sleepContext(ctx, timeout)
	}
}

// ReprobeRemoteIPs asks for the MACs of ips, hosts of subnets HarvestRemoteMACs
// sweeps, the same way: over ARP from the identity kept for each subnet. An
// address in none of subnets is left out, as is a subnet with no free source
// address; those in listed, hosts that may only be asleep, count as taken.
// It takes at most three times timeout beyond the time to send.
// Once ctx is done it sends nothing more and returns what has answered so
// far. It returns nil when there is nothing to ask or no socket.
func ReprobeRemoteIPs(ctx context.Context, iface *net.Interface, subnets []*net.IPNet, ips, listed []net.IP, store *SubnetIdentityStore, timeout time.Duration) *ARPResult {
	type group struct {
		key   string
		mac   net.HardwareAddr
		cands []net.IP // addresses to send from, the first free one is used
		ips   []net.IP
	}
	var groups []*group
	bySubnet := make(map[string]*group)
	for _, ip := range netutil.FilterExcluded(ips) {
		if netutil.IsGateway(ip) {
			continue
		}
		for _, sn := range subnets {
			if !sn.Contains(ip) {
				continue
			}
			key := sn.String()
			g := bySubnet[key]
			if g == nil {
				g = &group{key: key, mac: store.MAC(key)}
				if src := store.SrcIP(key); src != nil && !netutil.Excluded(src) {
					g.cands = []net.IP{src}
				} else {
					g.cands = sourceCandidates(sn)
				}
				bySubnet[key] = g
				groups = append(groups, g)
			}
			g.ips = append(g.ips, ip)
			break
		}
	}
	if len(groups) == 0 {
		return nil
	}

	sock, err := netutil.NewRawSocket(iface.Name)
	if err != nil {
		return nil
	}
	defer sock.Close()
	if err := sock.SetBPFFilter(netutil.BPFFilterARP()); err != nil {
		return nil
	}
	result := NewARPResult()
	result.within = subnets
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		readARPResponses(sock, result, done)
	}()
	answered := func(ip net.IP, but net.HardwareAddr) bool {
		return result.heardFromOther(ip, but, iface.HardwareAddr)
	}

	func() {
		if !sleepContext(ctx, 100*time.Millisecond) {
			return
		}
		// A device may have taken the address since it was picked; see
		// HarvestRemoteMACs.
		for _, g := range groups {
			if !sendEach(ctx, g.cands, func(ip net.IP) { sendARPRequest(sock, iface, net.IPv4zero, g.mac, ip) }) {
				return
			}
		}
		if !sleepContext(ctx, timeout) {
			return
		}
		src := make(map[*group]net.IP)
		for _, g := range groups {
			src[g] = freeSource(g.cands, listed, func(ip net.IP) bool { return answered(ip, g.mac) })
			// nil when all are taken: the next call picks another.
			store.SetSrcIP(g.key, src[g])
		}
		for round := range 2 {
			sent := false
			for _, g := range groups {
				if src[g] == nil {
					continue
				}
				to := reprobeTargets(round, g.ips, src[g], func(ip net.IP) bool { return answered(ip, g.mac) })
				sent = sent || len(to) > 0
				if !sendEach(ctx, to, func(ip net.IP) { sendARPRequest(sock, iface, src[g], g.mac, ip) }) {
					return
				}
			}
			if !sent || !sleepContext(ctx, timeout) {
				return
			}
		}
	}()

	close(done)
	wg.Wait()

	// Our own requests are heard as well.
	result.Mu.Lock()
	defer result.Mu.Unlock()
	for ip, macs := range result.Entries {
		macs = slices.DeleteFunc(macs, func(m net.HardwareAddr) bool { return store.IsSyntheticMAC(m.String()) })
		if len(macs) == 0 {
			delete(result.Entries, ip)
		} else {
			result.Entries[ip] = macs
		}
	}
	return result
}

// freeSource returns the first of cands that did not answer and is no listed
// host's, or nil.
func freeSource(cands, listed []net.IP, answered func(net.IP) bool) net.IP {
	for _, c := range cands {
		if !answered(c) && !slices.ContainsFunc(listed, c.Equal) {
			return c
		}
	}
	return nil
}

// reprobeTargets returns those of ips that round asks from src. The first asks
// them all: one heard before it was asked may have spoken for itself, and
// another device at its address answers only when asked. The next asks those
// that have not answered.
func reprobeTargets(round int, ips []net.IP, src net.IP, answered func(net.IP) bool) []net.IP {
	var to []net.IP
	for _, ip := range ips {
		if !ip.Equal(src) && (round == 0 || !answered(ip)) {
			to = append(to, ip)
		}
	}
	return to
}

// harvestRetryTargets returns the targets of one subnet, other than srcIP,
// that have no entry in result after the first sweep. When none of them has
// an entry it returns nil: a subnet where nothing answered is likely not on our link,
// and a second sweep would only wait out another timeout. Entries for other
// subnets and our own self-record at srcIP do not count as answers.
func harvestRetryTargets(result *ARPResult, targets []net.IP, srcIP net.IP) []net.IP {
	var missing []net.IP
	answered := false
	result.Mu.Lock()
	defer result.Mu.Unlock()
	for _, t := range targets {
		if t.Equal(srcIP) {
			continue
		}
		if _, ok := result.Entries[t.String()]; ok {
			answered = true
		} else {
			missing = append(missing, t)
		}
	}
	if !answered {
		return nil
	}
	return missing
}

// stillFree re-probes ip, the synthetic source picked on an earlier sweep,
// with an RFC 5227 probe (sender 0.0.0.0) and reports whether it is still
// unanswered by anything but our own synthetic MAC. Once ctx is done it
// reports false without a verdict.
func stillFree(ctx context.Context, sock *netutil.RawSocket, iface *net.Interface, mac net.HardwareAddr, ip net.IP, result *ARPResult, timeout time.Duration) bool {
	if !sendEach(ctx, []net.IP{ip}, func(ip net.IP) { sendARPRequest(sock, iface, net.IPv4zero, mac, ip) }) ||
		!sleepContext(ctx, timeout) {
		return false
	}

	result.Mu.Lock()
	defer result.Mu.Unlock()
	for _, m := range result.Entries[ip.String()] {
		if m.String() != mac.String() {
			return false
		}
	}
	return true
}

// sourceCandidates returns the addresses of subnet that may serve as our
// synthetic source: a handful of the highest, without the gateways.
func sourceCandidates(subnet *net.IPNet) []net.IP {
	hosts := netutil.ExpandCIDR(subnet)
	var cands []net.IP
	for i := len(hosts) - 1; i >= 0 && len(cands) < 8; i-- {
		if last := hosts[i].To4()[3]; last == 1 || last == 254 || netutil.IsGateway(hosts[i]) {
			continue // skip gateway addresses
		}
		if netutil.Excluded(hosts[i]) {
			continue // neither probed nor taken as our source
		}
		cands = append(cands, hosts[i])
	}
	return cands
}

// pickFreeIP probes a handful of high host addresses in a subnet with RFC 5227
// ARP probes (sender IP 0.0.0.0) and returns the first that draws no reply,
// meaning it is safe to adopt as our synthetic source IP, and records it in
// store as the subnet's. Common gateway suffixes (.1/.254) are skipped. Returns
// nil if every candidate is in use or ctx is done before the probes have had
// their time to be answered.
func pickFreeIP(ctx context.Context, sock *netutil.RawSocket, iface *net.Interface, mac net.HardwareAddr, subnet *net.IPNet, store *SubnetIdentityStore, result *ARPResult, timeout time.Duration) net.IP {
	cands := sourceCandidates(subnet)
	if len(cands) == 0 {
		return nil
	}

	probe := func(c net.IP) { sendARPRequest(sock, iface, net.IPv4zero, mac, c) } // sender 0.0.0.0 = ARP probe
	if !sendEach(ctx, cands, probe) || !sleepContext(ctx, timeout) {
		return nil
	}

	result.Mu.Lock()
	defer result.Mu.Unlock()
	for _, c := range cands {
		if _, taken := result.Entries[c.String()]; !taken && store.claimSrcIP(subnet.String(), c) {
			return c
		}
	}
	return nil
}
