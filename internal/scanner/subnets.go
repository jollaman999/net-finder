package scanner

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/netutil"
	"net-finder/internal/protocol"
)

// The subnets to scan are those of the interface's addresses, those the
// routing table names, and those a device sent ARP or NDP from. They change
// while the scanner runs: WatchInterface follows the host's configuration,
// the ARP and NDP watches add what they hear, and matchSubnets takes out the
// subnets nothing speaks for any more.

// origin is where a subnet comes from, a set of the values below. It stays in
// the scan for as long as one of them is left.
type origin uint8

const (
	fromUser  origin = 1 << iota // -s, or given to NewScanner: never taken out
	fromAddr                     // an address of the interface is in it
	fromRoute                    // the routing table sends it past the interface
	fromStart                    // heard in ARP before the first scan
	fromWatch                    // heard by the ARP or NDP watch

	fromHost  = fromAddr | fromRoute
	fromHeard = fromStart | fromWatch
)

// subnetInfo is what is known about one subnet of the scan.
type subnetInfo struct {
	from origin
	// gone is when the host's configuration was first seen without it, zero
	// while the configuration names it or never did.
	gone time.Time
	// heard is when a sender in it was last heard. Kept for heard ones only.
	heard time.Time
	// swept is when a sweep of it last ended, zero since a new scan began.
	// answered reports whether that found a host other than senders, the
	// first few addresses it was heard from.
	swept    time.Time
	answered bool
	senders  []string
}

// maxSubnetSenders bounds subnetInfo.senders.
const maxSubnetSenders = 8

// leftSubnet is a subnet taken out of the scan.
type leftSubnet struct {
	net *net.IPNet
	at  time.Time
	// wasHeard says it was in the scan only for having been heard; swept and
	// answered are its subnetInfo's.
	wasHeard bool
	swept    time.Time
	answered bool
}

// maxLeftSubnets bounds the subnets of each IP version remembered as left.
const maxLeftSubnets = 256

// subnetFamily is what is kept for the subnets of one IP version beside
// their list, under the mutex of that list (subnetsMu or subnetsV6Mu).
type subnetFamily struct {
	// info is by the subnet's text form. One without an entry was given to
	// NewScanner with nothing said about it, and is taken as fromUser.
	info map[string]*subnetInfo
	left []leftSubnet // oldest first
	// taken is the generation whose scan phase has taken its copy of the
	// list: what is added after that needs a sweep of its own.
	taken uint64
	// The ARP or NDP watch has listened from watchSince to watchLast, for
	// generation watchGen.
	watchGen              uint64
	watchSince, watchLast time.Time
}

// subnetTimes are the times the subnets are followed by; tests shorten them.
type subnetTimes struct {
	settle    time.Duration // no change for this long before one is taken up
	settleMax time.Duration // the longest that is waited for
	poll      time.Duration // between two readings with no change told
	grace     time.Duration // a subnet the configuration lost is kept
	quiet     time.Duration // a heard subnet with no sender and no host is kept
	resweep   time.Duration // a subnet found empty is not swept again
	// echo is how long the senders of a subnet the configuration lost are not
	// taken for new ones: hosts there still answer what was sent before.
	echo time.Duration
}

var defaultSubnetTimes = subnetTimes{
	settle:    5 * time.Second,
	settleMax: 30 * time.Second,
	poll:      time.Minute,
	grace:     time.Minute,
	quiet:     5 * time.Minute,
	resweep:   time.Hour,
	echo:      time.Minute,
}

// Subnets are the subnets to scan as found before the start (FindSubnets).
type Subnets struct {
	V4, V6 []*net.IPNet
	given  bool // by the user: neither followed nor learned
	info4  map[string]*subnetInfo
	info6  map[string]*subnetInfo
	own    []net.IP
}

// FindSubnets finds the subnets to scan on iface: those of given (-s) when it
// is not empty, else those of the interface's addresses and of the routing
// table, and those heard in ARP for listen. v4 and v6 say which IP versions
// to find.
func FindSubnets(iface *net.Interface, v4, v6 bool, given string, listen time.Duration) Subnets {
	var found Subnets
	link, err := netutil.ReadLink(iface.Name)
	found.own = ownIPs(link)
	if given != "" {
		found.given = true
		if v4 {
			found.V4 = netutil.ParseSubnets(given, iface)
		}
		if v6 {
			found.V6 = netutil.ParseSubnetsV6(given, iface)
		}
		return found
	}
	if err != nil {
		logx.Warnf("Failed to read the addresses of %s: %v", iface.Name, err)
		return found
	}
	if v4 {
		addrs := link.SubnetsV4()
		netutil.WarnTooWide(addrs)
		heard, err := protocol.DiscoverSubnets(iface, addrs, listen)
		if err != nil {
			heard = nil
		}
		found.V4, found.info4 = startSubnets(addrs, heard, link.Routed, time.Now())
	}
	if v6 {
		found.V6, found.info6 = startSubnets(link.SubnetsV6(), nil, nil, time.Now())
	}
	return found
}

// startSubnets puts the subnets found before the start together, in the order
// they are scanned.
func startSubnets(addrs, heard, routed []*net.IPNet, now time.Time) ([]*net.IPNet, map[string]*subnetInfo) {
	var list []*net.IPNet
	info := make(map[string]*subnetInfo)
	add := func(sn *net.IPNet, from origin) {
		if info[sn.String()] == nil {
			list = append(list, sn)
			info[sn.String()] = &subnetInfo{}
		}
		info[sn.String()].from |= from
	}
	for _, sn := range addrs {
		add(sn, fromAddr)
	}
	for _, sn := range heard {
		// A /24 inside the interface's own wider subnet is scanned with it.
		if !coveredBy(sn, list) {
			add(sn, fromStart)
			info[sn.String()].heard = now
		}
	}
	// Subnets behind a router send no ARP onto this link, so neither of the
	// above finds them; the routing table names them.
	var names []string
	for _, sn := range hostRoutes(routed, list) {
		add(sn, fromRoute)
		names = append(names, sn.String())
	}
	if len(names) > 0 {
		logx.Infof("Routed subnets from the routing table: %s", strings.Join(names, ", "))
	}
	return list, info
}

// hostRoutes returns the subnets of routed that are scanned as such: those
// that are no part of a wider one, in known or before them in routed.
func hostRoutes(routed, known []*net.IPNet) []*net.IPNet {
	var out []*net.IPNet
	for _, sn := range routed {
		inside := func(o *net.IPNet) bool { return coveredBy(sn, []*net.IPNet{o}) && !sameNet(o, sn) }
		if !slices.ContainsFunc(known, inside) && !coveredBy(sn, out) {
			out = append(out, sn)
		}
	}
	return out
}

func sameNet(a, b *net.IPNet) bool { return a.String() == b.String() }

// coveredBy reports whether sn lies inside one of subnets.
func coveredBy(sn *net.IPNet, subnets []*net.IPNet) bool {
	ones, bits := sn.Mask.Size()
	for _, o := range subnets {
		if oo, ob := o.Mask.Size(); ob == bits && oo <= ones && o.Contains(sn.IP) {
			return true
		}
	}
	return false
}

// ownIPs are the addresses of the interface.
func ownIPs(link netutil.LinkState) []net.IP {
	out := make([]net.IP, len(link.Addrs))
	for i, a := range link.Addrs {
		out[i] = a.IP
	}
	return out
}

// SetSubnets tells the scanner where the subnets given to NewScanner come
// from. Those the user gave stay as they are and no other is learned; else
// they are followed from now on. It is called before Start.
func (s *Scanner) SetSubnets(found Subnets) {
	s.subnetsMu.Lock()
	s.family4.info = found.info4
	s.subnetsMu.Unlock()
	s.subnetsV6Mu.Lock()
	s.family6.info = found.info6
	s.subnetsV6Mu.Unlock()
	s.ownAddrs.Store(&found.own)
	s.readMachineMACs()
	s.follow = true
	s.use4, s.use6 = s.mode() != models.IPModeIPv6, s.mode() != models.IPModeIPv4
	if found.given {
		s.onlyGiven = true
		return
	}
	s.follow4 = s.mode() != models.IPModeIPv6
	s.follow6 = s.mode() != models.IPModeIPv4
}

// family returns the mutex, the list and the rest kept for the subnets of an
// IP version.
func (s *Scanner) family(version int) (*sync.RWMutex, *[]*net.IPNet, *subnetFamily) {
	if version == 4 {
		return &s.subnetsMu, &s.subnets, &s.family4
	}
	return &s.subnetsV6Mu, &s.subnetsV6, &s.family6
}

// infoOf returns the entry of sn, or nil for one that is fromUser. The caller
// holds the family's mutex.
func (f *subnetFamily) infoOf(sn *net.IPNet) *subnetInfo {
	if f.info == nil {
		return nil
	}
	return f.info[sn.String()]
}

// learned returns how many subnets the watch has added that are still there.
// The caller holds the family's mutex.
func (f *subnetFamily) learned() int {
	n := 0
	for _, in := range f.info {
		if in.from&fromWatch != 0 {
			n++
		}
	}
	return n
}

// learnedOnly returns those of the listed subnets that are there only for
// having been heard, the ones heard before the start first.
func (s *Scanner) learnedOnly(version int) []*net.IPNet {
	mu, list, f := s.family(version)
	mu.RLock()
	defer mu.RUnlock()
	var start, watch []*net.IPNet
	for _, sn := range *list {
		in := f.infoOf(sn)
		if in == nil || in.from&^fromHeard != 0 {
			continue
		}
		if in.from&fromStart != 0 {
			start = append(start, sn)
		} else {
			watch = append(watch, sn)
		}
	}
	return append(start, watch...)
}

// senderAddrs are the interface's addresses, by which a sender in no known
// subnet is judged (protocol.TakesSender).
func (s *Scanner) senderAddrs() []net.IP {
	me := s.me()
	if p := s.ownAddrs.Load(); p != nil {
		return *p
	}
	return []net.IP{me.ip}
}

// newSubnet returns the subnet to learn for a sender at ip in no known one,
// of prefixLen bits unless it is in one that was learned before. It returns
// nil when the sender is only an echo of what the scan sent there itself.
func (s *Scanner) newSubnet(version int, ip net.IP, prefixLen int) *net.IPNet {
	mu, _, f := s.family(version)
	mu.RLock()
	defer mu.RUnlock()
	now := time.Now()
	for i := len(f.left) - 1; i >= 0; i-- {
		l := f.left[i]
		if !l.net.Contains(ip) {
			continue
		}
		if l.wasHeard {
			return l.net
		}
		if now.Sub(l.at) < s.times.echo {
			return nil
		}
	}
	bits := 128
	if version == 4 {
		ip, bits = ip.To4(), 32
	}
	mask := net.CIDRMask(prefixLen, bits)
	return &net.IPNet{IP: ip.Mask(mask), Mask: mask}
}

// learnSubnets puts the subnets the watch of generation gen has learned on
// the list, and returns those to sweep: all but the ones found empty a short
// while ago. It reports false when a new scan has replaced that generation.
// senders holds an address each was heard from.
func (s *Scanner) learnSubnets(gen uint64, version int, subnets []*net.IPNet, senders []string) (sweep []*net.IPNet, ok bool) {
	ok = s.writeResult(gen, func() {
		mu, list, f := s.family(version)
		mu.Lock()
		now := time.Now()
		if f.info == nil {
			f.info = make(map[string]*subnetInfo)
		}
		for i, sn := range subnets {
			in := &subnetInfo{from: fromWatch, heard: now, senders: senders[i : i+1]}
			if k := slices.IndexFunc(f.left, func(l leftSubnet) bool { return sameNet(l.net, sn) }); k >= 0 {
				if l := f.left[k]; !l.answered && !l.swept.IsZero() && now.Sub(l.swept) < s.times.resweep {
					in.swept = l.swept
				}
				f.left = slices.Delete(f.left, k, k+1)
			}
			if in.swept.IsZero() {
				sweep = append(sweep, sn)
			}
			*list = append(*list, sn)
			f.info[sn.String()] = in
		}
		mu.Unlock()
		s.updateLeftScan()
	})
	return sweep, ok
}

// heardIn records that senders at ips were heard just now.
func (s *Scanner) heardIn(version int, ips []string) {
	mu, list, f := s.family(version)
	mu.Lock()
	defer mu.Unlock()
	heard := make(map[netip.Prefix]*subnetInfo)
	set := newNetSet(nil)
	for _, sn := range *list {
		if in := f.infoOf(sn); in != nil && in.from&fromHeard != 0 {
			if p, ok := set.add(sn); ok {
				heard[p] = in
			}
		}
	}
	if len(heard) == 0 {
		return
	}
	now := time.Now()
	for _, ip := range ips {
		set.each(ip, func(p netip.Prefix) {
			in := heard[p]
			in.heard = now
			if len(in.senders) < maxSubnetSenders && !slices.Contains(in.senders, ip) {
				in.senders = append(slices.Clone(in.senders), ip)
			}
		})
	}
}

// answeredIn records the addresses a sweep had an answer from.
func (s *Scanner) answeredIn(version int, ips []string) {
	mu, list, f := s.family(version)
	mu.Lock()
	defer mu.Unlock()
	if len(f.info) == 0 {
		return
	}
	infos := make(map[netip.Prefix]*subnetInfo)
	set := newNetSet(nil)
	for _, sn := range *list {
		if in := f.infoOf(sn); in != nil {
			if p, ok := set.add(sn); ok {
				infos[p] = in
			}
		}
	}
	for _, ip := range ips {
		set.each(ip, func(p netip.Prefix) {
			if in := infos[p]; !slices.Contains(in.senders, ip) {
				in.answered = true
			}
		})
	}
}

// sweptNow records that a sweep of subnets has gone through.
func (s *Scanner) sweptNow(version int, subnets []*net.IPNet) {
	mu, _, f := s.family(version)
	mu.Lock()
	defer mu.Unlock()
	for _, sn := range subnets {
		if in := f.infoOf(sn); in != nil {
			in.swept = time.Now()
		}
	}
}

// unswept forgets the sweeps of the scan before, whose hosts a new scan has
// just taken off the list.
func (s *Scanner) unswept() {
	for _, v := range []int{4, 6} {
		mu, _, f := s.family(v)
		mu.Lock()
		for _, in := range f.info {
			in.swept, in.answered = time.Time{}, false
		}
		mu.Unlock()
	}
}

// takeSubnets is a copy of the list for the scan phase of generation gen to
// sweep. A subnet added from here on is swept on its own.
func (s *Scanner) takeSubnets(version int, gen uint64) []*net.IPNet {
	mu, list, f := s.family(version)
	mu.Lock()
	defer mu.Unlock()
	f.taken = gen
	return slices.Clone(*list)
}

// watched records that the ARP or NDP watch of generation gen has listened
// since begin.
func (s *Scanner) watched(version int, gen uint64, begin time.Time) {
	mu, _, f := s.family(version)
	mu.Lock()
	defer mu.Unlock()
	if f.watchGen != gen || begin.Sub(f.watchLast) > watchGap {
		f.watchGen, f.watchSince = gen, begin
	}
	f.watchLast = time.Now()
}

// watchGap is the longest between two watch windows that counts as listening
// all along.
const watchGap = 30 * time.Second

// quietNow reports whether the heard subnet of in has had no sender for long
// enough. In the background only the time the watch has listened counts; when
// the user starts a scan (atOnce) the last sender alone does. One that was
// not swept yet may have hosts nobody asked. The caller holds the family's
// mutex.
func (f *subnetFamily) quietNow(in *subnetInfo, now time.Time, quiet time.Duration, atOnce bool) bool {
	if in.swept.IsZero() || now.Sub(in.heard) < quiet {
		return false
	}
	return atOnce || (!f.watchSince.IsZero() && now.Sub(f.watchSince) >= quiet && now.Sub(f.watchLast) < watchGap)
}

// linkSubnets returns the subnets of IP version version that the host's
// configuration names now, with where each comes from, known being those on
// the list for having been heard.
func linkSubnets(version int, link netutil.LinkState, known []*net.IPNet) ([]*net.IPNet, map[string]origin) {
	from := make(map[string]origin)
	if version == 6 {
		list := link.SubnetsV6()
		for _, sn := range list {
			from[sn.String()] = fromAddr
		}
		return list, from
	}
	list := link.SubnetsV4()
	for _, sn := range list {
		from[sn.String()] = fromAddr
	}
	if len(list) == 0 {
		return nil, from
	}
	for _, sn := range hostRoutes(link.Routed, slices.Concat(list, known)) {
		if from[sn.String()] == 0 {
			list = append(list, sn)
		}
		from[sn.String()] |= fromRoute
	}
	return list, from
}

// subnetChange is what matchSubnets did to the list of one IP version.
type subnetChange struct {
	added []*net.IPNet
	lost  []*net.IPNet // by the host's configuration
	quiet []*net.IPNet // heard ones gone quiet
	// merged are heard ones that a subnet of the interface now holds.
	merged []*net.IPNet
	sweep  bool // the added ones need a sweep of their own
}

func (c subnetChange) gone() []*net.IPNet { return slices.Concat(c.lost, c.quiet, c.merged) }

// matchSubnets brings the subnets to scan in line with link, the host's
// configuration as just read, and takes out the heard ones that have gone
// quiet. A subnet the configuration lost is kept for times.grace, or not at
// all when atOnce is set, as when the user starts a scan. The hosts,
// conflicts and alerts in the subnets taken out go with them, without a mail.
// It returns when it is to be called again at the latest. unsettled says the
// scan has no address to send from for now: then none is added yet, as it
// could not be swept.
func (s *Scanner) matchSubnets(link netutil.LinkState, atOnce, unsettled bool) (again time.Duration) {
	me := s.me()
	gen, bg := s.liveScan()
	now := time.Now()
	again = s.times.poll
	own := ownIPs(link)
	s.ownAddrs.Store(&own)

	var changes [2]subnetChange
	s.state.Mu.Lock()
	for i, version := range []int{4, 6} {
		if version == 4 && !s.follow4 || version == 6 && !s.follow6 {
			continue
		}
		var left time.Duration
		changes[i], left = s.matchFamilyLocked(version, link, now, atOnce, unsettled, gen)
		if left > 0 {
			again = min(again, left)
		}
	}
	gone := slices.Concat(changes[0].gone(), changes[1].gone())
	if len(gone) > 0 || len(changes[0].added)+len(changes[1].added) > 0 {
		s.updateLeftScan()
		s.leaveSubnetsLocked(gone)
	}
	if bg != nil {
		s.listSelfLocked()
	}
	s.state.Mu.Unlock()

	for i, c := range changes {
		if len(c.added) > 0 {
			netutil.WarnTooWide(c.added)
			logx.Infof("Subnets added to the scan, now on %s or in the routing table: %s", me.iface.Name, netNames(c.added))
		}
		if len(c.lost) > 0 {
			logx.Infof("Subnets taken out of the scan, no longer on %s or in the routing table: %s", me.iface.Name, netNames(c.lost))
		}
		if len(c.quiet) > 0 {
			logx.Infof("Subnets taken out of the scan, no host and no sender heard: %s", netNames(c.quiet))
		}
		if len(c.merged) > 0 {
			logx.Infof("Subnets scanned from now on as part of a wider one of %s: %s", me.iface.Name, netNames(c.merged))
		}
		if !c.sweep || len(c.added) == 0 || atOnce || bg == nil {
			continue
		}
		if i == 0 && s.mode() != models.IPModeIPv6 {
			s.sweepLater(gen, bg, 4, c.added)
		} else if i == 1 && s.mode() != models.IPModeIPv4 {
			s.sweepLater(gen, bg, 6, c.added)
		}
	}
	return again
}

// sweepLater sweeps subnets just added on a goroutine of its own.
func (s *Scanner) sweepLater(gen uint64, bg <-chan struct{}, version int, subnets []*net.IPNet) {
	if len(subnets) == 0 {
		return
	}
	s.sweepJobs.Add(1)
	go func() {
		defer s.sweepJobs.Done()
		if version == 4 {
			s.sweepSubnets(gen, bg, subnets)
		} else {
			s.sweepV6(gen, bg)
		}
	}()
}

// maxNamed bounds the subnets one log line names.
const maxNamed = 10

func netNames(nets []*net.IPNet) string {
	var names []string
	for _, sn := range nets[:min(len(nets), maxNamed)] {
		names = append(names, sn.String())
	}
	if len(nets) > maxNamed {
		names = append(names, "...")
	}
	return strings.Join(names, ", ")
}

// liveScan returns the generation live now and the channel that ends it, nil
// while none is live.
func (s *Scanner) liveScan() (uint64, <-chan struct{}) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if !s.active {
		return s.gen, nil
	}
	return s.gen, s.bgStopCh
}

// matchFamilyLocked is matchSubnets for the list of one IP version. wait is
// how long until a subnet kept for now is to go, or 0. The caller holds
// state.Mu.
func (s *Scanner) matchFamilyLocked(version int, link netutil.LinkState, now time.Time, atOnce, unsettled bool, gen uint64) (c subnetChange, wait time.Duration) {
	mu, list, f := s.family(version)
	mu.Lock()
	defer mu.Unlock()
	if f.info == nil {
		f.info = make(map[string]*subnetInfo)
	}
	var heard []*net.IPNet
	for _, sn := range *list {
		if in := f.infoOf(sn); in != nil && in.from&^fromHeard == 0 {
			heard = append(heard, sn)
		}
	}
	named, from := linkSubnets(version, link, heard)
	var addrs []*net.IPNet
	for _, sn := range named {
		if from[sn.String()]&fromAddr != 0 {
			addrs = append(addrs, sn)
		}
	}

	var lost, silent []*net.IPNet
	for _, sn := range *list {
		in := f.infoOf(sn)
		if in == nil || in.from&fromUser != 0 {
			continue
		}
		if o := from[sn.String()]; o != 0 {
			in.from, in.gone = in.from&^fromHost|o, time.Time{}
		} else if in.from&fromHost != 0 {
			if in.gone.IsZero() {
				in.gone = now
			}
			if left := s.times.grace - now.Sub(in.gone); left > 0 && !atOnce {
				if wait == 0 || left < wait {
					wait = left
				}
				continue
			}
			in.from &^= fromHost
			if in.from == 0 {
				lost = append(lost, sn)
				continue
			}
		}
		switch {
		case in.from&fromHeard == 0:
		case in.from&fromHost == 0 && coveredBy(sn, addrs):
			c.merged = append(c.merged, sn)
		case !f.quietNow(in, now, s.times.quiet, atOnce):
		case in.from&fromHost != 0:
			in.from &^= fromHeard
		default:
			silent = append(silent, sn)
		}
	}
	if len(silent) > 0 {
		set := newNetSet(silent)
		used := make(map[string]bool)
		for _, h := range s.state.Hosts {
			if h.IPVersion == version {
				set.each(h.IP, func(p netip.Prefix) { used[p.String()] = true })
			}
		}
		c.quiet = slices.DeleteFunc(silent, func(sn *net.IPNet) bool { return used[prefixOf(sn).String()] })
	}
	c.lost = lost

	gone := c.gone()
	for _, sn := range gone {
		in := f.info[sn.String()]
		delete(f.info, sn.String())
		f.left = append(f.left, leftSubnet{net: sn, at: now, wasHeard: slices.Contains(c.quiet, sn), swept: in.swept, answered: in.answered})
		s.subnetIDs.Forget(sn.String())
	}
	if over := len(f.left) - maxLeftSubnets; over > 0 {
		f.left = slices.Delete(f.left, 0, over)
	}
	kept := make([]*net.IPNet, 0, len(*list))
	for _, sn := range *list {
		if !slices.Contains(gone, sn) {
			kept = append(kept, sn)
		}
	}
	for _, sn := range named {
		if unsettled {
			break
		}
		if slices.ContainsFunc(kept, func(o *net.IPNet) bool { return sameNet(o, sn) }) {
			continue
		}
		f.info[sn.String()] = &subnetInfo{from: from[sn.String()]}
		f.left = slices.DeleteFunc(f.left, func(l leftSubnet) bool { return sameNet(l.net, sn) })
		kept = append(kept, sn)
		c.added = append(c.added, sn)
	}
	*list = kept
	c.sweep = f.taken == gen
	return c, wait
}

// leaveSubnetsLocked drops what was found in the subnets gone, which are off
// the list by now: every host in no other subnet, with its name, ports and
// place in the service scan, its conflict and its alerts. A host an SSH
// target sees stays, as one only the targets see, and leaves by their rules.
// Nothing is mailed. The subnet of the entries that stay is worked out anew.
// The caller holds state.Mu.
func (s *Scanner) leaveSubnetsLocked(gone []*net.IPNet) {
	s.ssh.init()
	set := newNetSet(gone)
	names := make(map[string]bool, len(gone))
	for _, sn := range gone {
		names[sn.String()] = true
	}
	leaves := func(ip string) bool {
		addr := net.ParseIP(ip)
		return addr != nil && set.has(ip) && s.findSubnet(addr) == ""
	}
	label := func(ip, now string) string {
		addr := net.ParseIP(ip)
		if addr == nil || (now != "" && !names[now]) {
			return now
		}
		return s.findSubnet(addr)
	}

	var removed []string
	stay := make(map[string]*models.HostEntry)
	hosts := make([]models.HostEntry, 0, len(s.state.Hosts))
	for _, h := range s.state.Hosts {
		out := leaves(h.IP)
		if out && len(h.Sources) == 0 {
			removed = append(removed, h.IP)
			continue
		}
		h.Subnet = label(h.IP, h.Subnet)
		hosts = append(hosts, h)
		if out {
			s.ssh.only[h.IP] = true
			stay[h.IP] = &hosts[len(hosts)-1]
		}
	}
	s.state.Hosts = hosts

	now := s.sshClock()
	var conflicts []models.ConflictEntry
	for _, c := range s.state.Conflicts {
		if leaves(c.IP) {
			// What the scan heard there no longer counts; what the targets
			// see may be a conflict on its own.
			delete(s.ssh.scanAt, c.IP)
			macs, _ := s.seenMACsLocked(c.IP, stay[c.IP], now, sshAge)
			if macDevices(macs) < 2 {
				delete(s.ssh.opened, c.IP)
				continue
			}
			s.ssh.opened[c.IP] = true
		}
		c.Subnet = label(c.IP, c.Subnet)
		conflicts = append(conflicts, c)
	}
	s.state.Conflicts = conflicts

	var arp []models.ARPSpoofAlert
	for _, a := range s.state.ARPAlerts {
		if leaves(a.IP) || (a.IP == protocol.OverflowIP && names[a.Subnet]) {
			continue
		}
		if a.IP != protocol.OverflowIP {
			a.Subnet = label(a.IP, a.Subnet)
		}
		arp = append(arp, a)
	}
	s.state.ARPAlerts = arp
	s.state.NDPAlerts = slices.DeleteFunc(slices.Clone(s.state.NDPAlerts), func(a models.NDPSpoofAlert) bool { return leaves(a.IP) })

	if len(removed) == 0 {
		return
	}
	s.hostMissMu.Lock()
	for _, ip := range removed {
		delete(s.hostMissCount, ip)
	}
	s.hostMissMu.Unlock()
	for _, ip := range removed {
		delete(s.ssh.only, ip)
		delete(s.ssh.macs, ip)
		delete(s.ssh.opened, ip)
		delete(s.ssh.scanAt, ip)
	}
	s.forgetHosts(removed)
	s.noteScanMu.Lock()
	s.noteQueue = slices.DeleteFunc(s.noteQueue, func(h models.HostEntry) bool { return leaves(h.IP) && len(h.Sources) == 0 })
	s.noteScanMu.Unlock()
	s.sameHost.mu.Lock()
	for _, ip := range removed {
		delete(s.sameHost.found, ip)
	}
	s.sameHost.mu.Unlock()
}

// scanLimits are the subnets the scan has left and those it covers.
type scanLimits struct{ left, scanned netSet }

// updateLeftScan has what is still under way send nothing more to the
// subnets left. The caller holds state.Mu, and neither subnet mutex.
func (s *Scanner) updateLeftScan() {
	var left, scanned []*net.IPNet
	for _, v := range []int{4, 6} {
		mu, list, f := s.family(v)
		mu.RLock()
		scanned = append(scanned, *list...)
		for _, l := range f.left {
			left = append(left, l.net)
		}
		mu.RUnlock()
	}
	if len(left) == 0 {
		s.limits.Store(nil)
		return
	}
	s.limits.Store(&scanLimits{left: newNetSet(left), scanned: newNetSet(scanned)})
	for target := range s.ssh.seen {
		for ip := range s.ssh.seen[target] {
			s.sshHeld.Store(ip, true)
		}
	}
	netutil.SetLeftScan(func(ip net.IP) bool { return s.leftScan(ip.String()) })
}

// leftScan reports whether ip is only in subnets the scan has left, and no
// SSH target has seen it.
func (s *Scanner) leftScan(ip string) bool {
	l := s.limits.Load()
	if l == nil || !l.left.has(ip) || l.scanned.has(ip) {
		return false
	}
	_, held := s.sshHeld.Load(ip)
	return !held
}

// matchLink reads the host's configuration and matches what the scan sends
// from, and the subnets, with it. When the former changed, a scan that is on
// begins anew. forScan says the user is starting one: then nothing is waited
// for, and the caller starts it.
func (s *Scanner) matchLink(forScan bool) (again time.Duration) {
	// One at a time, so that an older reading is not applied after a newer
	// one. Nothing else is locked while the kernel is asked.
	s.linkMu.Lock()
	defer s.linkMu.Unlock()
	link, err := s.readLink(s.me().iface.Name)
	if err != nil || !link.Up {
		netutil.HoldSends(true)
		s.linkDown(err)
		return s.times.poll
	}
	s.linkUp()
	anew, wait := s.matchIdentity(link, forScan)
	again = s.matchSubnets(link, forScan || anew, wait > 0)
	if wait > 0 {
		netutil.HoldSends(true)
		return min(again, wait)
	}
	if !forScan {
		if anew {
			s.scanAnew()
		}
		// Only now, with the jobs of the scan before told to stop.
		netutil.HoldSends(false)
	}
	return again
}

// keepSubnets has the subnets that are to go wait their full time again.
func (s *Scanner) keepSubnets() {
	for _, v := range []int{4, 6} {
		mu, _, f := s.family(v)
		mu.Lock()
		for _, in := range f.info {
			in.gone = time.Time{}
		}
		mu.Unlock()
	}
}

// matchForScan matches the subnets for a scan the user starts: what is there
// no more goes at once. The scan sweeps what is new. done is to be called once
// the scan has begun.
func (s *Scanner) matchForScan() (done func()) {
	if !s.follow {
		return func() {}
	}
	s.matchLink(true)
	return s.peekLink
}

// ipsOf lists the addresses of hosts.
func ipsOf(hosts []models.HostEntry) []string {
	out := make([]string, len(hosts))
	for i, h := range hosts {
		out[i] = h.IP
	}
	return out
}

// WatchInterface keeps what the scan sends from and the subnets to scan in
// line with the interface, its addresses and the routing table until ctx is
// done: soon after the kernel
// tells of a change, and every minute in case it was not heard. It goes on
// whether a scan runs or not; with none running it sends nothing.
func (s *Scanner) WatchInterface(ctx context.Context) {
	if !s.follow {
		return
	}
	changed := make(chan struct{}, 1)
	go s.watchLinkLoop(ctx, func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	timer := time.NewTimer(s.times.poll)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-changed:
			if !settled(ctx, changed, s.times.settle, s.times.settleMax, s.peekLink) {
				return
			}
		}
		timer.Reset(s.matchLink(false))
	}
}

// peekEvery bounds how often a burst of changes is looked at.
const peekEvery = 100 * time.Millisecond

// settled waits until nothing has changed for quiet, but no longer than most,
// and calls peek at once and as changes come in. It reports false when ctx was
// done first.
func settled(ctx context.Context, changed <-chan struct{}, quiet, most time.Duration, peek func()) bool {
	end := time.NewTimer(most)
	defer end.Stop()
	for {
		peek()
		select {
		case <-ctx.Done():
			return false
		case <-time.After(min(peekEvery, quiet/2)):
		}
		t := time.NewTimer(quiet)
		select {
		case <-ctx.Done():
			t.Stop()
			return false
		case <-end.C:
			t.Stop()
			return true
		case <-t.C:
			return true
		case <-changed:
			t.Stop()
		}
	}
}

// watchLinkLoop listens to the kernel's notices until ctx is done. Without
// them the reading every minute goes on alone.
func (s *Scanner) watchLinkLoop(ctx context.Context, changed func()) {
	me := s.me()
	var backoff retryBackoff
	for ctx.Err() == nil {
		err := s.watchLink(ctx, me.iface.Name, changed)
		if err == nil {
			return
		}
		if !backoff.fail(ctx.Done(), "Interface change notices", err) {
			return
		}
	}
}

// netSet finds the subnets an address is in.
type netSet struct {
	nets map[netip.Prefix]bool
	bits []int // the prefix lengths in nets
}

func newNetSet(nets []*net.IPNet) netSet {
	s := netSet{nets: make(map[netip.Prefix]bool)}
	for _, n := range nets {
		s.add(n)
	}
	return s
}

// prefixOf is n as a netip.Prefix, the zero one when it has none.
func prefixOf(n *net.IPNet) netip.Prefix {
	addr, ok := netip.AddrFromSlice(n.IP)
	ones, _ := n.Mask.Size()
	p, err := addr.Unmap().Prefix(ones)
	if !ok || err != nil {
		return netip.Prefix{}
	}
	return p
}

func (s *netSet) add(n *net.IPNet) (netip.Prefix, bool) {
	p := prefixOf(n)
	if !p.IsValid() {
		return p, false
	}
	s.nets[p] = true
	if !slices.Contains(s.bits, p.Bits()) {
		s.bits = append(s.bits, p.Bits())
	}
	return p, true
}

// each calls fn with every subnet ip is in.
func (s netSet) each(ip string, fn func(netip.Prefix)) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	addr = addr.Unmap().WithZone("")
	for _, b := range s.bits {
		if p, err := addr.Prefix(b); err == nil && s.nets[p] {
			fn(p)
		}
	}
}

func (s netSet) has(ip string) bool {
	found := false
	s.each(ip, func(netip.Prefix) { found = true })
	return found
}
