package scanner

import (
	"cmp"
	"net"
	"net/netip"
	"slices"

	"net-finder/internal/models"
)

// Any device on the link can make up hosts by the thousand: it only has to
// answer ARP for every address of the subnets it made the scanner learn. The
// service scan leaves none of them out, but takes the hosts of the subnets
// set to be scanned first.

// SetHeardSubnets names those of the subnets given to NewScanner that are
// there only because a device in them sent ARP. It is called before Start.
func (s *Scanner) SetHeardSubnets(subnets []*net.IPNet) {
	s.subnetsMu.Lock()
	defer s.subnetsMu.Unlock()
	s.heardAtStart = slices.Clone(subnets)
}

// notLearned is the group of the hosts outside every learned subnet.
const notLearned = -1

// noteOrder is the order the service scan takes hosts in, by the subnets
// known when it was made.
type noteOrder struct {
	groups map[netip.Prefix]int // a learned subnet's number, or notLearned
	bits   []int                // the prefix lengths in groups
}

// noteOrder returns the order for the subnets known now.
func (s *Scanner) noteOrder() noteOrder {
	s.subnetsMu.RLock()
	v4 := slices.Clone(s.subnets)
	// ingestObserved puts the subnets it learns at the end.
	learned := slices.Concat(s.heardAtStart, v4[len(v4)-s.learnedV4:])
	s.subnetsMu.RUnlock()
	s.subnetsV6Mu.RLock()
	v6 := slices.Clone(s.subnetsV6)
	learned = append(learned, v6[len(v6)-s.learnedV6:]...)
	s.subnetsV6Mu.RUnlock()

	o := noteOrder{groups: make(map[netip.Prefix]int)}
	add := func(n *net.IPNet, group int) {
		addr, ok := netip.AddrFromSlice(n.IP)
		ones, _ := n.Mask.Size()
		p, err := addr.Unmap().Prefix(ones)
		if !ok || err != nil {
			return
		}
		if _, known := o.groups[p]; known {
			return
		}
		o.groups[p] = group
		if !slices.Contains(o.bits, ones) {
			o.bits = append(o.bits, ones)
		}
	}
	// The first one added counts. A subnet the routing table names is one to
	// scan whoever sent ARP from it.
	if s.iface != nil {
		for _, n := range s.routes(s.iface.Name) {
			add(n, notLearned)
		}
	}
	for i, n := range learned {
		add(n, i)
	}
	for _, n := range slices.Concat(v4, v6) {
		add(n, notLearned)
	}
	return o
}

// group returns the number of the learned subnet ip is in, or notLearned
// when it is in none or also in a subnet that was not learned.
func (o noteOrder) group(ip string) int {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return notLearned
	}
	addr = addr.Unmap().WithZone("")
	group := notLearned
	for _, b := range o.bits {
		p, err := addr.Prefix(b)
		if err != nil {
			continue
		}
		if g, ok := o.groups[p]; ok {
			if g == notLearned {
				return notLearned
			}
			group = g
		}
	}
	return group
}

// arrange returns ips in the order to scan them, and how many of them, from
// the front, are outside the learned subnets. The hosts outside come first,
// and on either side those with a port in open before the others. The
// learned subnets take turns, a host each, so that a real one does not wait
// for every made-up one. Otherwise the order of ips is kept.
func (o noteOrder) arrange(ips []string, open map[string][]int) (ordered []string, first int) {
	type place struct {
		ip          string
		class, turn int
	}
	type line struct{ class, group int }
	turns := make(map[line]int)
	places := make([]place, len(ips))
	for i, ip := range ips {
		p := place{ip: ip}
		if len(open[ip]) == 0 {
			p.class = 1
		}
		if g := o.group(ip); g == notLearned {
			first++
		} else {
			p.class += 2
			p.turn = turns[line{p.class, g}]
			turns[line{p.class, g}]++
		}
		places[i] = p
	}
	slices.SortStableFunc(places, func(a, b place) int {
		return cmp.Or(cmp.Compare(a.class, b.class), cmp.Compare(a.turn, b.turn))
	})
	ordered = make([]string, len(places))
	for i, p := range places {
		ordered[i] = p.ip
	}
	return ordered, first
}

// scanQueuedFirst service-scans the queued hosts that are outside the learned
// subnets, for a note scan pass that is between two batches: they would wait
// hours for the end of a pass over thousands of made-up hosts. It takes one
// batch of them at most, so that the pass goes on however many turn up.
// line and scanned are the note scan's, and so is what it returns (see
// resolveNotes).
func (s *Scanner) scanQueuedFirst(gen uint64, bg <-chan struct{}, line *probeLine, scanned map[string]bool) (retry []string) {
	s.noteScanMu.RLock()
	empty := s.noteScanGen != gen || len(s.noteQueue) == 0
	s.noteScanMu.RUnlock()
	if empty {
		return nil
	}
	order := s.noteOrder()
	var take []models.HostEntry
	s.noteScanMu.Lock()
	if s.noteScanGen != gen {
		s.noteScanMu.Unlock()
		return nil
	}
	s.noteQueue = slices.DeleteFunc(s.noteQueue, func(h models.HostEntry) bool {
		if len(take) == noteBatchSize || order.group(h.IP) != notLearned {
			return false
		}
		take = append(take, h)
		return true
	})
	for _, h := range take {
		if s.noteForget[h.IP] {
			delete(s.noteForget, h.IP)
			delete(scanned, h.IP)
		}
	}
	s.noteScanMu.Unlock()
	v4ips, v6ips := s.noteTargets(take, scanned)
	retry = s.resolveNotesAnd(gen, bg, line, v4ips, v6ips, func() []string { return nil })
	for _, ip := range retry {
		delete(scanned, ip)
	}
	return retry
}
