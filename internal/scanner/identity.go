package scanner

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/netutil"
)

// identity is what the scan sends from: the interface and its MAC, an IPv4
// address, a global and a link-local IPv6 address, each nil when there is
// none. One in use is never changed but replaced (matchIdentity). A job - a
// phase of the scan, one re-check, one watch window - takes the one there is
// as it starts and keeps to it.
type identity struct {
	iface        *net.Interface
	ip, ip6, ll6 net.IP
	mac          net.HardwareAddr
}

// me is what the scan sends from now.
func (s *Scanner) me() *identity {
	if me := s.self.Load(); me != nil {
		return me
	}
	return &identity{}
}

// linkWatch is what matchLink keeps from one reading to the next.
type linkWatch struct {
	down bool      // told as down
	at   time.Time // when it went down
	// lost is when an address the scan sends from was first missing with no
	// other in its place, zero while none is.
	lost time.Time
	// switched is when the scan last began anew for a new identity.
	switched time.Time
	// ips and macs are what the scan sent from before and the interface has
	// no more.
	ips  []net.IP
	macs []net.HardwareAddr
}

// linkDown has everything wait while the interface is down or not there: its
// routes and its IPv6 addresses go with it and come back with it, and nobody
// can answer. The caller holds linkMu.
func (s *Scanner) linkDown(err error) {
	s.keepSubnets()
	s.link.lost = time.Time{}
	if s.link.down {
		return
	}
	s.link.down, s.link.at = true, time.Now()
	why := "is down"
	if err != nil {
		why = "is not there"
	}
	logx.Warnf("Interface %s %s: the hosts and subnets found stay as they are until it is back", s.me().iface.Name, why)
}

// linkUp ends linkDown. The caller holds linkMu.
func (s *Scanner) linkUp() {
	if s.link.down {
		logx.Warnf("Interface %s is back after %v", s.me().iface.Name, time.Since(s.link.at).Round(time.Second))
	}
	s.link.down = false
}

// holdsLink reports whether the interface is up as me has it, with the
// addresses me sends from: else silence says nothing about the hosts.
func (s *Scanner) holdsLink(me *identity) bool {
	if !s.follow {
		return true
	}
	link, err := s.readLink(me.iface.Name)
	return s.linkFits(me, link, err)
}

// linkFits is holdsLink for the reading link, err.
func (s *Scanner) linkFits(me *identity, link netutil.LinkState, err error) bool {
	me = me.only(s.wanted())
	if err != nil || !link.Up || link.Index != me.iface.Index || !sameMAC(link.MAC, me.mac) {
		return false
	}
	now := pickIdentity(me, link)
	kept := func(was, is net.IP) bool { return was == nil || was.Equal(is) }
	return kept(me.ip, now.ip) && kept(me.ip6, now.ip6) && kept(me.ll6, now.ll6)
}

// linkPoll is how often a job looks whether the link is back.
const linkPoll = time.Second

// whileLinkHolds runs scan, which sends as me, once the link holds, and once
// more when the link went meanwhile: silence then says nothing. It gives up
// with an error when stop closes or me is given up.
func whileLinkHolds[T any](s *Scanner, me *identity, stop <-chan struct{}, scan func() (T, error)) (found T, err error) {
	for {
		for !s.linkHolds(me) {
			if s.me() != me {
				return found, fmt.Errorf("%s has lost the address it sent from", me.iface.Name)
			}
			select {
			case <-stop:
				return found, context.Canceled
			case <-time.After(linkPoll):
			}
		}
		if found, err = scan(); closed(stop) || s.linkHolds(me) {
			return found, err
		}
	}
}

// peekLink has everything sent wait as soon as the interface is no longer as
// the scan has it: what became of it is found out once it has settled
// (matchLink), which may take a minute.
func (s *Scanner) peekLink() {
	s.linkMu.Lock()
	defer s.linkMu.Unlock()
	link, err := s.readLink(s.me().iface.Name)
	netutil.HoldSends(!s.linkFits(s.me(), link, err))
}

// wanted are the IP versions of the mode.
func (s *Scanner) wanted() (v4, v6 bool) {
	mode := s.mode()
	return mode != models.IPModeIPv6, mode != models.IPModeIPv4
}

func sameMAC(a, b net.HardwareAddr) bool { return strings.EqualFold(a.String(), b.String()) }

// samePrefix6 reports whether the IPv6 addresses a and b are of the same /64.
func samePrefix6(a, b net.IP) bool {
	mask := net.CIDRMask(64, 128)
	return a != nil && b != nil && a.Mask(mask).Equal(b.Mask(mask))
}

// pickIdentity is what to send from as the interface is now: the addresses
// of me it still has, and for the others the one a start would take.
func pickIdentity(me *identity, link netutil.LinkState) *identity {
	iface := *me.iface
	iface.Index, iface.HardwareAddr = link.Index, link.MAC
	pick := func(now net.IP, fits func(net.IP) bool) net.IP {
		var first net.IP
		for _, a := range link.Addrs {
			if now != nil && a.IP.Equal(now) {
				return now
			}
			if first == nil && fits(a.IP) {
				first = a.IP
			}
		}
		return first
	}
	return &identity{
		iface: &iface,
		mac:   link.MAC,
		ip:    pick(me.ip, func(ip net.IP) bool { return ip.To4() != nil }).To4(),
		ip6:   pick(me.ip6, func(ip net.IP) bool { return ip.To4() == nil && ip.IsGlobalUnicast() }),
		ll6:   pick(me.ll6, func(ip net.IP) bool { return ip.To4() == nil && ip.IsLinkLocalUnicast() }),
	}
}

// only is me without the addresses of the IP versions not wanted.
func (me identity) only(v4, v6 bool) *identity {
	if !v4 {
		me.ip = nil
	}
	if !v6 {
		me.ip6, me.ll6 = nil, nil
	}
	return &me
}

// missing reports whether next has no address where me has one.
func missing(me, next *identity) bool {
	return me.ip != nil && next.ip == nil || me.ip6 != nil && next.ip6 == nil || me.ll6 != nil && next.ll6 == nil
}

// matchIdentity takes up a change of what the scan sends from. It reports
// whether the scan is to begin anew: the interface is another one, its MAC
// changed, or an address the scan sent from gave way to another or came to
// where there was none. Addresses beside those say nothing. A global IPv6
// address that gives way to one of the same /64 is no reason after the scan
// phase: the system retires temporary addresses every few days, and the hosts
// found are the same from the next one.
//
// One that is missing with no other in its place, as while DHCP renews it,
// is waited for as long as for a subnet (times.grace), and is then given up
// without a new scan. Two new scans are times.grace apart at least. atOnce,
// as when the user starts a scan, waits for nothing. wait is when to look
// again, or 0. The caller holds linkMu.
func (s *Scanner) matchIdentity(link netutil.LinkState, atOnce bool) (anew bool, wait time.Duration) {
	now := time.Now()
	was := s.me()
	next := pickIdentity(was, link).only(s.use4, s.use6)
	// A change of an IP version the scan leaves out now is only taken up.
	me, is := was.only(s.wanted()), next.only(s.wanted())
	if !missing(me, is) {
		s.link.lost = time.Time{}
	} else if !atOnce {
		if s.link.lost.IsZero() {
			s.link.lost = now
		}
		if left := s.times.grace - now.Sub(s.link.lost); left > 0 {
			return false, left
		}
	}
	other := func(was, is net.IP) bool { return is != nil && !is.Equal(was) }
	device := is.iface.Index != me.iface.Index || !sameMAC(is.mac, me.mac)
	other6 := other(me.ip6, is.ip6) && (!samePrefix6(me.ip6, is.ip6) || s.IsRunning())
	anew = (device || other(me.ip, is.ip) || other6 || other(me.ll6, is.ll6)) &&
		(is.ip != nil || is.ip6 != nil || is.ll6 != nil)
	if anew && !atOnce && !s.link.switched.IsZero() {
		if left := s.times.grace - now.Sub(s.link.switched); left > 0 {
			return false, left
		}
	}
	if !anew && !device && !missing(me, is) {
		if other(was.ip, next.ip) || other(was.ip6, next.ip6) || other(was.ll6, next.ll6) || missing(was, next) {
			s.replaceIdentity(was, next, link)
		}
		return false, 0
	}
	s.link.lost = time.Time{}
	s.replaceIdentity(was, next, link)
	if !anew {
		logx.Warnf("Interface %s has lost an address the scan sent from; now it sends from %s", next.iface.Name, next)
		return false, 0
	}
	s.link.switched = now
	logx.Infof("Interface %s has changed: the scan now sends from %s (was %s)", next.iface.Name, next, was)
	return true, 0
}

// goneKept is how many of the addresses, and of the MACs, the scan sent from
// before are remembered.
const goneKept = 16

// replaceIdentity puts next in the place of was, and has the jobs that began
// with was send nothing from what the interface has no more. The caller holds
// linkMu.
func (s *Scanner) replaceIdentity(was, next *identity, link netutil.LinkState) {
	for _, ip := range []net.IP{was.ip, was.ip6, was.ll6} {
		if ip != nil {
			s.link.ips = append(s.link.ips, ip)
		}
	}
	if len(was.mac) > 0 {
		s.link.macs = append(s.link.macs, was.mac)
	}
	s.link.ips = slices.DeleteFunc(s.link.ips, func(ip net.IP) bool { return slices.ContainsFunc(ownIPs(link), ip.Equal) })
	s.link.macs = slices.DeleteFunc(s.link.macs, func(mac net.HardwareAddr) bool { return sameMAC(mac, link.MAC) })
	s.link.ips = s.link.ips[max(0, len(s.link.ips)-goneKept):]
	s.link.macs = s.link.macs[max(0, len(s.link.macs)-goneKept):]
	netutil.SetGoneSources(s.link.ips, s.link.macs)
	s.self.Store(next)
}

func (me *identity) String() string {
	var on []string
	for _, ip := range []net.IP{me.ip, me.ip6, me.ll6} {
		if ip != nil {
			on = append(on, ip.String())
		}
	}
	if len(on) == 0 {
		on = []string{"no address"}
	}
	return strings.Join(slices.Concat(on, []string{"MAC " + me.mac.String()}), ", ")
}

// scanAnew replaces the scan that runs, or its background work, by a new one
// that sends from the present identity. With none there it starts none.
func (s *Scanner) scanAnew() {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if s.active && s.genSelf != s.self.Load() {
		s.startLocked()
	}
}
