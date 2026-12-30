package netutil

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPaceKernelARP(t *testing.T) {
	SetARPRate(2)
	defer SetARPRate(10)

	// Neither of these makes the kernel ARP, so neither waits.
	start := time.Now()
	for i := 0; i < 5; i++ {
		PaceKernelARP(net.ParseIP("::1"), "lo")
		PaceKernelARP(net.ParseIP("192.0.2.7"), "lo") // not on lo
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("off-link and IPv6 addresses waited %v", d)
	}

	// 127.0.0.0/8 is on lo and has no ARP table entry: each one takes a
	// token at 2/s.
	if OnLinkSources([]net.IP{net.ParseIP("127.0.0.9")}, "lo")[0] == nil {
		t.Fatal("127.0.0.9 should be on lo")
	}
	start = time.Now()
	for i := 0; i < 5; i++ {
		PaceKernelARP(net.ParseIP("127.0.0.9"), "lo")
	}
	if d := time.Since(start); d < 1500*time.Millisecond {
		t.Fatalf("5 first contacts at 2/s took only %v", d)
	}
}

var (
	macA = net.HardwareAddr{2, 0, 0, 0, 0, 1}
	macB = net.HardwareAddr{2, 0, 0, 0, 0, 2}
)

// fakeNeighbors stands in for the kernel's neighbour table on lo: every
// address of 198.51.100.0/24 is on the link, 203.0.113.0/24 is behind a
// gateway. It returns the table and the clock of what was heard.
func fakeNeighbors(t *testing.T, table map[string]neighborEntry) (now *time.Time) {
	t.Helper()
	oldRoutes, oldTable, oldAdd, oldNow := neighborRoutes, neighborTable, addNeighbor, timeNow
	t.Cleanup(func() {
		neighborRoutes, neighborTable, addNeighbor, timeNow = oldRoutes, oldTable, oldAdd, oldNow
		forgetHeard()
	})
	forgetHeard()
	at := time.Now()
	timeNow = func() time.Time { return at }
	link := net.IPNet{IP: net.IPv4(198, 51, 100, 0).To4(), Mask: net.CIDRMask(24, 32)}
	neighborRoutes = func(ips []net.IP, _ string) []net.IP {
		out := make([]net.IP, len(ips))
		for i, ip := range ips {
			if link.Contains(ip) {
				out[i] = net.IPv4(192, 0, 2, 1)
			}
		}
		return out
	}
	neighborTable = func(int) (map[string]neighborEntry, error) { return table, nil }
	addNeighbor = func(ip net.IP, mac net.HardwareAddr, _ int) error {
		if _, ok := table[ip.String()]; ok {
			return errors.New("exists")
		}
		table[ip.String()] = neighborEntry{state: unix.NUD_REACHABLE, mac: mac}
		return nil
	}
	return &at
}

func TestFillNeighbors(t *testing.T) {
	ip := net.ParseIP("198.51.100.7")
	for _, c := range []struct {
		name  string
		ip    net.IP
		hear  func(now *time.Time)
		entry *neighborEntry // in the table before
		want  LinkNeighbor
		mac   net.HardwareAddr // in the table after
	}{
		{"not heard", ip, func(*time.Time) {}, nil, LinkNeighbor{Asks: true}, nil},
		{"heard", ip, func(*time.Time) { HeardMAC(ip, macA) }, nil, LinkNeighbor{Confirmed: true}, macA},
		{"heard too long ago", ip, func(now *time.Time) { HeardMAC(ip, macA); *now = now.Add(heardFor) }, nil, LinkNeighbor{Asks: true}, nil},
		{"two devices", ip, func(*time.Time) { HeardMAC(ip, macA); HeardMAC(ip, macB) }, nil, LinkNeighbor{Asks: true}, nil},
		{"moved long ago", ip, func(now *time.Time) {
			HeardMAC(ip, macA)
			HeardMAC(ip, macB)
			*now = now.Add(heardFor)
			HeardMAC(ip, macB)
		}, nil, LinkNeighbor{Confirmed: true}, macB},
		{"behind a gateway", net.ParseIP("203.0.113.7"), func(*time.Time) { HeardMAC(net.ParseIP("203.0.113.7"), macA) }, nil, LinkNeighbor{}, nil},
		{"entry at another MAC", ip, func(*time.Time) { HeardMAC(ip, macA) }, &neighborEntry{unix.NUD_REACHABLE, macB}, LinkNeighbor{}, macB},
		{"permanent entry", ip, func(*time.Time) { HeardMAC(ip, macA) }, &neighborEntry{unix.NUD_PERMANENT, macA}, LinkNeighbor{}, macA},
		{"entry the kernel checks on use", ip, func(*time.Time) {}, &neighborEntry{unix.NUD_STALE, macA}, LinkNeighbor{Asks: true, Lapsed: true}, macA},
		{"the same, heard", ip, func(*time.Time) { HeardMAC(ip, macA) }, &neighborEntry{unix.NUD_STALE, macA}, LinkNeighbor{Asks: true, Lapsed: true, Confirmed: true}, macA},
		{"entry that failed", ip, func(*time.Time) { HeardMAC(ip, macA) }, &neighborEntry{state: unix.NUD_FAILED}, LinkNeighbor{Asks: true}, nil},
		{"broadcast MAC", ip, func(*time.Time) { HeardMAC(ip, net.HardwareAddr{255, 255, 255, 255, 255, 255}) }, nil, LinkNeighbor{Asks: true}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			table := map[string]neighborEntry{}
			if c.entry != nil {
				table[c.ip.String()] = *c.entry
			}
			c.hear(fakeNeighbors(t, table))
			if got := FillNeighbors([]net.IP{c.ip}, "lo")[0]; got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
			if got := table[c.ip.String()].mac; got.String() != c.mac.String() {
				t.Errorf("the table has %q, want %q", got, c.mac)
			}
		})
	}
}

// What was heard on one link is not used on the next.
func TestHeardEndsWithTheLink(t *testing.T) {
	fakeNeighbors(t, nil)
	ip := net.ParseIP("198.51.100.7")
	for name, change := range map[string]func(){
		"link down":   func() { HoldSends(true); HoldSends(false) },
		"new address": func() { SetGoneSources(nil, nil) },
	} {
		HeardMAC(ip, macA)
		if !Heard(ip) {
			t.Fatal("not heard")
		}
		if change(); Heard(ip) {
			t.Errorf("%s: still heard", name)
		}
	}
}

// The kernel's ARP requests to hosts of a subnet the interface has no address
// in, reached without a gateway, count against -arp-rate as well, unless the
// scan has heard the host.
func TestPaceKernelARPOtherSubnet(t *testing.T) {
	fakeNeighbors(t, map[string]neighborEntry{})
	SetARPRate(2)
	defer SetARPRate(10)
	pace := func(first byte) time.Duration {
		start := time.Now()
		for i := range byte(5) {
			PaceKernelARP(net.IPv4(198, 51, 100, first+i), "lo")
		}
		return time.Since(start)
	}
	for i := range byte(5) {
		HeardMAC(net.IPv4(198, 51, 100, 20+i), macA)
	}
	if d := pace(20); d > time.Second {
		t.Errorf("5 hosts that were heard waited %v", d)
	}
	if d := pace(10); d < 1500*time.Millisecond {
		t.Errorf("5 hosts that were not heard took only %v at 2/s", d)
	}
}

// The kernel is to refuse an entry where it has one, and to treat ours as one
// of its own.
func TestNeighborRequest(t *testing.T) {
	b := neighborRequest(unix.RTM_NEWNEIGH, unix.NLM_F_CREATE|unix.NLM_F_EXCL, net.ParseIP("198.51.100.7"), macA, 3)
	if n := int(binary.NativeEndian.Uint32(b)); n != len(b) || n%4 != 0 {
		t.Fatalf("length %d of %d", n, len(b))
	}
	if got, want := binary.NativeEndian.Uint16(b[6:]), uint16(unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL); got != want {
		t.Errorf("flags %#x, want %#x", got, want)
	}
	if got := binary.NativeEndian.Uint16(b[unix.NLMSG_HDRLEN+8:]); got != unix.NUD_REACHABLE {
		t.Errorf("state %#x", got)
	}
	var dst, mac string
	for _, a := range parseAttrs(b[unix.NLMSG_HDRLEN+unix.SizeofNdMsg:]) {
		switch a.typ {
		case unix.NDA_DST:
			dst = net.IP(a.val).String()
		case unix.NDA_LLADDR:
			mac = net.HardwareAddr(a.val).String()
		}
	}
	if dst != "198.51.100.7" || mac != macA.String() {
		t.Errorf("entry %s at %s", dst, mac)
	}
}

func TestOnLinkSource(t *testing.T) {
	route := func(typ byte, attrs ...[]byte) syscall.NetlinkMessage {
		m := syscall.NetlinkMessage{Data: make([]byte, unix.SizeofRtMsg)}
		m.Header.Type = unix.RTM_NEWROUTE
		m.Data[7] = typ
		for _, a := range attrs {
			m.Data = append(m.Data, a...)
		}
		return m
	}
	attr := func(typ uint16, val ...byte) []byte {
		b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(val)))
		return append(binary.NativeEndian.AppendUint16(b, typ), val...)
	}
	oif := func(n uint32) []byte { return attr(unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, n)...) }
	src, gw := attr(unix.RTA_PREFSRC, 192, 0, 2, 1), attr(unix.RTA_GATEWAY, 192, 0, 2, 254)
	for _, c := range []struct {
		name string
		m    syscall.NetlinkMessage
		want net.IP
	}{
		{"on the link", route(unix.RTN_UNICAST, oif(3), src), net.IPv4(192, 0, 2, 1)},
		{"through a gateway", route(unix.RTN_UNICAST, oif(3), src, gw), nil},
		{"over another interface", route(unix.RTN_UNICAST, oif(4), src), nil},
		{"broadcast", route(unix.RTN_BROADCAST, oif(3), src), nil},
	} {
		if got := onLinkSource(c.m, 3); !got.Equal(c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// The kernel checks an entry it has not used for a while five seconds after
// the next packet. It is asked for at once, with the token, but not a gateway
// or an address the kernel has yet to find.
func TestPaceKernelARPChecksLapsedEntryNow(t *testing.T) {
	stale := neighborEntry{unix.NUD_STALE, macA}
	fakeNeighbors(t, map[string]neighborEntry{
		"198.51.100.7": stale,
		"198.51.100.8": {unix.NUD_REACHABLE, macA},
		"203.0.113.7":  stale,
	})
	old := askARP
	defer func() { askARP = old }()
	var asked []string
	askARP = func(src, ip net.IP, dev string) { asked = append(asked, src.String()+" "+ip.String()+" "+dev) }
	for _, ip := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9", "203.0.113.7"} {
		PaceKernelARP(net.ParseIP(ip), "lo")
	}
	if want := []string{"192.0.2.1 198.51.100.7 lo"}; !slices.Equal(asked, want) {
		t.Errorf("asked %q, want %q", asked, want)
	}
}

func TestARPAsk(t *testing.T) {
	want := append([]byte{255, 255, 255, 255, 255, 255, 2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1,
		2, 0, 0, 0, 0, 1, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 198, 51, 100, 7}, make([]byte, 18)...)
	if got := arpAsk(macA, net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.7")); !bytes.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}
