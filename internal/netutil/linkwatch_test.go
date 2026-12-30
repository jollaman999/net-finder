package netutil

import (
	"context"
	"encoding/binary"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func nlAttrBytes(typ uint16, val []byte) []byte {
	b := binary.NativeEndian.AppendUint16(nil, uint16(4+len(val)))
	b = binary.NativeEndian.AppendUint16(b, typ)
	b = append(b, val...)
	return append(b, make([]byte, align4(len(b))-len(b))...)
}

func u32(v int) []byte { return binary.NativeEndian.AppendUint32(nil, uint32(v)) }

func nlMsg(typ uint16, data []byte) syscall.NetlinkMessage {
	return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: typ}, Data: data}
}

func linkMsg(typ uint16, family byte, index int, flags uint32, name, mac string) syscall.NetlinkMessage {
	b := make([]byte, unix.SizeofIfInfomsg)
	b[0] = family
	copy(b[4:], u32(index))
	copy(b[8:], u32(int(flags)))
	b = append(b, nlAttrBytes(unix.IFLA_IFNAME, append([]byte(name), 0))...)
	return nlMsg(typ, append(b, nlAttrBytes(unix.IFLA_ADDRESS, []byte(mac))...))
}

func addrMsg(index int) syscall.NetlinkMessage {
	return nlMsg(unix.RTM_NEWADDR, append([]byte{unix.AF_INET, 24, 0, 0}, u32(index)...))
}

func routeMsg(table byte, attrs ...[]byte) syscall.NetlinkMessage {
	b := make([]byte, unix.SizeofRtMsg)
	b[0], b[4] = unix.AF_INET, table
	for _, a := range attrs {
		b = append(b, a...)
	}
	return nlMsg(unix.RTM_NEWROUTE, b)
}

// Only a change of the scan interface, its addresses and the main table's
// routes out of it counts: containers coming and going, and the scan's own
// captures turning promiscuous mode on and off, do not.
func TestLinkFilter(t *testing.T) {
	const up = unix.IFF_UP | unix.IFF_RUNNING
	hop := func(index int) []byte {
		return append(binary.NativeEndian.AppendUint16(nil, unix.SizeofRtNexthop), append([]byte{0, 0}, u32(index)...)...)
	}
	f := linkFilter{name: "eth0", index: 2}
	for i, c := range []struct {
		what string
		m    syscall.NetlinkMessage
		want bool
	}{
		{"first message about it", linkMsg(unix.RTM_NEWLINK, 0, 2, up, "eth0", "a"), true},
		{"promiscuous on", linkMsg(unix.RTM_NEWLINK, 0, 2, up|unix.IFF_PROMISC, "eth0", "a"), false},
		{"promiscuous off", linkMsg(unix.RTM_NEWLINK, 0, 2, up, "eth0", "a"), false},
		{"another interface", linkMsg(unix.RTM_NEWLINK, 0, 9, up, "veth9", "b"), false},
		{"as a bridge port", linkMsg(unix.RTM_NEWLINK, unix.AF_BRIDGE, 2, 0, "eth0", "a"), false},
		{"carrier lost", linkMsg(unix.RTM_NEWLINK, 0, 2, unix.IFF_UP, "eth0", "a"), true},
		{"carrier back", linkMsg(unix.RTM_NEWLINK, 0, 2, up, "eth0", "a"), true},
		{"new MAC", linkMsg(unix.RTM_NEWLINK, 0, 2, up, "eth0", "c"), true},
		{"its address", addrMsg(2), true},
		{"another's address", addrMsg(9), false},
		{"route out of it", routeMsg(unix.RT_TABLE_MAIN, nlAttrBytes(unix.RTA_OIF, u32(2))), true},
		{"route out of another", routeMsg(unix.RT_TABLE_MAIN, nlAttrBytes(unix.RTA_OIF, u32(9))), false},
		{"route of another table", routeMsg(unix.RT_TABLE_LOCAL, nlAttrBytes(unix.RTA_OIF, u32(2))), false},
		{"one leg of a route", routeMsg(unix.RT_TABLE_MAIN, nlAttrBytes(unix.RTA_MULTIPATH, append(hop(9), hop(2)...))), true},
		{"no leg of a route", routeMsg(unix.RT_TABLE_MAIN, nlAttrBytes(unix.RTA_MULTIPATH, append(hop(9), hop(8)...))), false},
		{"removed", linkMsg(unix.RTM_DELLINK, 0, 2, 0, "eth0", "c"), true},
		{"address on the index it had", addrMsg(2), false},
		{"made anew", linkMsg(unix.RTM_NEWLINK, 0, 7, up, "eth0", "d"), true},
		{"address on the new index", addrMsg(7), true},
		{"renamed", linkMsg(unix.RTM_NEWLINK, 0, 7, up, "old0", "d"), true},
		{"address after the renaming", addrMsg(7), false},
		{"cut short", nlMsg(unix.RTM_NEWROUTE, []byte{2}), false},
	} {
		if got := f.about(c.m); got != c.want {
			t.Errorf("%d, %s: %v, want %v", i, c.what, got, c.want)
		}
	}
}

// WatchLink reports once as it begins and ends with its ctx.
func TestWatchLinkEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	began := make(chan struct{}, 100)
	done := make(chan error, 1)
	go func() { done <- WatchLink(ctx, "lo", func() { began <- struct{}{} }) }()
	select {
	case <-began:
	case err := <-done:
		t.Skipf("no netlink here: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("nothing reported at the beginning")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("WatchLink goes on after its ctx is done")
	}
}

func TestReadLink(t *testing.T) {
	if _, err := ReadLink("no-such-if"); err == nil {
		t.Error("no error for an interface that is not there")
	}
	l, err := ReadLink("lo")
	if err != nil {
		t.Skip(err)
	}
	if !l.Up || l.Index == 0 || len(l.Addrs) == 0 {
		t.Errorf("lo read as %+v", l)
	}
	// Two addresses in one subnet give it once.
	n := &net.IPNet{IP: net.IPv4(192, 0, 2, 5), Mask: net.CIDRMask(24, 32)}
	m := &net.IPNet{IP: net.IPv4(192, 0, 2, 6), Mask: net.CIDRMask(24, 32)}
	six := &net.IPNet{IP: net.ParseIP("2001:db8::5"), Mask: net.CIDRMask(64, 128)}
	l = LinkState{Addrs: []*net.IPNet{n, six, m}}
	if v4, v6 := l.SubnetsV4(), l.SubnetsV6(); len(v4) != 1 || v4[0].String() != "192.0.2.0/24" || len(v6) != 1 || v6[0].String() != "2001:db8::/64" {
		t.Errorf("subnets %v and %v", v4, v6)
	}
}

// Addresses whose subnet left the scan get no probe, but are not taken for
// ones on the exclusion list.
func TestLeftScan(t *testing.T) {
	left := net.IPv4(192, 0, 2, 9)
	SetLeftScan(func(ip net.IP) bool { return ip.Equal(left) })
	t.Cleanup(func() { SetLeftScan(nil) })
	if !Excluded(left) || !SkipProbe(left.String()) || !LeftScan(left) {
		t.Error("an address that left the scan may still be probed")
	}
	if ExcludedString(left.String()) || ExcludedHost(left.String(), "") {
		t.Error("an address that left the scan is taken for one on the exclusion list")
	}
	other := net.IPv4(192, 0, 2, 10)
	if Excluded(other) || SkipProbe(other.String()) {
		t.Error("another address is held back")
	}
	if got := FilterExcluded([]net.IP{left, other}); len(got) != 1 || !got[0].Equal(other) {
		t.Errorf("left to probe: %v", got)
	}
	SetLeftScan(nil)
	if Excluded(left) || SkipProbe(left.String()) {
		t.Error("the address is held back after its subnet came back")
	}
}
