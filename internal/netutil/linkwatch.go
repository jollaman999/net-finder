package netutil

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// LinkState is what the host's configuration says about one interface now.
type LinkState struct {
	Index int
	MAC   net.HardwareAddr
	// Up reports whether the interface is up and has a carrier.
	Up bool
	// Addrs are its addresses of both IP versions, in the kernel's order.
	Addrs []*net.IPNet
	// Routed are the IPv4 subnets routed past it (RoutedSubnets).
	Routed []*net.IPNet
}

// ReadLink reads the state of the interface named name. It fails when there
// is none.
func ReadLink(name string) (LinkState, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return LinkState{}, err
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return LinkState{}, err
	}
	l := LinkState{
		Index:  ifc.Index,
		MAC:    ifc.HardwareAddr,
		Up:     ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagRunning != 0,
		Routed: RoutedSubnets(name),
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			l.Addrs = append(l.Addrs, n)
		}
	}
	return l, nil
}

// SubnetsV4 lists the IPv4 subnets the addresses are in, each once.
func (l LinkState) SubnetsV4() []*net.IPNet {
	var subnets []*net.IPNet
	for _, a := range l.Addrs {
		if ip := a.IP.To4(); ip != nil {
			subnets = appendSubnet(subnets, &net.IPNet{IP: ip.Mask(a.Mask), Mask: a.Mask})
		}
	}
	return subnets
}

// SubnetsV6 lists the IPv6 subnets the addresses are in, each once.
func (l LinkState) SubnetsV6() []*net.IPNet {
	addrs := make([]net.Addr, len(l.Addrs))
	for i, a := range l.Addrs {
		addrs[i] = a
	}
	return subnetsV6Of(addrs)
}

// WatchLink calls changed each time the kernel tells of a change of the
// interface named name, of its addresses, or of the IPv4 routes of the main
// table out of it, and once as it begins. It returns when ctx is done, or
// with an error when the kernel cannot be listened to. No privilege is
// needed. changed must not block.
func WatchLink(ctx context.Context, name string, changed func()) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV4_ROUTE,
	}); err != nil {
		return err
	}
	// So that ctx is looked at while nothing changes.
	tv := unix.Timeval{Sec: 1}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return err
	}

	f := linkFilter{name: name}
	if ifc, err := net.InterfaceByName(name); err == nil {
		f.index = ifc.Index
	}
	changed()
	buf := make([]byte, 1<<16)
	for ctx.Err() == nil {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		switch {
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.ENOBUFS): // some were lost
			changed()
			continue
		case err != nil:
			return err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			changed()
			continue
		}
		about := false
		for _, m := range msgs {
			about = f.about(m) || about
		}
		if about {
			changed()
		}
	}
	return nil
}

// linkFilter tells the messages about one interface from the others.
type linkFilter struct {
	name  string
	index int // 0 while there is no such interface
	link  linkSeen
}

// linkSeen is what a message about the interface itself is compared by. The
// kernel sends one for other changes too, such as each time a capture turns
// promiscuous mode on or off, which the scan does every few seconds.
type linkSeen struct {
	index int
	flags uint32
	mac   string
}

// about reports whether m is about the interface. It follows the interface
// to a new index when it is made anew.
func (f *linkFilter) about(m syscall.NetlinkMessage) bool {
	switch m.Header.Type {
	case unix.RTM_NEWLINK, unix.RTM_DELLINK:
		if len(m.Data) < unix.SizeofIfInfomsg {
			return false
		}
		index := int(int32(binary.NativeEndian.Uint32(m.Data[4:8])))
		// Not the AF_BRIDGE kind, which tells of the interface as a port.
		if m.Data[0] != unix.AF_UNSPEC {
			return false
		}
		named, mac := false, ""
		for _, a := range parseAttrs(m.Data[unix.SizeofIfInfomsg:]) {
			switch a.typ {
			case unix.IFLA_IFNAME:
				named = unix.ByteSliceToString(a.val) == f.name
			case unix.IFLA_ADDRESS:
				mac = string(a.val)
			}
		}
		if !named && index != f.index {
			return false
		}
		var now linkSeen // none: removed or renamed
		if named && m.Header.Type == unix.RTM_NEWLINK {
			flags := binary.NativeEndian.Uint32(m.Data[8:12])
			now = linkSeen{index: index, flags: flags & (unix.IFF_UP | unix.IFF_RUNNING), mac: mac}
		}
		changed := now != f.link
		f.index, f.link = now.index, now
		return changed
	case unix.RTM_NEWADDR, unix.RTM_DELADDR:
		return len(m.Data) >= unix.SizeofIfAddrmsg && f.is(m.Data[4:8])
	case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		return f.aboutRoute(m.Data)
	}
	return false
}

func (f *linkFilter) is(index []byte) bool {
	return f.index != 0 && int(binary.NativeEndian.Uint32(index)) == f.index
}

func (f *linkFilter) aboutRoute(b []byte) bool {
	// struct rtmsg: family, dst_len, src_len, tos, table, ...
	if len(b) < unix.SizeofRtMsg || b[4] != unix.RT_TABLE_MAIN {
		return false
	}
	for _, a := range parseAttrs(b[unix.SizeofRtMsg:]) {
		switch a.typ {
		case unix.RTA_OIF:
			if len(a.val) >= 4 && f.is(a.val) {
				return true
			}
		case unix.RTA_MULTIPATH:
			for hop := a.val; len(hop) >= unix.SizeofRtNexthop; {
				l := int(binary.NativeEndian.Uint16(hop[0:2]))
				if l < unix.SizeofRtNexthop || l > len(hop) {
					break
				}
				if f.is(hop[4:8]) {
					return true
				}
				hop = hop[min(align4(l), len(hop)):]
			}
		}
	}
	return false
}
