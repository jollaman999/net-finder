package netutil

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// PaceKernelARP readies the kernel for the first packet to an IPv4 host that
// is reached over dev without a gateway.
//
// The scan finds hosts with its own raw ARP, which never fills the kernel's
// neighbour table. The first ordinary packet to such a host (a NetBIOS or TLS
// probe, say) makes the kernel send its own ARP request, and the hostname
// workers reach twenty hosts within milliseconds, so the kernel used to put
// out a burst of ARP requests well past -arp-rate. The kernel is given the MAC
// the scan heard, and where there is none to give, the request it is about to
// send takes a token of the same limit. An entry the kernel would check five
// seconds after the packet is checked here and now instead, since by then
// others have taken the tokens of that second: the kernel takes the answer
// for its own.
func PaceKernelARP(ip net.IP, dev string) {
	if ip.To4() == nil || dev == "" {
		return
	}
	n := FillNeighbors([]net.IP{ip}, dev)[0]
	if !n.Asks {
		return
	}
	ARPAcquire()
	if src := neighborRoutes([]net.IP{ip}, dev)[0]; n.Lapsed && src != nil && !IsGateway(ip) && !Excluded(ip) && !SourceGone(src) {
		askARP(src, ip, dev)
	}
}

// RefillNeighbor readies the kernel for a connection to an IPv4 host the scan
// has sent to before, in case its entry has been dropped since. An entry the
// kernel would check is left to it: the connection itself confirms it.
func RefillNeighbor(ip net.IP, dev string) {
	if ip.To4() == nil || dev == "" {
		return
	}
	if n := FillNeighbors([]net.IP{ip}, dev)[0]; n.Asks && !n.Lapsed {
		ARPAcquire()
	}
}

// sendARPAsk sends one ARP request for ip from src out of dev.
func sendARPAsk(src, ip net.IP, dev string) {
	ifi, err := net.InterfaceByName(dev)
	if err != nil || len(ifi.HardwareAddr) != 6 {
		return
	}
	sock, err := NewRawSocket(dev)
	if err != nil {
		return
	}
	defer sock.Close()
	_ = sock.WritePacket(arpAsk(ifi.HardwareAddr, src, ip))
}

// arpAsk is the Ethernet frame of an ARP request for ip.
func arpAsk(mac net.HardwareAddr, src, ip net.IP) []byte {
	b := make([]byte, 0, 60)
	b = append(b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	b = append(b, mac...)
	b = append(b, 0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1) // Ethernet, IPv4, request
	b = append(b, mac...)
	b = append(b, src.To4()...)
	b = append(b, 0, 0, 0, 0, 0, 0)
	b = append(b, ip.To4()...)
	return b[:60]
}

// LinkNeighbor is what the kernel's neighbour table has for one address.
type LinkNeighbor struct {
	// Asks is set when a packet to the address makes the kernel send an ARP
	// request, at once or, to check an entry it has not used for a while,
	// five seconds later.
	Asks bool
	// Lapsed is set when that is to check an entry.
	Lapsed bool
	// Confirmed is set when the scan has heard the address at the MAC of the
	// entry, and at no other, so that the kernel need not check it.
	Confirmed bool
}

// Replaced in tests.
var (
	neighborRoutes = OnLinkSources
	neighborTable  = readNeighbors
	addNeighbor    = addReachable
	askARP         = sendARPAsk
	dropNeighbor   = deleteNeighbor
)

// FillNeighbors gives the kernel the MACs the scan has heard for those of ips
// that are reached over dev without a gateway and are not in its neighbour
// table, and returns what the table then has for each of ips. An entry that
// is there already is left as it is, and so are the gateways and an address
// heard at more than one MAC. What it adds is an entry like those the kernel
// makes itself: it lapses, is checked and is dropped in the same way.
func FillNeighbors(ips []net.IP, dev string) []LinkNeighbor {
	out := make([]LinkNeighbor, len(ips))
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return out
	}
	table, err := neighborTable(ifi.Index)
	if err != nil {
		table = nil
	}
	for i, src := range neighborRoutes(ips, dev) {
		if src == nil {
			continue
		}
		ip := ips[i].To4()
		e, known := table[ip.String()]
		mac := soleMAC(ip)
		if mac != nil && IsGateway(ip) {
			mac = nil
		}
		if !known && err == nil && mac != nil && addNeighbor(ip, mac, ifi.Index) == nil {
			noteOwnNeighbor(ip, mac, ifi.Index)
			out[i].Confirmed = true
			continue
		}
		out[i].Asks = e.state&^(unix.NUD_INCOMPLETE|unix.NUD_STALE|unix.NUD_FAILED) == 0
		out[i].Lapsed = e.state&unix.NUD_STALE != 0
		out[i].Confirmed = mac != nil && e.state&(unix.NUD_REACHABLE|unix.NUD_STALE|unix.NUD_DELAY|unix.NUD_PROBE) != 0 && bytes.Equal(e.mac, mac)
	}
	return out
}

type neighborEntry struct {
	state uint16
	mac   net.HardwareAddr
}

// readNeighbors returns the entries of the kernel's IPv4 neighbour table on
// the interface ifindex, by address.
func readNeighbors(ifindex int) (map[string]neighborEntry, error) {
	msgs, err := neighborDump(unix.AF_INET)
	if err != nil {
		return nil, err
	}
	out := make(map[string]neighborEntry)
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWNEIGH || len(m.Data) < unix.SizeofNdMsg ||
			int(binary.NativeEndian.Uint32(m.Data[4:])) != ifindex {
			continue
		}
		e := neighborEntry{state: binary.NativeEndian.Uint16(m.Data[8:])}
		var ip string
		for _, a := range parseAttrs(m.Data[unix.SizeofNdMsg:]) {
			switch a.typ {
			case unix.NDA_DST:
				ip = gatewayIP(a.val)
			case unix.NDA_LLADDR:
				e.mac = bytes.Clone(a.val)
			}
		}
		out[ip] = e
	}
	return out, nil
}

// addReachable adds an entry for ip to the neighbour table, as if the kernel
// had just had an answer from mac. It fails when there is one: NLM_F_EXCL has
// the kernel refuse it where an entry has come up since the table was read.
func addReachable(ip net.IP, mac net.HardwareAddr, ifindex int) error {
	return neighborChange(neighborRequest(unix.RTM_NEWNEIGH, unix.NLM_F_CREATE|unix.NLM_F_EXCL, ip, mac, ifindex))
}

// neighborChange sends req, a message of neighborRequest, and returns what the
// kernel says to it.
func neighborChange(req []byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	tv := unix.Timeval{Sec: 1}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 1<<12)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	msgs, err := syscall.ParseNetlinkMessage(buf[:n])
	if err != nil {
		return err
	}
	for _, m := range msgs {
		if m.Header.Type == unix.NLMSG_ERROR && len(m.Data) >= 4 {
			if code := int32(binary.NativeEndian.Uint32(m.Data)); code != 0 {
				return unix.Errno(-code)
			}
			return nil
		}
	}
	return errors.New("no answer from the kernel")
}

// neighborRequest is the message that adds a reachable entry for ip at mac, or
// that drops the one of ip, with mac nil.
func neighborRequest(typ, flags uint16, ip net.IP, mac net.HardwareAddr, ifindex int) []byte {
	b := make([]byte, unix.NLMSG_HDRLEN+unix.SizeofNdMsg)
	nd := b[unix.NLMSG_HDRLEN:]
	nd[0] = unix.AF_INET
	binary.NativeEndian.PutUint32(nd[4:], uint32(ifindex))
	if mac != nil {
		binary.NativeEndian.PutUint16(nd[8:], unix.NUD_REACHABLE)
	}
	attr := func(typ uint16, val []byte) {
		b = binary.NativeEndian.AppendUint16(b, uint16(unix.SizeofRtAttr+len(val)))
		b = binary.NativeEndian.AppendUint16(b, typ)
		b = append(b, val...)
		b = append(b, make([]byte, align4(len(b))-len(b))...)
	}
	attr(unix.NDA_DST, ip.To4())
	if mac != nil {
		attr(unix.NDA_LLADDR, mac)
	}
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK|flags)
	return b
}

// OnLinkSources returns, for each of ips, the address the kernel sends to it
// from when it is an IPv4 address reached over dev without a gateway, which
// is when reaching it takes an ARP request for the address itself, and nil
// otherwise.
func OnLinkSources(ips []net.IP, dev string) []net.IP {
	out := make([]net.IP, len(ips))
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return out
	}
	eachRoute(ips, nil, 0, func(i int, m syscall.NetlinkMessage) {
		if ips[i].To4() != nil {
			out[i] = onLinkSource(m, ifi.Index)
		}
	})
	return out
}

// onLinkSource is OnLinkSources for one answer to routeRequest.
func onLinkSource(m syscall.NetlinkMessage, ifindex int) net.IP {
	if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg || routeGateway(m) != "" {
		return nil
	}
	// struct rtmsg: the eighth byte is the type of the route.
	if t := m.Data[7]; t != unix.RTN_UNICAST && t != unix.RTN_LOCAL {
		return nil
	}
	var src net.IP
	over := false
	for _, a := range parseAttrs(m.Data[unix.SizeofRtMsg:]) {
		switch {
		case a.typ == unix.RTA_PREFSRC && len(a.val) == 4:
			src = net.IP(bytes.Clone(a.val))
		case a.typ == unix.RTA_OIF && len(a.val) == 4:
			over = int(binary.NativeEndian.Uint32(a.val)) == ifindex
		}
	}
	if !over {
		return nil
	}
	return src
}
