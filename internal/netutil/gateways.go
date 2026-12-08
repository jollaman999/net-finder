package netutil

import (
	"bufio"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Gateways and the kernel's ARP.
//
// The scanner's own ARP requests go out a packet socket, past the kernel's
// neighbour code. A host that guards its gateways (arp_project) only counts
// a reply as asked for when the kernel itself sent the request, so a second
// gateway port answering the scanner looks like a port answering unasked and
// is dropped; the next failover to that port is then refused and the host is
// cut off from its gateway. So the scanner never ARPs a gateway itself: it
// reads the gateway's address from the kernel's neighbour table, and when the
// entry is missing it gets the kernel to resolve it.

// gatewayCacheTTL bounds how stale the gateway set may be. Routes change
// rarely; a scan asks for it once per target.
const gatewayCacheTTL = 30 * time.Second

var gwCache struct {
	sync.Mutex
	at  time.Time
	set map[string]bool
}

// IsGateway reports whether ip is a next hop (IPv4 or IPv6) of any route on
// this host, in any routing table, including multipath routes and nexthop
// objects, or a gateway arp_project protects.
func IsGateway(ip net.IP) bool {
	gwCache.Lock()
	defer gwCache.Unlock()
	if gwCache.set == nil || time.Since(gwCache.at) > gatewayCacheTTL {
		gwCache.set = routeGateways()
		gwCache.at = time.Now()
	}
	return gwCache.set[ip.String()]
}

func routeGateways() map[string]bool {
	set := make(map[string]bool)
	for _, family := range []byte{unix.AF_INET, unix.AF_INET6} {
		for _, ip := range routeTableGateways(family) {
			set[ip] = true
		}
		for _, ip := range nexthopGateways(family) {
			set[ip] = true
		}
	}
	for _, ip := range arpProjectGateways() {
		set[ip] = true
	}
	return set
}

// routeTableGateways returns RTA_GATEWAY of every route of the family in
// every table, and of every leg of a multipath route.
func routeTableGateways(family byte) []string {
	msgs, err := netlinkDump(unix.RTM_GETROUTE, make([]byte, unix.SizeofRtMsg), family)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg {
			continue
		}
		for _, a := range parseAttrs(m.Data[unix.SizeofRtMsg:]) {
			switch a.typ {
			case unix.RTA_GATEWAY:
				if ip := gatewayIP(a.val); ip != "" {
					out = append(out, ip)
				}
			case unix.RTA_MULTIPATH:
				out = append(out, multipathGateways(a.val)...)
			}
		}
	}
	return out
}

func multipathGateways(b []byte) []string {
	var out []string
	for len(b) >= unix.SizeofRtNexthop {
		l := int(binary.NativeEndian.Uint16(b[0:2]))
		if l < unix.SizeofRtNexthop || l > len(b) {
			break
		}
		for _, a := range parseAttrs(b[unix.SizeofRtNexthop:l]) {
			if a.typ == unix.RTA_GATEWAY {
				if ip := gatewayIP(a.val); ip != "" {
					out = append(out, ip)
				}
			}
		}
		b = b[min(align4(l), len(b)):]
	}
	return out
}

// sizeofNhmsg is struct nhmsg: family, scope, protocol, resvd, flags (u32).
const sizeofNhmsg = 8

// nexthopGateways returns NHA_GATEWAY of every nexthop object of the family
// (ip nexthop), which routes refer to by id rather than by address.
func nexthopGateways(family byte) []string {
	msgs, err := netlinkDump(unix.RTM_GETNEXTHOP, make([]byte, sizeofNhmsg), family)
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWNEXTHOP || len(m.Data) < sizeofNhmsg {
			continue
		}
		for _, a := range parseAttrs(m.Data[sizeofNhmsg:]) {
			if a.typ == unix.NHA_GATEWAY {
				if ip := gatewayIP(a.val); ip != "" {
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

// arpProjectGateways reads the gateways arp_project protects in this
// namespace, when the kernel has it.
func arpProjectGateways() []string {
	f, err := os.Open("/proc/net/arp_project/protected_gw")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		if fields := strings.Fields(sc.Text()); len(fields) >= 2 {
			if ip := net.ParseIP(fields[1]); ip != nil && ip.To4() != nil {
				out = append(out, ip.String())
			}
		}
	}
	return out
}

func gatewayIP(b []byte) string {
	if len(b) == net.IPv4len || len(b) == net.IPv6len {
		return net.IP(b).String()
	}
	return ""
}

type nlAttr struct {
	typ uint16
	val []byte
}

func parseAttrs(b []byte) []nlAttr {
	var out []nlAttr
	for len(b) >= unix.SizeofRtAttr {
		l := int(binary.NativeEndian.Uint16(b[0:2]))
		typ := binary.NativeEndian.Uint16(b[2:4]) &^ unix.NLA_F_NESTED
		if l < unix.SizeofRtAttr || l > len(b) {
			break
		}
		out = append(out, nlAttr{typ: typ, val: b[unix.SizeofRtAttr:l]})
		b = b[min(align4(l), len(b)):]
	}
	return out
}

func align4(n int) int { return (n + 3) &^ 3 }

// netlinkDump sends one NLM_F_DUMP request with the given family header
// (whose first byte is set to family) and collects the answers.
func netlinkDump(typ uint16, hdr []byte, family byte) ([]syscall.NetlinkMessage, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	tv := unix.Timeval{Sec: 2}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	hdr[0] = family
	req := make([]byte, unix.NLMSG_HDRLEN+len(hdr))
	binary.NativeEndian.PutUint32(req[0:4], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:6], typ)
	binary.NativeEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:12], 1)
	copy(req[unix.NLMSG_HDRLEN:], hdr)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}

	var out []syscall.NetlinkMessage
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return out, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return out, err
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				return out, nil
			case unix.NLMSG_ERROR:
				return out, unix.EINVAL
			}
			out = append(out, m)
		}
	}
}

// KernelNeighbor returns the hardware address the kernel's ARP table holds
// for ip on device dev, or nil when there is no complete entry.
func KernelNeighbor(ip net.IP, dev string) net.HardwareAddr {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	want := ip.String()
	for sc.Scan() {
		// IP address  HW type  Flags  HW address  Mask  Device
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[0] != want || f[5] != dev || f[2] != "0x2" {
			continue
		}
		if mac, err := net.ParseMAC(f[3]); err == nil {
			return mac
		}
	}
	return nil
}

// ResolveViaKernel returns the kernel's neighbour entry for ip on dev,
// first getting the kernel to resolve it when there is none: one datagram to
// the discard port makes the kernel send its own ARP request, which a
// gateway guard records as asked.
func ResolveViaKernel(ip net.IP, dev string) net.HardwareAddr {
	if mac := KernelNeighbor(ip, dev); mac != nil {
		return mac
	}
	if Excluded(ip) {
		return nil
	}
	if c, err := net.DialTimeout("udp4", net.JoinHostPort(ip.String(), "9"), time.Second); err == nil {
		_, _ = c.Write([]byte{0})
		c.Close()
	}
	for i := 0; i < 10; i++ {
		time.Sleep(100 * time.Millisecond)
		if mac := KernelNeighbor(ip, dev); mac != nil {
			return mac
		}
	}
	return nil
}
