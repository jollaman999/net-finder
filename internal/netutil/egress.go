package netutil

import (
	"net"
	"strings"
	"sync/atomic"
)

// Addresses routed out of another interface.
//
// The scan runs on one interface, but the kernel sends to an address by its
// routing table, so an address no route of the scan interface covers goes
// out the default route, which may be a VPN tunnel. A probe sent there only
// loads the tunnel (and is often dropped by it), so the SYN scan and the L3
// probe leave such addresses out. Which interface an address goes out of is
// asked of the kernel itself, so policy routing is followed too.

var (
	scanIface  atomic.Pointer[string]
	egressHook atomic.Pointer[func(ips []net.IP) []string]
)

// SetScanInterface sets the interface the scan runs on. Addresses routed out
// of any other interface are left out by FilterOffInterface. Empty leaves
// every address in.
func SetScanInterface(name string) {
	scanIface.Store(&name)
}

// ScanInterface is the interface set by SetScanInterface, or "".
func ScanInterface() string {
	if p := scanIface.Load(); p != nil {
		return *p
	}
	return ""
}

// SetEgressLookup replaces the lookup of the interface each address is
// routed out of, for tests. fn returns one interface name for each of ips,
// "" where it cannot tell. The returned func puts the kernel lookup back.
func SetEgressLookup(fn func(ips []net.IP) []string) (restore func()) {
	egressHook.Store(&fn)
	return func() { egressHook.Store(nil) }
}

func egressLookup(ips []net.IP) []string {
	if p := egressHook.Load(); p != nil {
		return (*p)(ips)
	}
	return EgressInterfaces(ips)
}

// FilterOffInterface splits ips into those kept and those the kernel routes
// out of an interface other than the scan interface. via names the
// interfaces the latter go out of, joined by commas. An address whose
// interface cannot be told is kept, and with no scan interface set every
// address is.
func FilterOffInterface(ips []net.IP) (kept, off []net.IP, via string) {
	scan := ScanInterface()
	if scan == "" || len(ips) == 0 {
		return ips, nil, ""
	}
	names := egressLookup(ips)
	kept = make([]net.IP, 0, len(ips))
	var vias []string
	for i, ip := range ips {
		name := ""
		if i < len(names) {
			name = names[i]
		}
		if name == "" || name == scan {
			kept = append(kept, ip)
			continue
		}
		off = append(off, ip)
		seen := false
		for _, v := range vias {
			if v == name {
				seen = true
				break
			}
		}
		if !seen {
			vias = append(vias, name)
		}
	}
	return kept, off, strings.Join(vias, ",")
}

// EgressInterfaces returns, for each of ips, the name of the interface the
// kernel would send to it from: the one holding the source address a UDP
// socket connected to it is given. Connecting a UDP socket sends nothing.
// It is "" where that cannot be told: the connect fails, the address is an
// IPv6 link-local one (which needs a zone to be routed), or the source
// address is on no interface or on more than one.
func EgressInterfaces(ips []net.IP) []string {
	out := make([]string, len(ips))
	owners := addressOwners()
	for i, ip := range ips {
		if ip == nil || ip.To4() == nil && ip.IsLinkLocalUnicast() {
			continue
		}
		src := egressSource(ip)
		if src == nil {
			continue
		}
		out[i] = owners[src.String()]
	}
	return out
}

// egressSource is the source address the kernel picks to send to ip, or nil.
func egressSource(ip net.IP) net.IP {
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: 9})
	if err != nil {
		return nil
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok && a.IP != nil && !a.IP.IsUnspecified() {
		return a.IP
	}
	return nil
}

// addressOwners maps each address on the host's interfaces to the interface
// holding it, or to "" when several hold it.
func addressOwners() map[string]string {
	owners := make(map[string]string)
	ifaces, err := net.Interfaces()
	if err != nil {
		return owners
	}
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			key := ip.String()
			if prev, ok := owners[key]; ok && prev != ifc.Name {
				owners[key] = ""
				continue
			}
			owners[key] = ifc.Name
		}
	}
	return owners
}
