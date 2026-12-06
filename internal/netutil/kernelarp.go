package netutil

import "net"

// PaceKernelARP holds back the first packet to an on-link IPv4 host the
// kernel has no neighbour entry for until the ARP limiter allows one send.
//
// The scan finds hosts with its own raw ARP, which never fills the kernel's
// neighbour table. The first ordinary packet to such a host (a NetBIOS or TLS
// probe, say) makes the kernel send its own ARP request, and the hostname
// workers reach twenty hosts within milliseconds, so the kernel used to put
// out a burst of ARP requests well past -arp-rate. Taking a token here counts
// those requests against the same limit.
func PaceKernelARP(ip net.IP, dev string) {
	ip4 := ip.To4()
	if ip4 == nil || dev == "" || !onLink(ip4, dev) {
		return
	}
	if KernelNeighbor(ip4, dev) != nil {
		return
	}
	ARPAcquire()
}

// onLink reports whether ip is inside one of dev's own IPv4 subnets, which
// is when reaching it takes an ARP request for ip itself.
func onLink(ip net.IP, dev string) bool {
	ifi, err := net.InterfaceByName(dev)
	if err != nil {
		return false
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}
