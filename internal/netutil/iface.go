package netutil

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"net-finder/internal/ifclass"
	"net-finder/internal/logx"
	"net-finder/internal/models"
)

// internalIface reports whether the interface named name only leads inside
// this host (ifclass.Internal). Replaced in tests.
var internalIface = func(name string) (bool, string) {
	return ifclass.Internal(ifclass.Root, name)
}

// skipInternal reports whether the automatic choice of an interface passes
// over the one named name, because it only leads inside this host.
func skipInternal(name string) bool {
	in, why := internalIface(name)
	if in {
		logx.Infof("Interface %s is not chosen automatically: %s, so it only leads inside this host", name, why)
	}
	return in
}

func GetInterface(name string) (*net.Interface, error) {
	if name != "" {
		return net.InterfaceByName(name)
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if len(iface.HardwareAddr) == 0 || skipInternal(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.To4() != nil {
				return &iface, nil
			}
		}
	}

	return nil, fmt.Errorf("no suitable network interface found")
}

func GetInterfaceAddr(iface *net.Interface) (net.IP, net.HardwareAddr, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, nil, err
	}

	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.To4() != nil {
			return ipnet.IP.To4(), iface.HardwareAddr, nil
		}
	}

	return nil, nil, fmt.Errorf("no IPv4 address found")
}

func ParseSubnets(subnetStr string, iface *net.Interface) []*net.IPNet {
	var subnets []*net.IPNet

	if subnetStr != "" {
		parts := strings.Split(subnetStr, ",")
		for _, part := range parts {
			_, ipnet, err := net.ParseCIDR(strings.TrimSpace(part))
			if err != nil {
				fmt.Printf("invalid subnet format: %s (%v)\n", part, err)
				continue
			}
			if ipnet.IP.To4() == nil {
				continue // IPv6: ParseSubnetsV6 takes it
			}
			subnets = append(subnets, ipnet)
		}
		warnTooWide(subnets)
		return subnets
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return subnets
	}

	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.To4() != nil {
			subnets = append(subnets, &net.IPNet{
				IP:   ipnet.IP.Mask(ipnet.Mask),
				Mask: ipnet.Mask,
			})
		}
	}
	warnTooWide(subnets)

	return subnets
}

// WarnTooWide is warnTooWide for subnets found while the scanner runs.
func WarnTooWide(subnets []*net.IPNet) { warnTooWide(subnets) }

// warnTooWide says so when an IPv4 subnet is too wide to sweep. ExpandCIDR
// gives no addresses for it, so without this the scan of, say, a flat
// /8 simply found nothing and nobody was told why.
func warnTooWide(subnets []*net.IPNet) {
	for _, sn := range subnets {
		if sn.IP.To4() == nil {
			continue
		}
		if ones, bits := sn.Mask.Size(); bits-ones > maxSweepHostBits {
			logx.Warnf("Subnet %s is wider than /%d and will not be swept; give narrower ones with -s", sn, 32-maxSweepHostBits)
		}
	}
}

// InterfaceIPv4PrefixLen returns the prefix length of the interface's first
// IPv4 address. Used as the assumed prefix for passively-discovered subnets
// (ARP carries no netmask). Falls back to 24 when no IPv4 address is present.
func InterfaceIPv4PrefixLen(iface *net.Interface) int {
	if iface != nil {
		if addrs, err := iface.Addrs(); err == nil {
			for _, addr := range addrs {
				if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.To4() != nil {
					if ones, _ := ipnet.Mask.Size(); ones > 0 {
						return ones
					}
				}
			}
		}
	}
	return 24
}

// InterfaceIPv6PrefixLen returns the prefix length of the interface's first
// global-unicast IPv6 address. Used as the assumed prefix for passively-
// discovered IPv6 subnets. Falls back to 64 when none is present.
func InterfaceIPv6PrefixLen(iface *net.Interface) int {
	if iface != nil {
		if addrs, err := iface.Addrs(); err == nil {
			for _, addr := range addrs {
				if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.To4() == nil &&
					ipnet.IP.IsGlobalUnicast() {
					if ones, _ := ipnet.Mask.Size(); ones > 0 {
						return ones
					}
				}
			}
		}
	}
	return 64
}

// maxSweepHostBits caps how large a subnet ExpandCIDR expands: a /16.
const maxSweepHostBits = 16

// ExpandCIDR lists the host addresses of an IPv4 subnet: all but the network
// and broadcast addresses, except that a /31 (RFC 3021 point-to-point) has
// both its addresses and a /32 its one. Subnets wider than a /16 give nil.
func ExpandCIDR(ipnet *net.IPNet) []net.IP {
	ones, bits := ipnet.Mask.Size()
	hostBits := bits - ones

	if hostBits > maxSweepHostBits {
		return nil
	}

	numHosts := 1 << uint(hostBits)
	baseIP := ipnet.IP.To4()
	if baseIP == nil {
		return nil
	}
	base := binary.BigEndian.Uint32(baseIP)

	if hostBits <= 1 {
		ips := make([]net.IP, 0, numHosts)
		for i := 0; i < numHosts; i++ {
			ip := make(net.IP, 4)
			binary.BigEndian.PutUint32(ip, base+uint32(i))
			ips = append(ips, ip)
		}
		return ips
	}

	var ips []net.IP
	for i := 1; i < numHosts-1; i++ {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, base+uint32(i))
		ips = append(ips, ip)
	}

	return ips
}

// SweepableIPv4 reports whether ip, seen as a sender on the link, stands for
// a subnet worth learning and sweeping: not unspecified, loopback,
// self-assigned link-local (169.254/16), multicast or broadcast.
func SweepableIPv4(ip net.IP) bool {
	ip = ip.To4()
	return ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() &&
		!ip.IsMulticast() && !ip.Equal(net.IPv4bcast)
}

func GroupMACsByDevice(macs []net.HardwareAddr) [][]net.HardwareAddr {
	if len(macs) == 0 {
		return nil
	}

	sorted := make([]net.HardwareAddr, len(macs))
	copy(sorted, macs)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].String() < sorted[j].String()
	})

	var groups [][]net.HardwareAddr
	current := []net.HardwareAddr{sorted[0]}

	for i := 1; i < len(sorted); i++ {
		prev := current[len(current)-1]
		cur := sorted[i]

		consecutive := false
		if len(prev) == 6 && len(cur) == 6 &&
			prev[0] == cur[0] && prev[1] == cur[1] && prev[2] == cur[2] &&
			prev[3] == cur[3] && prev[4] == cur[4] {
			diff := int(cur[5]) - int(prev[5])
			consecutive = diff >= 0 && diff <= 7
		}

		if consecutive {
			current = append(current, cur)
		} else {
			groups = append(groups, current)
			current = []net.HardwareAddr{cur}
		}
	}
	groups = append(groups, current)

	return groups
}

// RoutedSubnets returns the IPv4 networks the main routing table sends through
// a gateway on the interface named ifaceName: routed subnets that are reached
// past a router and so never show up in ARP on the link. Default routes,
// on-link routes, host routes (/31, /32) and networks wider than a sweep
// covers are left out, and so is one that overlaps the on-link subnet of an
// interface that only leads inside this host (a docker bridge, say), unless
// ifaceName is such an interface itself.
func RoutedSubnets(ifaceName string) []*net.IPNet {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil
	}
	defer f.Close()
	return parseRoutedSubnets(f, ifaceName, func(name string) bool {
		in, _ := internalIface(name)
		return in
	})
}

func parseRoutedSubnets(r io.Reader, ifaceName string, internal func(string) bool) []*net.IPNet {
	const rtfReject = 0x0200
	hexIP := func(s string) net.IP {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 4 {
			return nil
		}
		// /proc/net/route stores addresses in host (little-endian) order.
		return net.IPv4(b[3], b[2], b[1], b[0]).To4()
	}

	var out, inside []*net.IPNet
	seen := make(map[string]bool)
	checked := make(map[string]bool) // interface name -> internal
	isInternal := func(name string) bool {
		in, ok := checked[name]
		if !ok {
			in = internal(name)
			checked[name] = in
		}
		return in
	}
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 {
			continue
		}
		if f[0] != ifaceName {
			// The on-link subnets of internal interfaces.
			if f[2] == "00000000" && isInternal(f[0]) {
				if dst, mask := hexIP(f[1]), hexIP(f[7]); dst != nil && mask != nil && !dst.IsUnspecified() {
					inside = append(inside, &net.IPNet{IP: dst.Mask(net.IPMask(mask)), Mask: net.IPMask(mask)})
				}
			}
			continue
		}
		dst, gw, mask := hexIP(f[1]), hexIP(f[2]), hexIP(f[7])
		if dst == nil || gw == nil || mask == nil || dst.IsUnspecified() || gw.IsUnspecified() {
			continue
		}
		if flags, err := strconv.ParseUint(f[3], 16, 32); err != nil || flags&rtfReject != 0 {
			continue
		}
		ones, bits := net.IPMask(mask).Size()
		if bits != 32 || ones > 30 || 32-ones > maxSweepHostBits {
			continue
		}
		sn := &net.IPNet{IP: dst.Mask(net.IPMask(mask)), Mask: net.IPMask(mask)}
		if !seen[sn.String()] {
			seen[sn.String()] = true
			out = append(out, sn)
		}
	}
	if len(inside) == 0 || isInternal(ifaceName) {
		return out
	}
	kept := out[:0]
	var left []string
	for _, sn := range out {
		if n := overlapping(sn, inside); n != nil {
			left = append(left, fmt.Sprintf("Routed subnet %s is left out: it overlaps %s, a subnet that only leads inside this host", sn, n))
			continue
		}
		kept = append(kept, sn)
	}
	routedLeft.log(ifaceName, left)
	return kept
}

// routedLeft holds the routed subnets last said to be left out, by interface:
// the routing table is read again every minute, and only what is new is
// logged.
var routedLeft leftLog

type leftLog struct {
	mu   sync.Mutex
	last map[string][]string
}

func (l *leftLog) log(iface string, lines []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range lines {
		if !slices.Contains(l.last[iface], line) {
			logx.Infof("%s", line)
		}
	}
	if l.last == nil {
		l.last = make(map[string][]string)
	}
	l.last[iface] = lines
}

// overlapping is the first of nets that shares an address with sn, or nil.
func overlapping(sn *net.IPNet, nets []*net.IPNet) *net.IPNet {
	for _, n := range nets {
		if n.Contains(sn.IP) || sn.Contains(n.IP) {
			return n
		}
	}
	return nil
}

// GetDefaultGateway reads the default gateway from /proc/net/route
func GetDefaultGateway() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Scan() // skip header
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		// Destination == 00000000 means default route, skip if gateway is also 00000000
		if fields[1] == "00000000" && fields[2] != "00000000" {
			gw, err := hex.DecodeString(fields[2])
			if err != nil || len(gw) != 4 {
				continue
			}
			// /proc/net/route stores in little-endian
			return fmt.Sprintf("%d.%d.%d.%d", gw[3], gw[2], gw[1], gw[0])
		}
	}
	return ""
}

// GetInterfaceForMode returns an interface suitable for the given IP mode.
// For IPv6 or Both, the interface must have an IPv6 address.
// For IPv4 or Both, the interface must have an IPv4 address.
func GetInterfaceForMode(name string, mode models.IPMode) (*net.Interface, error) {
	if name != "" {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return nil, err
		}
		return iface, nil
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	// The interface carrying the default route is the one this host actually
	// reaches the network through, so it is the one worth scanning. Without
	// this the first interface in kernel order wins, and on a box with bridges
	// or VM taps that is rarely the right one - a libvirt virbr0 sitting at
	// index 2 beats the real NIC at index 11 and the scan sweeps an empty
	// /24 instead.
	// One that only leads inside this host (a docker or libvirt NAT
	// bridge) is passed over; -i still picks it.
	suits := make([]bool, len(ifaces))
	for i := range ifaces {
		suits[i] = ifaceSuitsMode(&ifaces[i], mode) && !skipInternal(ifaces[i].Name)
	}
	if def := DefaultRouteInterface(); def != "" {
		for i := range ifaces {
			if ifaces[i].Name == def && suits[i] {
				return &ifaces[i], nil
			}
		}
	}

	for i := range ifaces {
		if suits[i] {
			return &ifaces[i], nil
		}
	}

	return nil, fmt.Errorf("no suitable network interface found (mode: %s)", mode)
}

// ifaceSuitsMode reports whether iface can be scanned in the given mode.
func ifaceSuitsMode(iface *net.Interface, mode models.IPMode) bool {
	if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 || len(iface.HardwareAddr) == 0 {
		return false
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}

	hasIPv4, hasIPv6 := false, false
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			if ipnet.IP.To4() != nil {
				hasIPv4 = true
			} else if ipnet.IP.To16() != nil {
				hasIPv6 = true
			}
		}
	}

	switch mode {
	case models.IPModeIPv4:
		return hasIPv4
	case models.IPModeIPv6:
		return hasIPv6
	default: // Both
		return hasIPv4
	}
}

// DefaultRouteInterface returns the name of the interface carrying the default
// route, IPv4 first and IPv6 as a fallback. It returns "" when there is none.
func DefaultRouteInterface() string {
	if name := defaultRouteInterface4(); name != "" {
		return name
	}
	return defaultRouteInterface6()
}

// defaultRouteInterface4 reads /proc/net/route, whose first column is the
// interface name. Where several default routes exist the lowest metric wins,
// the same one the kernel would use.
func defaultRouteInterface4() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()

	best, bestMetric := "", 0

	scanner := bufio.NewScanner(f)
	scanner.Scan() // skip header
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 7 {
			continue
		}
		// Destination all zeros is the default route. A zero gateway with it
		// means a link-scope default, which belongs to a tunnel device that
		// has no L2 to scan.
		if fields[1] != "00000000" || fields[2] == "00000000" {
			continue
		}
		metric, err := strconv.Atoi(fields[6])
		if err != nil {
			continue
		}
		if best == "" || metric < bestMetric {
			best, bestMetric = fields[0], metric
		}
	}

	return best
}

// defaultRouteInterface6 reads /proc/net/ipv6_route, whose last column is the
// interface name.
func defaultRouteInterface6() string {
	f, err := os.Open("/proc/net/ipv6_route")
	if err != nil {
		return ""
	}
	defer f.Close()

	const zeroV6 = "00000000000000000000000000000000"

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			continue
		}
		// fields[0]=dest, fields[1]=dest_prefix_len, fields[4]=next_hop, fields[9]=dev
		if fields[0] == zeroV6 && fields[1] == "00" && fields[4] != zeroV6 {
			return fields[9]
		}
	}

	return ""
}

// GetInterfaceAddrV6 returns the global IPv6, link-local IPv6 and MAC for an interface
func GetInterfaceAddrV6(iface *net.Interface) (globalIP, linkLocalIP net.IP, mac net.HardwareAddr, err error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, nil, nil, err
	}

	mac = iface.HardwareAddr

	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP
		if ip.To4() != nil {
			continue // skip IPv4
		}
		if ip.IsLinkLocalUnicast() {
			if linkLocalIP == nil {
				linkLocalIP = ip
			}
		} else if ip.IsGlobalUnicast() {
			if globalIP == nil {
				globalIP = ip
			}
		}
	}

	if globalIP == nil && linkLocalIP == nil {
		return nil, nil, nil, fmt.Errorf("no IPv6 address found")
	}

	return globalIP, linkLocalIP, mac, nil
}

// ParseSubnetsV6 parses IPv6 CIDR subnets from a string or from interface
// addresses. A subnet is listed once: an interface usually holds a stable and
// a temporary address in the same /64, and -s may name one range twice.
func ParseSubnetsV6(subnetStr string, iface *net.Interface) []*net.IPNet {
	var subnets []*net.IPNet

	if subnetStr != "" {
		parts := strings.Split(subnetStr, ",")
		for _, part := range parts {
			_, ipnet, err := net.ParseCIDR(strings.TrimSpace(part))
			if err != nil {
				continue
			}
			if ipnet.IP.To4() == nil { // only IPv6
				subnets = appendSubnet(subnets, ipnet)
			}
		}
		return subnets
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return subnets
	}
	return subnetsV6Of(addrs)
}

// subnetsV6Of lists the IPv6 subnets the interface addresses addrs are in,
// each once.
func subnetsV6Of(addrs []net.Addr) []*net.IPNet {
	var subnets []*net.IPNet
	for _, addr := range addrs {
		ipnet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		if ipnet.IP.To4() != nil {
			continue // skip IPv4
		}
		subnets = appendSubnet(subnets, &net.IPNet{
			IP:   ipnet.IP.Mask(ipnet.Mask),
			Mask: ipnet.Mask,
		})
	}
	return subnets
}

// appendSubnet appends n to list unless list already holds the same subnet.
func appendSubnet(list []*net.IPNet, n *net.IPNet) []*net.IPNet {
	for _, have := range list {
		if have.IP.Equal(n.IP) && bytes.Equal(have.Mask, n.Mask) {
			return list
		}
	}
	return append(list, n)
}

// GetDefaultGatewayV6 reads the default IPv6 gateway from /proc/net/ipv6_route
func GetDefaultGatewayV6() string {
	f, err := os.Open("/proc/net/ipv6_route")
	if err != nil {
		return ""
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			continue
		}
		// fields[0]=dest, fields[1]=dest_prefix_len, fields[4]=next_hop
		dest := fields[0]
		prefixLen := fields[1]
		nextHop := fields[4]

		// Default route: destination is all zeros, prefix len is 00
		if dest == "00000000000000000000000000000000" && prefixLen == "00" && nextHop != "00000000000000000000000000000000" {
			ip := parseHexIPv6(nextHop)
			if ip != nil {
				return ip.String()
			}
		}
	}
	return ""
}

func parseHexIPv6(s string) net.IP {
	if len(s) != 32 {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return nil
	}
	return net.IP(b)
}

func SortIPStrings(ips []string) {
	sort.Slice(ips, func(i, j int) bool {
		a := net.ParseIP(ips[i])
		b := net.ParseIP(ips[j])
		if a == nil || b == nil {
			return ips[i] < ips[j]
		}
		return bytes.Compare(a.To16(), b.To16()) < 0
	})
}

func SortCIDRStrings(cidrs []string) {
	sort.Slice(cidrs, func(i, j int) bool {
		_, netA, errA := net.ParseCIDR(cidrs[i])
		_, netB, errB := net.ParseCIDR(cidrs[j])
		if errA != nil || errB != nil {
			return cidrs[i] < cidrs[j]
		}
		cmp := bytes.Compare(netA.IP.To16(), netB.IP.To16())
		if cmp != 0 {
			return cmp < 0
		}
		onesA, _ := netA.Mask.Size()
		onesB, _ := netB.Mask.Size()
		return onesA < onesB
	})
}

// InterfaceMACs returns the MACs of the machine's interfaces, in lower case.
func InterfaceMACs() map[string]bool {
	macs := make(map[string]bool)
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if len(i.HardwareAddr) > 0 {
			macs[i.HardwareAddr.String()] = true
		}
	}
	return macs
}
