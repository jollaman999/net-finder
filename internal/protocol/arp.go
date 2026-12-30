package protocol

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/netutil"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type ARPResult struct {
	Entries map[string][]net.HardwareAddr // IP string -> list of MACs
	Mu      sync.Mutex
	// within, when not nil, holds the subnets the sweep covers: a sender
	// outside of them is not recorded. Any device on the link can send ARP
	// from any address, and each one recorded becomes a host that is probed.
	within []*net.IPNet
}

// Bounds on what one sweep records of the frames it hears, so a flood of
// forged senders cannot exhaust memory or fill the host list. maxARPAddrs is
// more than the widest subnet that is swept (a /16) holds.
const (
	maxARPAddrs    = 1 << 17
	maxNDPAddrs    = 4096
	maxMACsPerAddr = 32
)

// addAnswer records mac for ip in entries, unless it is there already or a
// bound is reached.
func addAnswer(entries map[string][]net.HardwareAddr, ip net.IP, mac net.HardwareAddr, maxAddrs int) {
	ipStr := ip.String()
	macs, known := entries[ipStr]
	if (!known && len(entries) >= maxAddrs) || len(macs) >= maxMACsPerAddr {
		return
	}
	for _, m := range macs {
		if bytes.Equal(m, mac) {
			return
		}
	}
	netutil.NoteMAC(ip, mac) // for the MAC rules of the scan exclusion list
	entries[ipStr] = append(macs, bytes.Clone(mac))
}

func inSubnets(subnets []*net.IPNet, ip net.IP) bool {
	for _, sn := range subnets {
		if sn.Contains(ip) {
			return true
		}
	}
	return false
}

func NewARPResult() *ARPResult {
	return &ARPResult{
		Entries: make(map[string][]net.HardwareAddr),
	}
}

func (r *ARPResult) Add(ip net.IP, mac net.HardwareAddr) {
	if r.within != nil && !inSubnets(r.within, ip) {
		return
	}
	r.Mu.Lock()
	defer r.Mu.Unlock()
	addAnswer(r.Entries, ip, mac, maxARPAddrs)
}

// maxStartSubnets bounds the subnets DiscoverSubnets returns. It is what the
// ARP watch learns in all later on (maxLearnedSubnets in the scanner).
var maxStartSubnets = 64

// SetMaxStartSubnets sets the most subnets DiscoverSubnets returns. Call it
// before DiscoverSubnets.
func SetMaxStartSubnets(n int) { maxStartSubnets = n }

// maxLeftOutNamed bounds the left-out subnets the log line names.
const maxLeftOutNamed = 3

// cgnatRange is the shared address space of carrier-grade NAT (RFC 6598). It
// is neither private nor reachable from the internet.
var cgnatRange = net.IPNet{IP: net.IP{100, 64, 0, 0}, Mask: net.CIDRMask(10, 32)}

// publicIPv4 reports whether ip is an address of the internet: global unicast,
// and neither private nor in the shared address space.
func publicIPv4(ip net.IP) bool {
	return ip.To4() != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnatRange.Contains(ip)
}

// subnetsHeard collects the /24 of each ARP sender, at most maxStartSubnets
// of them in the order they were heard: each one becomes a subnet to scan,
// and any device on the link can send ARP from any address. A /24 inside one
// of known is scanned with it and is left out, and so is one takes refuses.
type subnetsHeard struct {
	own   []net.IP // the addresses of the interface listened on
	known []*net.IPNet
	seen  map[string]bool
	list  []*net.IPNet
	over  bool // a subnet was left out for the bound

	leftOut     []*net.IPNet // refused by takes, at most maxStartSubnets
	leftOutOver bool         // more were refused than leftOut holds
}

// takes is TakesSender for the interface listened on.
func (h *subnetsHeard) takes(ip net.IP) bool { return TakesSender(ip, h.own) }

// TakesSender reports whether a subnet is scanned because ip sent ARP, own
// being the addresses of the interface that heard it. A private one always
// is. A public one is only when own has a public address: the link then
// carries public subnets, while elsewhere a forged or misconfigured sender
// would have the internet scanned. A sender in the shared address space is
// also taken when own has an address there.
func TakesSender(ip net.IP, own []net.IP) bool {
	if ip.IsPrivate() {
		return true
	}
	for _, a := range own {
		if publicIPv4(a) || (cgnatRange.Contains(a) && cgnatRange.Contains(ip)) {
			return true
		}
	}
	return false
}

// leftOutNote is the log line on the subnets takes refused, "" for none.
func (h *subnetsHeard) leftOutNote(iface string) string {
	if len(h.leftOut) == 0 {
		return ""
	}
	var names []string
	for _, sn := range h.leftOut[:min(len(h.leftOut), maxLeftOutNamed)] {
		names = append(names, sn.String())
	}
	if len(h.leftOut) > maxLeftOutNamed {
		names = append(names, "...")
	}
	count := fmt.Sprint(len(h.leftOut))
	if h.leftOutOver {
		count = "more than " + count
	}
	return fmt.Sprintf("%s subnet(s) outside the private ranges heard in ARP on %s are not added to the scan (%s), as %s has no public address; to scan them, name every subnet to scan with -s",
		count, iface, strings.Join(names, ", "), iface)
}

func (h *subnetsHeard) add(addr []byte) {
	ip := net.IP(addr).To4()
	if ip == nil || !netutil.SweepableIPv4(ip) {
		return
	}
	for _, k := range h.known {
		if ones, bits := k.Mask.Size(); bits == 32 && ones <= 24 && k.Contains(ip) {
			return
		}
	}
	mask := net.CIDRMask(24, 32)
	subnet := &net.IPNet{IP: ip.Mask(mask), Mask: mask}
	key := subnet.String()
	if h.seen[key] {
		return
	}
	list, over := &h.list, &h.over
	if !h.takes(ip) {
		list, over = &h.leftOut, &h.leftOutOver
	}
	if len(*list) >= maxStartSubnets {
		*over = true
		return
	}
	if h.seen == nil {
		h.seen = make(map[string]bool)
	}
	h.seen[key] = true
	*list = append(*list, subnet)
}

// DiscoverSubnets listens to the ARP on iface for duration and returns the
// /24 of each sender outside known, at most maxStartSubnets of them. When
// iface has no public address, the public ones are left out (see takes).
func DiscoverSubnets(iface *net.Interface, known []*net.IPNet, duration time.Duration) ([]*net.IPNet, error) {
	sock, err := netutil.NewRawSocket(iface.Name)
	if err != nil {
		return nil, fmt.Errorf("failed to open socket: %v", err)
	}
	defer sock.Close()

	if err := sock.SetBPFFilter(netutil.BPFFilterARP()); err != nil {
		return nil, fmt.Errorf("failed to set BPF filter: %v", err)
	}

	addrs, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("failed to read the addresses of %s: %v", iface.Name, err)
	}
	var own []net.IP
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok {
			own = append(own, ipnet.IP)
		}
	}

	heard := subnetsHeard{own: own, known: known}
	deadline := time.Now().Add(duration)

	for time.Now().Before(deadline) {
		data, err := sock.ReadPacket()
		if err != nil {
			continue
		}
		if data == nil {
			continue
		}

		packet := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)

		arpLayer := packet.Layer(layers.LayerTypeARP)
		if arpLayer == nil {
			continue
		}
		arp, ok := arpLayer.(*layers.ARP)
		if !ok {
			continue
		}

		heard.add(arp.SourceProtAddress)
	}
	if heard.over {
		logx.Warnf("ARP on %s names more than %d subnets; the first %d are scanned", iface.Name, maxStartSubnets, maxStartSubnets)
	}
	if note := heard.leftOutNote(iface.Name); note != "" {
		logx.Warnf("%s", note)
	}

	return heard.list, nil
}

// ARPScan sweeps the subnets this host is attached to with ARP requests from
// localIP. Once ctx is done it sends nothing more and returns what has
// answered so far.
func ARPScan(ctx context.Context, iface *net.Interface, localIP net.IP, localMAC net.HardwareAddr, subnets []*net.IPNet, timeout time.Duration) (*ARPResult, error) {
	sock, err := netutil.NewRawSocket(iface.Name)
	if err != nil {
		return nil, fmt.Errorf("failed to open socket: %v", err)
	}
	defer sock.Close()

	if err := sock.SetBPFFilter(netutil.BPFFilterARP()); err != nil {
		return nil, fmt.Errorf("failed to set BPF filter: %v", err)
	}

	result := NewARPResult()
	result.within = subnets
	done := make(chan struct{})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		readARPResponses(sock, result, done)
	}()

	sleepContext(ctx, 100*time.Millisecond)

	// ARP is L2-local: only scan subnets we are directly attached to, and always
	// use our real source IP. Never synthesize a foreign in-subnet source - that
	// is indistinguishable from ARP spoofing and trips Dynamic ARP Inspection.
	// Remote subnets are handled separately via routed L3 probes.
	var targets []net.IP
	for _, subnet := range subnets {
		if localIP == nil || !subnet.Contains(localIP) {
			continue
		}
		targets = append(targets, netutil.ExpandCIDR(subnet)...)
	}
	targets = resolveGatewaysViaKernel(iface, netutil.FilterExcluded(targets), result)
	if len(targets) == 0 {
		close(done)
		wg.Wait()
		return result, nil
	}

	send := func(ip net.IP) { sendARPRequest(sock, iface, askingFrom(localIP, ip), localMAC, ip) }

	// Round 1: full sweep (globally rate-limited to stay under DAI thresholds)
	sendEach(ctx, targets, send)
	sleepContext(ctx, timeout)

	// Rounds 2-3: retry missing IPs
	for retry := 0; retry < 2 && ctx.Err() == nil; retry++ {
		var missing []net.IP
		result.Mu.Lock()
		for _, ip := range targets {
			if _, ok := result.Entries[ip.String()]; !ok {
				missing = append(missing, ip)
			}
		}
		result.Mu.Unlock()

		if len(missing) == 0 {
			break
		}

		sendEach(ctx, missing, send)
		sleepContext(ctx, 2*time.Second)
	}

	close(done)
	wg.Wait()
	if ctx.Err() != nil {
		return result, nil
	}

	// Phase 3: ICMP fallback for hosts that didn't respond to ARP
	var finalMissing []net.IP
	result.Mu.Lock()
	for _, ip := range targets {
		if _, ok := result.Entries[ip.String()]; !ok {
			finalMissing = append(finalMissing, ip)
		}
	}
	result.Mu.Unlock()

	if len(finalMissing) > 0 {
		// Collect known gateway MACs to exclude from ICMP fallback results.
		// When a host doesn't respond to ARP directly, the ICMP reply arrives
		// via the gateway, so the Ethernet source MAC is the gateway's MAC,
		// not the actual host's MAC.
		gwMACs := make(map[string]bool)
		// Exclude our own MAC (ICMP replies from self or reflected traffic)
		gwMACs[localMAC.String()] = true
		result.Mu.Lock()
		for _, sn := range subnets {
			for _, gwSuffix := range []byte{1, 254} {
				gwIP := make(net.IP, 4)
				copy(gwIP, sn.IP.To4())
				gwIP[3] = gwSuffix
				if macs, ok := result.Entries[gwIP.String()]; ok {
					for _, m := range macs {
						gwMACs[m.String()] = true
					}
				}
			}
		}
		result.Mu.Unlock()
		icmpFallbackScan(ctx, iface, localIP, localMAC, subnets, finalMissing, result, gwMACs)
	}

	return result, nil
}

// ProbeIPs sends ARP requests for a small set of IPs and returns observed MACs per IP.
// Used for quick re-verification of conflicts and host liveness. Once ctx is
// done it sends nothing more and returns what has answered so far.
func ProbeIPs(ctx context.Context, iface *net.Interface, localIP net.IP, localMAC net.HardwareAddr, subnets []*net.IPNet, ips []net.IP, timeout time.Duration) (*ARPResult, error) {
	if len(ips) == 0 {
		return NewARPResult(), nil
	}

	sock, err := netutil.NewRawSocket(iface.Name)
	if err != nil {
		return nil, fmt.Errorf("failed to open socket: %v", err)
	}
	defer sock.Close()

	if err := sock.SetBPFFilter(netutil.BPFFilterARP()); err != nil {
		return nil, fmt.Errorf("failed to set BPF filter: %v", err)
	}

	result := NewARPResult()
	result.within = subnets
	done := make(chan struct{})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		readARPResponses(sock, result, done)
	}()

	sleepContext(ctx, 50*time.Millisecond)

	// Only ARP-probe IPs in a subnet we are attached to, always with our real
	// source IP. Remote IPs cannot be reached by ARP and must never be spoofed.
	attached := func(ip net.IP) bool {
		for _, sn := range subnets {
			if sn.Contains(ip) && localIP != nil && sn.Contains(localIP) {
				return true
			}
		}
		return false
	}
	var localIPs []net.IP
	for _, ip := range ips {
		if attached(ip) {
			localIPs = append(localIPs, ip)
		}
	}
	localIPs = resolveGatewaysViaKernel(iface, netutil.FilterExcluded(localIPs), result)
	if len(localIPs) == 0 {
		close(done)
		wg.Wait()
		return result, nil
	}

	send := func(ip net.IP) { sendARPRequest(sock, iface, askingFrom(localIP, ip), localMAC, ip) }

	// Round 1: full sweep (rate-limited)
	sendEach(ctx, localIPs, send)
	sleepContext(ctx, timeout)

	// Rounds 2-3: retry only missing IPs
	for retry := 0; retry < 2 && ctx.Err() == nil; retry++ {
		var missing []net.IP
		for _, ip := range localIPs {
			if !result.heardFromOther(ip, localMAC) {
				missing = append(missing, ip)
			}
		}

		if len(missing) == 0 {
			break
		}

		sendEach(ctx, missing, send)
		sleepContext(ctx, timeout)
	}

	close(done)
	wg.Wait()
	return result, nil
}

// arpAcquire waits for a token of the global ARP limit and reports whether
// ctx was done before or while it waited; a done ctx takes no token. A
// variable so tests can count the tokens taken.
var arpAcquire = netutil.ARPAcquireContext

// sendEach hands the addresses to send one at a time, each after a token of
// the global ARP limit, and stops once ctx is done. It reports whether it got
// through them all.
func sendEach(ctx context.Context, ips []net.IP, send func(net.IP)) bool {
	for _, ip := range ips {
		if netutil.LeftScan(ip) {
			if ctx.Err() != nil {
				return false
			}
			continue
		}
		if arpAcquire(ctx) != nil {
			return false
		}
		send(ip)
	}
	return true
}

// sleepContext waits for d or until ctx is done, and reports whether it
// waited the whole of d.
func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// resolveGatewaysViaKernel takes the gateways out of targets and records
// them in result from the kernel's neighbour table instead (see
// netutil.IsGateway for why the scanner must not ARP a gateway itself).
// It returns the targets left to ARP.
func resolveGatewaysViaKernel(iface *net.Interface, targets []net.IP, result *ARPResult) []net.IP {
	rest := targets[:0:0]
	for _, ip := range targets {
		if !netutil.IsGateway(ip) {
			rest = append(rest, ip)
			continue
		}
		if mac := netutil.ResolveViaKernel(ip, iface.Name); mac != nil {
			result.Add(ip, mac)
		}
	}
	return rest
}

// heardFromOther reports whether a MAC other than ours was heard at ip. What
// this machine's kernel sends from its own address is heard as well, and is no
// answer of another device that uses it.
func (r *ARPResult) heardFromOther(ip net.IP, ours ...net.HardwareAddr) bool {
	r.Mu.Lock()
	defer r.Mu.Unlock()
	return slices.ContainsFunc(r.Entries[ip.String()], func(m net.HardwareAddr) bool {
		return !slices.ContainsFunc(ours, func(o net.HardwareAddr) bool { return bytes.Equal(m, o) })
	})
}

// askingFrom is the sender address of an ARP request for target: none for our
// own address (an RFC 5227 probe), which another device that uses it answers.
// Asked from the address itself, it takes the request for its own.
func askingFrom(localIP, target net.IP) net.IP {
	if target.Equal(localIP) {
		return net.IPv4zero
	}
	return localIP
}

func sendARPRequest(sock *netutil.RawSocket, iface *net.Interface, srcIP net.IP, srcMAC net.HardwareAddr, dstIP net.IP) error {
	// The last check before a request leaves: the scan exclusion list may
	// have changed since the targets were picked.
	if netutil.Excluded(dstIP) || netutil.SourceGone(srcIP) {
		return nil
	}
	eth := layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}

	arp := layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   srcMAC,
		SourceProtAddress: srcIP.To4(),
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    dstIP.To4(),
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	if err := gopacket.SerializeLayers(buf, opts, &eth, &arp); err != nil {
		return err
	}

	return sock.WritePacket(buf.Bytes())
}

func readARPResponses(sock *netutil.RawSocket, result *ARPResult, done <-chan struct{}) {
	for {
		select {
		case <-done:
			return
		default:
		}

		data, err := sock.ReadPacket()
		if err != nil {
			select {
			case <-done:
				return
			default:
				continue
			}
		}
		if data == nil {
			continue
		}

		packet := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)

		arpLayer := packet.Layer(layers.LayerTypeARP)
		if arpLayer == nil {
			continue
		}

		arp, ok := arpLayer.(*layers.ARP)
		if !ok {
			continue
		}

		senderIP := net.IP(arp.SourceProtAddress).To4()
		senderMAC := net.HardwareAddr(arp.SourceHwAddress)

		if senderIP == nil || senderIP.IsUnspecified() {
			continue
		}

		netutil.HeardMAC(senderIP, senderMAC)

		switch arp.Operation {
		case layers.ARPReply:
			result.Add(senderIP, senderMAC)
		case layers.ARPRequest:
			// Passive detection: sender is claiming its IP
			if !senderIP.Equal(net.IPv4zero) {
				result.Add(senderIP, senderMAC)
			}
		}
	}
}

// icmpFallbackScan sends ICMP echo requests to hosts that didn't respond to ARP
// and captures any resulting traffic in promiscuous mode to extract their MACs.
func icmpFallbackScan(ctx context.Context, iface *net.Interface, localIP net.IP, localMAC net.HardwareAddr, subnets []*net.IPNet, missing []net.IP, result *ARPResult, gwMACs map[string]bool) {
	missing = netutil.FilterExcluded(missing)
	if len(missing) == 0 {
		return
	}

	logx.Infof("ICMP fallback scan: %d unresponsive IPs", len(missing))

	sock, err := netutil.NewRawSocket(iface.Name)
	if err != nil {
		logx.Errorf("ICMP fallback socket error: %v", err)
		return
	}
	defer sock.Close()
	// No BPF filter - capture all traffic in promiscuous mode

	// The reader goroutine deletes from missingSet while round 2 below reads
	// it; an unguarded map hit from both sides is a fatal runtime error.
	var missingMu sync.Mutex
	missingSet := make(map[string]bool)
	for _, ip := range missing {
		missingSet[ip.String()] = true
	}
	// takeMissing reports whether ip was still missing and marks it found.
	takeMissing := func(ip string) bool {
		missingMu.Lock()
		defer missingMu.Unlock()
		if !missingSet[ip] {
			return false
		}
		delete(missingSet, ip)
		return true
	}
	isMissing := func(ip string) bool {
		missingMu.Lock()
		defer missingMu.Unlock()
		return missingSet[ip]
	}

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)

	// Reader: capture any Ethernet frame from missing targets
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}

			data, err := sock.ReadPacket()
			if err != nil || data == nil {
				select {
				case <-done:
					return
				default:
					continue
				}
			}

			if len(data) < 14 {
				continue
			}

			etherType := uint16(data[12])<<8 | uint16(data[13])

			switch etherType {
			case 0x0800: // IPv4
				if len(data) < 34 {
					continue
				}
				srcIP := make(net.IP, 4)
				copy(srcIP, data[26:30])
				srcMAC := net.HardwareAddr(data[6:12])
				if gwMACs[srcMAC.String()] {
					continue
				}
				if takeMissing(srcIP.String()) {
					result.Add(srcIP, append(net.HardwareAddr(nil), srcMAC...))
				}
			case 0x0806: // ARP
				if len(data) < 42 {
					continue
				}
				senderIP := make(net.IP, 4)
				copy(senderIP, data[28:32])
				senderMAC := net.HardwareAddr(data[22:28])
				if gwMACs[senderMAC.String()] {
					continue
				}
				if takeMissing(senderIP.String()) {
					result.Add(senderIP, append(net.HardwareAddr(nil), senderMAC...))
				}
			}
		}
	}()

	broadcastMAC := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	echo := func(ip net.IP) { sendICMPEcho(sock, localIP, localMAC, broadcastMAC, ip) }

	// Round 1: send ICMP echo via broadcast MAC (rate-limited, real source IP)
	sendEach(ctx, missing, echo)
	sleepContext(ctx, 3*time.Second)

	// Round 2: retry remaining via broadcast MAC
	var stillMissing []net.IP
	for _, ip := range missing {
		if isMissing(ip.String()) {
			stillMissing = append(stillMissing, ip)
		}
	}

	if len(stillMissing) > 0 && ctx.Err() == nil {
		sendEach(ctx, stillMissing, echo)
		sleepContext(ctx, 2*time.Second)
	}

	close(done)
	wg.Wait()

	found := len(missing) - len(missingSet)
	if found > 0 {
		logx.Infof("ICMP fallback: %d additional hosts found", found)
	}
}

// sendICMPEcho sends a raw ICMP echo request at the Ethernet level.
func sendICMPEcho(sock *netutil.RawSocket, srcIP net.IP, srcMAC, dstMAC net.HardwareAddr, dstIP net.IP) error {
	if netutil.Excluded(dstIP) || netutil.SourceGone(srcIP) {
		return nil
	}
	eth := layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}

	ipLayer := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolICMPv4,
		SrcIP:    srcIP,
		DstIP:    dstIP,
	}

	icmpLayer := &layers.ICMPv4{
		TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0),
		Id:       0xBEEF,
		Seq:      1,
	}

	payload := gopacket.Payload([]byte("netfinder"))

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	if err := gopacket.SerializeLayers(buf, opts, &eth, ipLayer, icmpLayer, payload); err != nil {
		return err
	}

	return sock.WritePacket(buf.Bytes())
}
