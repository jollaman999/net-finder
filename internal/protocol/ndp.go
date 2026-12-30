package protocol

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/netutil"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// NDPResult holds NDP scan results: IP -> list of MACs
type NDPResult struct {
	Entries map[string][]net.HardwareAddr
	Mu      sync.Mutex
	// within, when not nil, holds the prefixes the sweep covers: an address
	// that is neither in them nor link-local is not recorded.
	within []*net.IPNet
}

func NewNDPResult() *NDPResult {
	return &NDPResult{
		Entries: make(map[string][]net.HardwareAddr),
	}
}

func (r *NDPResult) Add(ip net.IP, mac net.HardwareAddr) {
	if r.within != nil && !ip.IsLinkLocalUnicast() && !inSubnets(r.within, ip) {
		return
	}
	r.Mu.Lock()
	defer r.Mu.Unlock()
	addAnswer(r.Entries, ip, mac, maxNDPAddrs)
}

// NDPScan discovers IPv6 hosts by sending ICMPv6 Echo Request to ff02::1
// (all-nodes multicast) and collecting responses. Once ctx is done it sends
// nothing more and returns what has answered so far.
func NDPScan(ctx context.Context, iface *net.Interface, localIPv6 net.IP, localMAC net.HardwareAddr,
	subnets []*net.IPNet, timeout time.Duration) (*NDPResult, error) {
	return NDPScanFrom(ctx, iface, []net.IP{localIPv6}, localMAC, subnets, timeout)
}

// NDPScanFrom is NDPScan with the all-nodes echo sent from each of the
// given source addresses. A node answers a multicast echo from the address
// that matches the source's scope, so an echo from a link-local address is
// answered from link-local addresses only, and global addresses show up only
// for an echo from a global one.
func NDPScanFrom(ctx context.Context, iface *net.Interface, sources []net.IP, localMAC net.HardwareAddr,
	subnets []*net.IPNet, timeout time.Duration) (*NDPResult, error) {

	sock, err := netutil.NewRawSocket(iface.Name)
	if err != nil {
		return nil, fmt.Errorf("failed to open NDP socket: %v", err)
	}
	defer sock.Close()

	if err := sock.SetBPFFilter(netutil.BPFFilterICMPv6()); err != nil {
		return nil, fmt.Errorf("failed to set NDP BPF filter: %v", err)
	}

	result := NewNDPResult()
	result.within = subnets
	done := make(chan struct{})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		readNDPResponses(sock, result, localMAC, done)
	}()

	sleepContext(ctx, 100*time.Millisecond)

	// Send ICMPv6 Echo Request to ff02::1 (all-nodes multicast)
	allNodesMAC := net.HardwareAddr{0x33, 0x33, 0x00, 0x00, 0x00, 0x01}
	allNodesIP := net.ParseIP("ff02::1")

	var srcIPs []net.IP
	for _, ip := range sources {
		if ip != nil && !slices.ContainsFunc(srcIPs, ip.Equal) {
			srcIPs = append(srcIPs, ip)
		}
	}
	if len(srcIPs) == 0 {
		// Use link-local from interface if no global
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok && ipnet.IP.To4() == nil && ipnet.IP.IsLinkLocalUnicast() {
				srcIPs = append(srcIPs, ipnet.IP)
				break
			}
		}
	}
	if len(srcIPs) == 0 {
		close(done)
		wg.Wait()
		return nil, fmt.Errorf("no IPv6 address found")
	}

	// Round 1: multicast ping
	for _, srcIP := range srcIPs {
		if ctx.Err() != nil {
			break
		}
		if err := sendICMPv6Echo(sock, srcIP, localMAC, allNodesMAC, allNodesIP); err != nil {
			logx.Warnf("NDP multicast send from %s failed: %v", srcIP, err)
		}
	}

	// Round 2: retry
	if sleepContext(ctx, timeout) {
		for _, srcIP := range srcIPs {
			if ctx.Err() != nil {
				break
			}
			if err := sendICMPv6Echo(sock, srcIP, localMAC, allNodesMAC, allNodesIP); err != nil {
				logx.Errorf("NDP multicast retry from %s failed: %v", srcIP, err)
			}
		}
		sleepContext(ctx, 2*time.Second)
	}

	close(done)
	wg.Wait()

	return result, nil
}

func sendICMPv6Echo(sock *netutil.RawSocket, srcIP net.IP, srcMAC, dstMAC net.HardwareAddr, dstIP net.IP) error {
	if netutil.SourceGone(srcIP) {
		return nil
	}
	eth := layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeIPv6,
	}

	ipv6 := &layers.IPv6{
		Version:    6,
		HopLimit:   255,
		SrcIP:      srcIP,
		DstIP:      dstIP,
		NextHeader: layers.IPProtocolICMPv6,
	}

	icmpv6 := &layers.ICMPv6{
		TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0),
	}
	icmpv6.SetNetworkLayerForChecksum(ipv6)

	echo := &layers.ICMPv6Echo{
		Identifier: 0xBEEF,
		SeqNumber:  1,
	}

	payload := gopacket.Payload([]byte("netfinder"))

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	if err := gopacket.SerializeLayers(buf, opts, &eth, ipv6, icmpv6, echo, payload); err != nil {
		return err
	}

	return sock.WritePacket(buf.Bytes())
}

func readNDPResponses(sock *netutil.RawSocket, result *NDPResult, localMAC net.HardwareAddr, done <-chan struct{}) {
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

		ethLayer := packet.Layer(layers.LayerTypeEthernet)
		if ethLayer == nil {
			continue
		}
		eth := ethLayer.(*layers.Ethernet)

		// Skip our own packets
		if eth.SrcMAC.String() == localMAC.String() {
			continue
		}

		ip6Layer := packet.Layer(layers.LayerTypeIPv6)
		if ip6Layer == nil {
			continue
		}
		ip6 := ip6Layer.(*layers.IPv6)

		icmpLayer := packet.Layer(layers.LayerTypeICMPv6)
		if icmpLayer == nil {
			continue
		}
		icmp := icmpLayer.(*layers.ICMPv6)

		switch icmp.TypeCode.Type() {
		case layers.ICMPv6TypeEchoReply:
			// Echo reply: source IP responded
			srcIP := make(net.IP, len(ip6.SrcIP))
			copy(srcIP, ip6.SrcIP)
			srcMAC := make(net.HardwareAddr, len(eth.SrcMAC))
			copy(srcMAC, eth.SrcMAC)
			result.Add(srcIP, srcMAC)

		case layers.ICMPv6TypeNeighborAdvertisement:
			// NA: extract target IP from ICMPv6 payload
			naLayer := packet.Layer(layers.LayerTypeICMPv6NeighborAdvertisement)
			if naLayer != nil {
				na := naLayer.(*layers.ICMPv6NeighborAdvertisement)
				targetIP := make(net.IP, len(na.TargetAddress))
				copy(targetIP, na.TargetAddress)
				srcMAC := make(net.HardwareAddr, len(eth.SrcMAC))
				copy(srcMAC, eth.SrcMAC)
				result.Add(targetIP, srcMAC)
			}

		case layers.ICMPv6TypeNeighborSolicitation:
			// NS: sender is advertising its own IP
			srcIP := ip6.SrcIP
			if !srcIP.IsUnspecified() {
				ipCopy := make(net.IP, len(srcIP))
				copy(ipCopy, srcIP)
				srcMAC := make(net.HardwareAddr, len(eth.SrcMAC))
				copy(srcMAC, eth.SrcMAC)
				result.Add(ipCopy, srcMAC)
			}
		}
	}
}

// SolicitedNodeMulticast computes the solicited-node multicast address for an IPv6 address.
func SolicitedNodeMulticast(ip net.IP) net.IP {
	ip = ip.To16()
	if ip == nil {
		return nil
	}
	return net.IP{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff, ip[13], ip[14], ip[15]}
}

// SolicitedNodeMAC computes the multicast MAC for a solicited-node multicast address.
func SolicitedNodeMAC(ip net.IP) net.HardwareAddr {
	ip = ip.To16()
	if ip == nil {
		return nil
	}
	return net.HardwareAddr{0x33, 0x33, 0xff, ip[13], ip[14], ip[15]}
}
