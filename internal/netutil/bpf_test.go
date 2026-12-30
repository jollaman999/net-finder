package netutil

import (
	"encoding/binary"
	"net"
	"testing"

	"golang.org/x/net/bpf"
)

// etherFrame is an Ethernet header with the given EtherType and body, padded
// to the 60 bytes a NIC hands up at least.
func etherFrame(etherType uint16, body []byte) []byte {
	b := make([]byte, 12, 60)
	b = binary.BigEndian.AppendUint16(b, etherType)
	b = append(b, body...)
	for len(b) < 60 {
		b = append(b, 0)
	}
	return b
}

// ipv4Body is an IPv4 header with optLen bytes of options, then l4.
func ipv4Body(proto byte, optLen int, l4 []byte) []byte {
	h := make([]byte, 20+optLen)
	h[0] = 0x40 | byte(len(h)/4)
	binary.BigEndian.PutUint16(h[2:], uint16(len(h)+len(l4)))
	h[8], h[9] = 255, proto
	copy(h[12:], net.IPv4(192, 0, 2, 2).To4())
	copy(h[16:], net.IPv4(192, 0, 2, 255).To4())
	return append(h, l4...)
}

func ipv6Body(next byte, l4 []byte) []byte {
	h := make([]byte, 40)
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:], uint16(len(l4)))
	h[6], h[7] = next, 255
	copy(h[8:], net.ParseIP("2001:db8::2"))
	copy(h[24:], net.ParseIP("2001:db8::ff"))
	return append(h, l4...)
}

func udpTo(dst uint16) []byte { return ports(40000, dst) }

// ports is the start of a UDP or TCP segment: both have the ports first.
func ports(src, dst uint16) []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[0:], src)
	binary.BigEndian.PutUint16(b[2:], dst)
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	return b
}

func icmp6(typ byte) []byte {
	b := make([]byte, 24)
	b[0] = typ
	return etherFrame(0x86DD, ipv6Body(58, b))
}

// sentTo is a frame of 802.3 length 46 to the given MAC.
func sentTo(mac ...byte) []byte {
	b := etherFrame(46, make([]byte, 46))
	copy(b, mac)
	return b
}

// Every filter runs in the bpf VM against frames it must pass and frames it
// must drop. A wrong jump offset passes every frame of another EtherType to
// the listener without any error, as the NDP, HSRPv6 and VRRP dual filters did.
func TestFilters(t *testing.T) {
	const synPort = 40123
	// byte20 is a frame of another EtherType holding 17 (UDP) or 112 (VRRP)
	// where the IPv6 next header would be, and the HSRP port where the UDP
	// destination port would be.
	byte20 := func(v byte) []byte {
		b := make([]byte, 46)
		b[6] = v
		binary.BigEndian.PutUint16(b[42:], 2029)
		return etherFrame(0x88b5, b)
	}
	frames := map[string][]byte{
		"hsrp4":         etherFrame(0x0800, ipv4Body(17, 0, udpTo(1985))),
		"hsrp4 options": etherFrame(0x0800, ipv4Body(17, 8, udpTo(1985))),
		"hsrp6":         etherFrame(0x86DD, ipv6Body(17, udpTo(2029))),
		"hsrp6 1985":    etherFrame(0x86DD, ipv6Body(17, udpTo(1985))),
		"udp4 2029":     etherFrame(0x0800, ipv4Body(17, 0, udpTo(2029))),
		"udp4 53":       etherFrame(0x0800, ipv4Body(17, 0, udpTo(53))),
		"udp6 53":       etherFrame(0x86DD, ipv6Body(17, udpTo(53))),
		"tcp4 1985":     etherFrame(0x0800, ipv4Body(6, 0, udpTo(1985))),
		"tcp6 2029":     etherFrame(0x86DD, ipv6Body(6, udpTo(2029))),
		"vrrp4":         etherFrame(0x0800, ipv4Body(112, 0, make([]byte, 12))),
		"vrrp6":         etherFrame(0x86DD, ipv6Body(112, make([]byte, 24))),
		"rs":            icmp6(133),
		"ra":            icmp6(134),
		"ns":            icmp6(135),
		"na":            icmp6(136),
		"redirect":      icmp6(137),
		"echo reply6":   icmp6(129),
		"na cut":        icmp6(136)[:54],
		"icmp4 136":     etherFrame(0x0800, ipv4Body(1, 0, []byte{136, 0, 0, 0})),
		"dhcp4 offer":   etherFrame(0x0800, ipv4Body(17, 0, ports(67, 68))),
		"dhcp4 request": etherFrame(0x0800, ipv4Body(17, 8, ports(68, 67))),
		"dhcp4 to 68":   etherFrame(0x0800, ipv4Body(17, 0, udpTo(68))),
		"dhcp4 to 67":   etherFrame(0x0800, ipv4Body(17, 0, udpTo(67))),
		"udp6 67 68":    etherFrame(0x86DD, ipv6Body(17, ports(67, 68))),
		"tcp4 67 68":    etherFrame(0x0800, ipv4Body(6, 0, ports(67, 68))),
		"dhcp6 answer":  etherFrame(0x86DD, ipv6Body(17, ports(547, 546))),
		"dhcp6 solicit": etherFrame(0x86DD, ipv6Body(17, ports(546, 547))),
		"dhcp6 to 546":  etherFrame(0x86DD, ipv6Body(17, udpTo(546))),
		"udp4 547 546":  etherFrame(0x0800, ipv4Body(17, 0, ports(547, 546))),
		"tcp6 547 546":  etherFrame(0x86DD, ipv6Body(6, ports(547, 546))),
		"cdp":           sentTo(0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc),
		"pvst":          sentTo(0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd),
		"stp":           sentTo(0x01, 0x80, 0xc2, 0x00, 0x00, 0x00),
		"syn4":          etherFrame(0x0800, ipv4Body(6, 0, ports(443, synPort))),
		"syn4 options":  etherFrame(0x0800, ipv4Body(6, 8, ports(443, synPort))),
		"syn4 from":     etherFrame(0x0800, ipv4Body(6, 0, ports(synPort, 443))),
		"udp4 synport":  etherFrame(0x0800, ipv4Body(17, 0, ports(443, synPort))),
		"syn6":          etherFrame(0x86DD, ipv6Body(6, ports(443, synPort))),
		"syn6 from":     etherFrame(0x86DD, ipv6Body(6, ports(synPort, 443))),
		"udp6 synport":  etherFrame(0x86DD, ipv6Body(17, ports(443, synPort))),
		"arp":           etherFrame(0x0806, make([]byte, 28)),
		"lldp":          etherFrame(0x88CC, make([]byte, 46)),
		"other 17":      byte20(17),
		"other 112":     byte20(112),
		"short":         {1, 2, 3},
		"ipv4 cut":      etherFrame(0x0800, ipv4Body(17, 0, udpTo(1985)))[:30],
		"ipv6 cut":      etherFrame(0x86DD, ipv6Body(17, udpTo(2029)))[:55],
	}
	filters := []struct {
		name string
		prog []bpf.RawInstruction
		pass []string
	}{
		{"HSRP", BPFFilterHSRP(), []string{"hsrp4", "hsrp4 options"}},
		{"HSRPv6", BPFFilterHSRPv6(), []string{"hsrp6", "hsrp6 1985"}},
		{"HSRPDual", BPFFilterHSRPDual(), []string{"hsrp4", "hsrp4 options", "hsrp6", "hsrp6 1985"}},
		{"VRRP", BPFFilterVRRP(), []string{"vrrp4"}},
		{"VRRPv6", BPFFilterVRRPv6(), []string{"vrrp6"}},
		{"VRRPDual", BPFFilterVRRPDual(), []string{"vrrp4", "vrrp6"}},
		{"LLDP", BPFFilterLLDP(), []string{"lldp"}},
		{"ARP", BPFFilterARP(), []string{"arp"}},
		{"CDP", BPFFilterCDP(), []string{"cdp"}},
		{"DHCP", BPFFilterDHCP(), []string{"dhcp4 offer", "dhcp4 request", "dhcp4 to 67", "dhcp4 to 68"}},
		{"DHCPv6", BPFFilterDHCPv6(), []string{"dhcp6 answer", "dhcp6 solicit", "dhcp6 to 546"}},
		{"ICMPv6", BPFFilterICMPv6(), []string{"rs", "ra", "ns", "na", "redirect", "echo reply6", "na cut"}},
		{"NDP", BPFFilterNDP(), []string{"ns", "na"}},
		{"TCPToPort", BPFFilterTCPToPort(synPort), []string{"syn4", "syn4 options"}},
		{"TCP6ToPort", BPFFilterTCP6ToPort(synPort), []string{"syn6"}},
	}
	for _, f := range filters {
		t.Run(f.name, func(t *testing.T) {
			instrs, ok := bpf.Disassemble(f.prog)
			if !ok || len(instrs) == 0 {
				t.Fatalf("filter does not disassemble: %v", instrs)
			}
			vm, err := bpf.NewVM(instrs)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]bool{}
			for _, n := range f.pass {
				want[n] = true
			}
			for name, frame := range frames {
				n, err := vm.Run(frame)
				if err != nil {
					t.Fatal(err)
				}
				if got := n > 0; got != want[name] {
					t.Errorf("%s: passed = %v, want %v", name, got, want[name])
				}
			}
		})
	}
}
