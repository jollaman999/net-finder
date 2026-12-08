package main

import (
	"bytes"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/dns/dnsmessage"

	"net-finder/internal/agentproto"
)

func TestBuildARPRequest(t *testing.T) {
	f := buildARPRequest(macA, net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.77"))
	if len(f) != 60 {
		t.Fatalf("length %d", len(f))
	}
	if !bytes.Equal(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) || !bytes.Equal(f[6:12], macA) {
		t.Fatalf("ethernet header % x", f[0:14])
	}
	if !bytes.Equal(f[14+24:14+28], []byte{192, 0, 2, 77}) {
		t.Fatalf("target % x", f[14+24:14+28])
	}
	// Read back, the request tells of its sender and is not a reply.
	check(t, "own request", parseFrame(f), []sighting{want("192.0.2.10", macA, agentproto.ViaARP, "")})
}

func TestBuildNBStatQuery(t *testing.T) {
	q := buildNBStatQuery(0x1337)
	exp := []byte{0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32, 'C', 'K'}
	for i := 0; i < 15; i++ {
		exp = append(exp, 'A', 'A')
	}
	exp = append(exp, 0, 0, 0x21, 0, 1)
	if !bytes.Equal(q, exp) {
		t.Fatalf("got  % x\nwant % x", q, exp)
	}
}

func TestBuildMDNSReverseQuery(t *testing.T) {
	// The names are put together here so that no address is written out
	// backwards in the source.
	nibbles := strings.Join(strings.Split("1200000000000000000000008bd01002", ""), ".")
	for ip, name := range map[string]string{
		"192.0.2.20":   fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", 20, 2, 0, 192),
		"2001:db8::21": nibbles + ".ip6.arpa.",
	} {
		var p dnsmessage.Parser
		if _, err := p.Start(buildMDNSReverseQuery(net.ParseIP(ip))); err != nil {
			t.Fatal(err)
		}
		q, err := p.Question()
		if err != nil {
			t.Fatal(err)
		}
		if q.Name.String() != name || q.Type != dnsmessage.TypePTR || q.Class != 0x8001 {
			t.Fatalf("%s: question %v", ip, q)
		}
	}
}

func TestSweepRange(t *testing.T) {
	cases := []struct {
		cidr   string
		max    int
		lo, hi string
		count  uint32
		swept  bool
	}{
		{"192.0.2.10/24", 16, "192.0.2.1", "192.0.2.254", 254, true},
		{"198.51.100.4/31", 16, "198.51.100.4", "198.51.100.5", 2, true},
		{"198.51.100.4/32", 16, "", "", 0, false},
		{"192.0.2.10/16", 16, "", "", 65534, true},
		{"192.0.2.10/15", 16, "", "", 0, false},
		{"192.0.2.10/24", 25, "", "", 0, false},
		{"2001:db8::1/64", 16, "", "", 0, false},
	}
	for _, c := range cases {
		ip, n, _ := net.ParseCIDR(c.cidr)
		if v4 := ip.To4(); v4 != nil {
			n.IP = v4
		}
		lo, hi, ok := sweepRange(n, c.max)
		if ok != c.swept {
			t.Fatalf("%s max /%d: swept %v", c.cidr, c.max, ok)
		}
		if !ok {
			continue
		}
		if hi-lo+1 != c.count {
			t.Fatalf("%s: %d addresses, want %d", c.cidr, hi-lo+1, c.count)
		}
		if c.lo != "" && (uint32IP(lo).String() != c.lo || uint32IP(hi).String() != c.hi) {
			t.Fatalf("%s: %s - %s", c.cidr, uint32IP(lo), uint32IP(hi))
		}
		ones, _ := n.Mask.Size()
		if !n.Contains(uint32IP(lo)) || !n.Contains(uint32IP(hi)) || ones < 31 && uint32IP(lo).Equal(n.IP.Mask(n.Mask)) {
			t.Fatalf("%s: %s - %s is not inside the subnet without its network address", c.cidr, uint32IP(lo), uint32IP(hi))
		}
	}
}

func TestLimiterSpacing(t *testing.T) {
	var l limiter
	now := time.Unix(1000, 0)
	for i, exp := range []time.Duration{0, 100 * time.Millisecond, 200 * time.Millisecond} {
		if got := l.reserve(now, 10); got != exp {
			t.Fatalf("send %d: wait %v, want %v", i, got, exp)
		}
	}
	// A long idle stretch gives no burst: the next two are a slot apart.
	later := now.Add(time.Minute)
	if got := l.reserve(later, 10); got != 0 {
		t.Fatalf("after idle: wait %v", got)
	}
	if got := l.reserve(later, 10); got != 100*time.Millisecond {
		t.Fatalf("second after idle: wait %v", got)
	}
	// A new rate applies to the next slot.
	if got := l.reserve(later, 1); got != 200*time.Millisecond {
		t.Fatalf("rate change: wait %v", got)
	}
	if got := l.reserve(later, 1); got != 1200*time.Millisecond {
		t.Fatalf("at the new rate: wait %v", got)
	}
}

// The listener's socket filter takes the frames the parsers read and
// leaves the rest in the kernel.
func TestListenFilter(t *testing.T) {
	vm, err := bpf.NewVM(listenFilter())
	if err != nil {
		t.Fatal(err)
	}
	icmp6 := func(typ byte) []byte {
		b := make([]byte, 24)
		b[0] = typ
		return b
	}
	frag := udp4("192.0.2.20", "192.0.2.255", 5353, 5353, []byte("x"), 0)
	frag[6] = 0x20 // more fragments
	tcp := udp4("192.0.2.20", "192.0.2.10", 40000, 137, []byte("x"), 0)
	tcp[9] = 6
	cases := []struct {
		name  string
		frame []byte
		take  bool
	}{
		{"arp", ether(macA, etherARP, arpPacket(1, macA, "192.0.2.5", "192.0.2.1")), true},
		{"mdns", ether(macA, etherIPv4, udp4("192.0.2.20", "192.0.2.255", 5353, 5353, []byte("x"), 0)), true},
		{"dhcp", ether(macA, etherIPv4, udp4("0.0.0.0", "255.255.255.255", 68, 67, []byte("x"), 0)), true},
		{"nbns with ip options", ether(macA, etherIPv4, udp4("192.0.2.30", "192.0.2.255", 40000, 137, []byte("x"), 3)), true},
		{"llmnr answer", ether(macA, etherIPv4, udp4("192.0.2.60", "192.0.2.10", 5355, 50000, []byte("x"), 0)), true},
		{"dns", ether(macA, etherIPv4, udp4("192.0.2.1", "192.0.2.10", 53, 50000, []byte("x"), 0)), false},
		{"fragment", ether(macA, etherIPv4, frag), false},
		{"tcp", ether(macA, etherIPv4, tcp), false},
		{"neighbour solicitation", ether(macA, etherIPv6, ip6("2001:db8::5", "ff02::1:ff00:1", 58, icmp6(135))), true},
		{"router advertisement", ether(macA, etherIPv6, ip6("fe80::1", "ff02::1", 58, icmp6(134))), true},
		{"router solicitation", ether(macA, etherIPv6, ip6("fe80::5", "ff02::2", 58, icmp6(133))), false},
		{"echo", ether(macA, etherIPv6, ip6("2001:db8::5", "2001:db8::1", 58, icmp6(128))), false},
		{"mdns over ipv6", ether(macA, etherIPv6, ip6("fe80::5", "ff02::fb", 17, udpOnly(5353, 5353, []byte("x")))), true},
		{"dhcpv6", ether(macA, etherIPv6, ip6("fe80::5", "ff02::1:2", 17, udpOnly(546, 547, []byte("x")))), false},
		{"vlan", ether(macA, 0x8100, make([]byte, 60)), false},
	}
	for _, c := range cases {
		n, err := vm.Run(c.frame)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (n > 0) != c.take {
			t.Errorf("%s: taken %v, want %v", c.name, n > 0, c.take)
		}
	}
}
