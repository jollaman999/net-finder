package main

import (
	"encoding/binary"
	"net"
	"reflect"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"net-finder/internal/agentproto"
)

var (
	macA = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0a}
	macB = net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0b}
)

func ether(src net.HardwareAddr, typ uint16, payload []byte) []byte {
	f := make([]byte, 14, 14+len(payload))
	copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(f[6:12], src)
	binary.BigEndian.PutUint16(f[12:14], typ)
	return append(f, payload...)
}

func arpPacket(op uint16, sha net.HardwareAddr, spa, tpa string) []byte {
	a := make([]byte, 28)
	binary.BigEndian.PutUint16(a[0:2], 1)
	binary.BigEndian.PutUint16(a[2:4], etherIPv4)
	a[4], a[5] = 6, 4
	binary.BigEndian.PutUint16(a[6:8], op)
	copy(a[8:14], sha)
	copy(a[14:18], net.ParseIP(spa).To4())
	copy(a[24:28], net.ParseIP(tpa).To4())
	return a
}

// udp4 wraps payload in UDP and IPv4 headers. opts is how many 4-byte
// words of IP options to put in.
func udp4(src, dst string, sport, dport uint16, payload []byte, opts int) []byte {
	ihl := 20 + 4*opts
	b := make([]byte, ihl+8+len(payload))
	b[0] = 0x40 | byte(ihl/4)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[8] = 64
	b[9] = 17
	copy(b[12:16], net.ParseIP(src).To4())
	copy(b[16:20], net.ParseIP(dst).To4())
	u := b[ihl:]
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(8+len(payload)))
	copy(u[8:], payload)
	return b
}

func ip6(src, dst string, next byte, payload []byte) []byte {
	b := make([]byte, 40+len(payload))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(len(payload)))
	b[6] = next
	b[7] = 255
	copy(b[8:24], net.ParseIP(src).To16())
	copy(b[24:40], net.ParseIP(dst).To16())
	copy(b[40:], payload)
	return b
}

func udpOnly(sport, dport uint16, payload []byte) []byte {
	u := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(len(u)))
	copy(u[8:], payload)
	return u
}

func want(ip string, mac net.HardwareAddr, via, name string) sighting {
	return sighting{IP: cloneIP(net.ParseIP(ip)), MAC: mac, Via: via, Name: name}
}

func check(t *testing.T, what string, got, exp []sighting) {
	t.Helper()
	if len(got) == 0 && len(exp) == 0 {
		return
	}
	if !reflect.DeepEqual(got, exp) {
		t.Fatalf("%s:\n got  %+v\n want %+v", what, got, exp)
	}
}

func TestParseARP(t *testing.T) {
	req := ether(macA, etherARP, arpPacket(1, macA, "192.0.2.5", "192.0.2.1"))
	check(t, "request", parseFrame(req), []sighting{want("192.0.2.5", macA, agentproto.ViaARP, "")})

	rep := ether(macB, etherARP, arpPacket(2, macB, "198.51.100.7", "192.0.2.5"))
	r := want("198.51.100.7", macB, agentproto.ViaARP, "")
	r.Reply = true
	check(t, "reply", parseFrame(rep), []sighting{r})

	probe := ether(macA, etherARP, arpPacket(1, macA, "0.0.0.0", "192.0.2.5"))
	check(t, "probe", parseFrame(probe), nil)
}

func TestParseNDP(t *testing.T) {
	ns := make([]byte, 24)
	ns[0] = 135
	copy(ns[8:24], net.ParseIP("2001:db8::1").To16())
	check(t, "solicitation", parseFrame(ether(macA, etherIPv6, ip6("2001:db8::5", "ff02::1:ff00:1", 58, ns))),
		[]sighting{want("2001:db8::5", macA, agentproto.ViaNDP, "")})

	na := make([]byte, 24)
	na[0] = 136
	copy(na[8:24], net.ParseIP("2001:db8::9").To16())
	check(t, "advertisement", parseFrame(ether(macB, etherIPv6, ip6("fe80::9", "ff02::1", 58, na))),
		[]sighting{want("2001:db8::9", macB, agentproto.ViaNDP, "")})

	ra := make([]byte, 16)
	ra[0] = 134
	check(t, "router advertisement", parseFrame(ether(macA, etherIPv6, ip6("fe80::1", "ff02::1", 58, ra))),
		[]sighting{want("fe80::1", macA, agentproto.ViaNDP, "")})

	// Duplicate address detection comes from the unspecified address.
	check(t, "dad", parseFrame(ether(macA, etherIPv6, ip6("::", "ff02::1:ff00:1", 58, ns))), nil)

	echo := make([]byte, 8)
	echo[0] = 128
	check(t, "echo", parseFrame(ether(macA, etherIPv6, ip6("2001:db8::5", "2001:db8::1", 58, echo))), nil)
}

func dhcpRequest(chaddr net.HardwareAddr, ciaddr string, opts ...[]byte) []byte {
	p := make([]byte, 240)
	p[0], p[1], p[2] = 1, 1, 6
	copy(p[12:16], net.ParseIP(ciaddr).To4())
	copy(p[28:34], chaddr)
	binary.BigEndian.PutUint32(p[236:240], 0x63825363)
	for _, o := range opts {
		p = append(p, o...)
	}
	return append(p, 255)
}

func TestParseDHCP(t *testing.T) {
	host := append([]byte{12, 6}, "laptop"...)
	reqIP := []byte{50, 4, 192, 0, 2, 77}
	msgType := []byte{53, 1, 3}
	f := ether(macA, etherIPv4, udp4("0.0.0.0", "255.255.255.255", 68, 67, dhcpRequest(macA, "0.0.0.0", msgType, reqIP, host), 0))
	check(t, "request", parseFrame(f), []sighting{want("192.0.2.77", macA, agentproto.ViaDHCP, "laptop")})

	// A renewal names the address the client has.
	f = ether(macA, etherIPv4, udp4("192.0.2.78", "192.0.2.1", 68, 67, dhcpRequest(macA, "192.0.2.78", msgType, host), 0))
	check(t, "renewal", parseFrame(f), []sighting{want("192.0.2.78", macA, agentproto.ViaDHCP, "laptop")})

	// A discover with no address in it tells of nobody.
	f = ether(macA, etherIPv4, udp4("0.0.0.0", "255.255.255.255", 68, 67, dhcpRequest(macA, "0.0.0.0", []byte{53, 1, 1}, host), 0))
	check(t, "discover", parseFrame(f), nil)

	// The server's reply is not read.
	f = ether(macB, etherIPv4, udp4("192.0.2.1", "192.0.2.77", 67, 68, dhcpRequest(macA, "0.0.0.0", reqIP, host), 0))
	check(t, "reply", parseFrame(f), nil)
}

func nbEncode(name string, suffix byte) []byte {
	var raw [16]byte
	copy(raw[:], name)
	for i := len(name); i < 15; i++ {
		raw[i] = ' '
	}
	raw[15] = suffix
	out := []byte{32}
	for _, c := range raw {
		out = append(out, 'A'+c>>4, 'A'+c&0x0f)
	}
	return append(out, 0)
}

func nbRegistration(name string, suffix byte, nbFlags uint16, addr string) []byte {
	p := make([]byte, 12)
	binary.BigEndian.PutUint16(p[0:2], 0x1234)
	binary.BigEndian.PutUint16(p[2:4], 5<<11|0x0110) // registration, recursion desired, broadcast
	binary.BigEndian.PutUint16(p[4:6], 1)
	binary.BigEndian.PutUint16(p[10:12], 1)
	p = append(p, nbEncode(name, suffix)...)
	p = append(p, 0, nbTypeNB, 0, 1)
	p = append(p, 0xc0, 0x0c, 0, nbTypeNB, 0, 1, 0, 0, 0x0e, 0x10, 0, 6)
	p = binary.BigEndian.AppendUint16(p, nbFlags)
	return append(p, net.ParseIP(addr).To4()...)
}

func TestParseNBNS(t *testing.T) {
	f := ether(macA, etherIPv4, udp4("192.0.2.30", "192.0.2.255", 137, 137, nbRegistration("DESKTOP-1", 0x00, 0, "192.0.2.30"), 0))
	check(t, "registration", parseFrame(f), []sighting{want("192.0.2.30", macA, agentproto.ViaNBNS, "DESKTOP-1")})

	f = ether(macA, etherIPv4, udp4("192.0.2.30", "192.0.2.255", 137, 137, nbRegistration("WORKGROUP", 0x00, 0x8000, "192.0.2.30"), 0))
	check(t, "group", parseFrame(f), nil)

	f = ether(macA, etherIPv4, udp4("192.0.2.30", "192.0.2.255", 137, 137, nbRegistration("DESKTOP-1", 0x1d, 0, "192.0.2.30"), 0))
	check(t, "browser suffix", parseFrame(f), nil)

	// A WINS server answering about another host gives no MAC for it.
	resp := nbRegistration("FILESRV", 0x20, 0, "192.0.2.40")
	binary.BigEndian.PutUint16(resp[2:4], 0x8000|0x0400)
	binary.BigEndian.PutUint16(resp[4:6], 0)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	resp = append(resp[:12], resp[12+34+4:]...)
	resp = append(resp[:12], append(nbEncode("FILESRV", 0x20), resp[14:]...)...)
	f = ether(macB, etherIPv4, udp4("192.0.2.2", "192.0.2.30", 137, 137, resp, 0))
	check(t, "answer", parseFrame(f), []sighting{want("192.0.2.40", nil, agentproto.ViaNBNS, "FILESRV")})

	// A node status answer: the group name first, then the host's own.
	st := make([]byte, 12)
	binary.BigEndian.PutUint16(st[2:4], 0x8400)
	binary.BigEndian.PutUint16(st[6:8], 1)
	st = append(st, nbEncode("*", 0)...)
	st = append(st, 0, nbTypeNBSTAT, 0, 1, 0, 0, 0, 0)
	names := []byte{2}
	entry := func(n string, suffix byte, flags uint16) {
		var raw [15]byte
		copy(raw[:], n)
		for i := len(n); i < 15; i++ {
			raw[i] = ' '
		}
		names = append(names, raw[:]...)
		names = append(names, suffix)
		names = binary.BigEndian.AppendUint16(names, flags)
	}
	entry("WORKGROUP", 0x00, 0x8400)
	entry("NAS", 0x20, 0x0400)
	names = append(names, macB...)
	st = binary.BigEndian.AppendUint16(st, uint16(len(names)))
	st = append(st, names...)
	f = ether(macB, etherIPv4, udp4("192.0.2.50", "192.0.2.10", 137, 40000, st, 0))
	check(t, "node status", parseFrame(f), []sighting{want("192.0.2.50", macB, agentproto.ViaNBNS, "NAS")})
}

func dnsResponse(t *testing.T, build func(b *dnsmessage.Builder)) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{Response: true, Authoritative: true})
	b.EnableCompression()
	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	build(&b)
	m, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func rh(t *testing.T, name string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
	t.Helper()
	return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET | 0x8000, TTL: 120}
}

func TestParseMDNS(t *testing.T) {
	m := dnsResponse(t, func(b *dnsmessage.Builder) {
		b.AResource(rh(t, "printer.local.", dnsmessage.TypeA), dnsmessage.AResource{A: [4]byte{192, 0, 2, 20}})
		var v6 [16]byte
		copy(v6[:], net.ParseIP("2001:db8::20"))
		b.AAAAResource(rh(t, "printer.local.", dnsmessage.TypeAAAA), dnsmessage.AAAAResource{AAAA: v6})
		// A record about another host is not taken.
		b.AResource(rh(t, "other.local.", dnsmessage.TypeA), dnsmessage.AResource{A: [4]byte{192, 0, 2, 99}})
	})
	f := ether(macA, etherIPv4, udp4("192.0.2.20", "192.0.2.255", 5353, 5353, m, 0))
	check(t, "announcement", parseFrame(f), []sighting{
		want("192.0.2.20", macA, agentproto.ViaMDNS, "printer"),
		want("2001:db8::20", macA, agentproto.ViaMDNS, "printer"),
	})

	// The answer to a reverse lookup of the sender, over IPv6.
	m = dnsResponse(t, func(b *dnsmessage.Builder) {
		b.PTRResource(rh(t, reverseName(net.ParseIP("2001:db8::21")), dnsmessage.TypePTR), dnsmessage.PTRResource{PTR: dnsmessage.MustNewName("tv.local.")})
	})
	f = ether(macB, etherIPv6, ip6("2001:db8::21", "2001:db8::1", 17, udpOnly(5353, 40001, m)))
	check(t, "reverse", parseFrame(f), []sighting{want("2001:db8::21", macB, agentproto.ViaMDNS, "tv")})

	// A query is not an answer.
	q := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
	q.StartQuestions()
	q.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("printer.local."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	qm, _ := q.Finish()
	f = ether(macA, etherIPv4, udp4("192.0.2.20", "192.0.2.255", 5353, 5353, qm, 0))
	check(t, "query", parseFrame(f), nil)
}

func TestParseLLMNR(t *testing.T) {
	m := dnsResponse(t, func(b *dnsmessage.Builder) {
		b.AResource(rh(t, "winbox.", dnsmessage.TypeA), dnsmessage.AResource{A: [4]byte{192, 0, 2, 60}})
	})
	// IP options in front of the UDP header move it; the parser follows.
	f := ether(macA, etherIPv4, udp4("192.0.2.60", "192.0.2.10", 5355, 50000, m, 2))
	check(t, "answer", parseFrame(f), []sighting{want("192.0.2.60", macA, agentproto.ViaLLMNR, "winbox")})
}

// Every cut-short copy of a frame is read without a panic and tells of no
// more than the whole one.
func TestTruncatedFrames(t *testing.T) {
	frames := [][]byte{
		ether(macA, etherARP, arpPacket(1, macA, "192.0.2.5", "192.0.2.1")),
		ether(macA, etherIPv4, udp4("0.0.0.0", "255.255.255.255", 68, 67, dhcpRequest(macA, "0.0.0.0", []byte{50, 4, 192, 0, 2, 77}, append([]byte{12, 6}, "laptop"...)), 0)),
		ether(macA, etherIPv4, udp4("192.0.2.30", "192.0.2.255", 137, 137, nbRegistration("DESKTOP-1", 0, 0, "192.0.2.30"), 0)),
		ether(macA, etherIPv4, udp4("192.0.2.20", "192.0.2.255", 5353, 5353, dnsResponse(t, func(b *dnsmessage.Builder) {
			b.AResource(rh(t, "printer.local.", dnsmessage.TypeA), dnsmessage.AResource{A: [4]byte{192, 0, 2, 20}})
		}), 0)),
	}
	for i, f := range frames {
		full := len(parseFrame(f))
		if full == 0 {
			t.Fatalf("frame %d: nothing read from the whole frame", i)
		}
		for n := 0; n < len(f); n++ {
			if got := len(parseFrame(f[:n])); got > full {
				t.Fatalf("frame %d cut to %d: %d sightings, whole frame %d", i, n, got, full)
			}
		}
	}
}

func TestCleanName(t *testing.T) {
	for in, exp := range map[string]string{
		"host.local.":    "host",
		"Host.LOCAL":     "Host",
		" pc\x01one\x7f": "pcone",
		"router.":        "router",
		".local":         ".local",
	} {
		if got := cleanName(in); got != exp {
			t.Errorf("cleanName(%q) = %q, want %q", in, got, exp)
		}
	}
}
