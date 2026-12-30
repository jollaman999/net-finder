package protocol

import (
	"encoding/binary"
	"net"
	"reflect"
	"strings"
	"testing"

	"net-finder/internal/models"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

var testSrcIP6 = net.ParseIP("2001:db8::2")

// frame6 is an IPv6 multicast frame to dst with the given next header and body.
func frame6(dst string, next byte, body []byte) []byte {
	b := append([]byte{0x33, 0x33, 0, 0, 0, 0x66}, testSrcMAC...)
	b = append(b, 0x86, 0xdd, 0x60, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body)))
	b = append(b, next, 255)
	b = append(b, testSrcIP6...)
	b = append(b, net.ParseIP(dst)...)
	return append(b, body...)
}

func udpBody(port uint16, payload []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, port)
	b = binary.BigEndian.AppendUint16(b, port)
	b = binary.BigEndian.AppendUint16(b, uint16(8+len(payload)))
	b = append(b, 0, 0)
	return append(b, payload...)
}

// hsrp2TLV is the HSRPv2 group state TLV: type 1, length 40, version, opcode,
// state, IP version, group (2), identifier (6), priority (4), hello time and
// hold time in milliseconds (4 each), virtual IP (16, IPv4 in the first 4).
func hsrp2TLV(state, ipVer byte, group uint16, priority, helloMs, holdMs uint32, vip net.IP) []byte {
	b := []byte{1, 40, 2, 0, state, ipVer}
	b = binary.BigEndian.AppendUint16(b, group)
	b = append(b, testSrcMAC...)
	b = binary.BigEndian.AppendUint32(b, priority)
	b = binary.BigEndian.AppendUint32(b, helloMs)
	b = binary.BigEndian.AppendUint32(b, holdMs)
	addr := make([]byte, 16)
	copy(addr, vip)
	return append(b, addr...)
}

// hsrp2TextAuth is the HSRPv2 text authentication TLV (type 3).
func hsrp2TextAuth(s string) []byte {
	b := make([]byte, 10)
	b[0], b[1] = 3, 8
	copy(b[2:], s)
	return b
}

func hsrp2Frame4(t *testing.T, payload []byte) []byte {
	return mcastFrame(t, srcIP(2), net.IPv4(224, 0, 0, 102).To4(), layers.IPProtocolUDP,
		[]gopacket.SerializableLayer{gopacket.Payload(udpBody(1985, payload))})
}

func hsrp2Frame6(payload []byte) []byte { return frame6("ff02::66", 17, udpBody(2029, payload)) }

func decode(b []byte) gopacket.Packet {
	return gopacket.NewPacket(b, layers.LayerTypeEthernet, gopacket.Default)
}

func TestParseHSRP(t *testing.T) {
	vip4 := net.IPv4(192, 0, 2, 254).To4()
	vip6 := net.ParseIP("2001:db8::fe")
	ifaceTLV := []byte{2, 4, 0, 1, 0, 2}
	cases := []struct {
		name  string
		frame []byte
		want  models.HSRPEntry
		ok    bool
	}{
		{"v1", hsrpFrame(t, srcIP(2), 7, 110),
			models.HSRPEntry{Version: 1, Group: 7, Priority: 110, State: "Active", VirtualIP: srcIP(1).String(),
				HelloTime: 3, HoldTime: 10, HelloTimeMs: 3000, HoldTimeMs: 10000, SourceIP: srcIP(2).String()}, true},
		{"v2 IPv4", hsrp2Frame4(t, append(hsrp2TLV(6, 4, 4000, 110, 3000, 10000, vip4), hsrp2TextAuth("cisco")...)),
			models.HSRPEntry{Version: 2, Group: 4000, Priority: 110, State: "Active", VirtualIP: vip4.String(),
				HelloTime: 3, HoldTime: 10, HelloTimeMs: 3000, HoldTimeMs: 10000, SourceIP: srcIP(2).String()}, true},
		{"v2 IPv6", hsrp2Frame6(hsrp2TLV(5, 6, 1, 100, 3000, 10000, vip6)),
			models.HSRPEntry{Version: 2, Group: 1, Priority: 100, State: "Standby", VirtualIP: "2001:db8::fe",
				HelloTime: 3, HoldTime: 10, HelloTimeMs: 3000, HoldTimeMs: 10000, SourceIP: "2001:db8::2"}, true},
		{"v2 below a second", hsrp2Frame4(t, hsrp2TLV(4, 4, 1, 255, 250, 1750, vip4)),
			models.HSRPEntry{Version: 2, Group: 1, Priority: 255, State: "Speak", VirtualIP: vip4.String(),
				HelloTime: 0, HoldTime: 1, HelloTimeMs: 250, HoldTimeMs: 1750, SourceIP: srcIP(2).String()}, true},
		{"v2 after an interface state TLV", hsrp2Frame4(t, append(ifaceTLV, hsrp2TLV(1, 4, 9, 100, 3000, 10000, vip4)...)),
			models.HSRPEntry{Version: 2, Group: 9, Priority: 100, State: "Initial", VirtualIP: vip4.String(),
				HelloTime: 3, HoldTime: 10, HelloTimeMs: 3000, HoldTimeMs: 10000, SourceIP: srcIP(2).String()}, true},
		{name: "v2 interface state only", frame: hsrp2Frame4(t, ifaceTLV)},
		{name: "v2 cut TLV", frame: hsrp2Frame4(t, hsrp2TLV(6, 4, 1, 100, 3000, 10000, vip4)[:41])},
		{name: "v2 short group state", frame: hsrp2Frame4(t, append([]byte{1, 39}, make([]byte, 60)...))},
		{name: "v2 zero length TLVs", frame: hsrp2Frame4(t, append([]byte{1, 0, 2, 0, 9, 0}, make([]byte, 64)...))},
		{name: "v2 TLV longer than the packet", frame: hsrp2Frame4(t, append([]byte{4, 255}, make([]byte, 40)...))},
		{name: "v2 unknown IP version", frame: hsrp2Frame4(t, hsrp2TLV(6, 5, 1, 100, 3000, 10000, vip4))},
		{name: "one byte", frame: hsrp2Frame4(t, []byte{1})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := parseHSRPPacket(decode(c.frame))
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v (%+v)", ok, c.ok, got)
			}
			if !ok {
				return
			}
			got.Timestamp = ""
			c.want.SourceMAC = testSrcMAC.String()
			if got != c.want {
				t.Errorf("got  %+v\nwant %+v", got, c.want)
			}
		})
	}
}

// The authentication string of either version stays out of the entry.
func TestParseHSRPKeepsAuthOut(t *testing.T) {
	auth := "zqxjkvbw" // hook:allow (a fake test password)
	v1 := []byte{0, 0, 16, 3, 10, 100, 1, 0}
	v1 = append(append(v1, auth...), 192, 0, 2, 1)
	v2 := append(hsrp2TextAuth(auth), hsrp2TLV(6, 4, 1, 100, 3000, 10000, srcIP(1))...)
	for name, payload := range map[string][]byte{"v1": v1, "v2": v2} {
		e, ok := parseHSRPPacket(decode(hsrp2Frame4(t, payload)))
		if !ok {
			t.Fatalf("%s: not parsed", name)
		}
		v := reflect.ValueOf(e)
		for i := range v.NumField() {
			if v.Field(i).Kind() == reflect.String && strings.Contains(v.Field(i).String(), auth[:4]) {
				t.Errorf("%s: %s holds the authentication string", name, v.Type().Field(i).Name)
			}
		}
	}
}

func TestParseVRRP(t *testing.T) {
	v4 := func(b ...byte) []byte {
		return mcastFrame(t, srcIP(2), net.IPv4(224, 0, 0, 18).To4(), layers.IPProtocolVRRP, []gopacket.SerializableLayer{gopacket.Payload(b)})
	}
	v6 := func(head []byte, ips ...string) []byte {
		for _, ip := range ips {
			head = append(head, net.ParseIP(ip)...)
		}
		return frame6("ff02::12", 112, head)
	}
	vip, vip2 := srcIP(1).String(), srcIP(9).String()
	cases := []struct {
		name  string
		frame []byte
		want  models.VRRPEntry
		ok    bool
	}{
		{"v2", vrrpFrame(t, srcIP(2), 5, 100),
			models.VRRPEntry{Version: 2, RouterID: 5, Priority: 100, IPAddresses: []string{vip}, AdverInt: 1, AdverIntMs: 1000, SourceIP: srcIP(2).String()}, true},
		{"v2 long interval", v4(0x21, 5, 100, 2, 0, 200, 0, 0, 192, 0, 2, 1, 192, 0, 2, 9, 0, 0, 0, 0, 0, 0, 0, 0),
			models.VRRPEntry{Version: 2, RouterID: 5, Priority: 100, IPAddresses: []string{vip, vip2}, AdverInt: 200, AdverIntMs: 200000, SourceIP: srcIP(2).String()}, true},
		{"v3 IPv4 1s", v4(0x31, 5, 100, 1, 0, 100, 0, 0, 192, 0, 2, 1),
			models.VRRPEntry{Version: 3, RouterID: 5, Priority: 100, IPAddresses: []string{vip}, AdverInt: 1, AdverIntMs: 1000, SourceIP: srcIP(2).String()}, true},
		{"v3 IPv4 0.1s", v4(0x31, 5, 100, 1, 0, 10, 0, 0, 192, 0, 2, 1),
			models.VRRPEntry{Version: 3, RouterID: 5, Priority: 100, IPAddresses: []string{vip}, AdverInt: 0, AdverIntMs: 100, SourceIP: srcIP(2).String()}, true},
		{"v3 IPv4 12 bit interval, reserved bits set", v4(0x31, 5, 100, 2, 0xff, 0xff, 0, 0, 192, 0, 2, 1, 192, 0, 2, 9),
			models.VRRPEntry{Version: 3, RouterID: 5, Priority: 100, IPAddresses: []string{vip, vip2}, AdverInt: 40, AdverIntMs: 40950, SourceIP: srcIP(2).String()}, true},
		{"v3 IPv6", v6([]byte{0x31, 5, 200, 2, 1, 44, 0, 0}, "fe80::1", "2001:db8::1"),
			models.VRRPEntry{Version: 3, RouterID: 5, Priority: 200, IPAddresses: []string{"fe80::1", "2001:db8::1"}, AdverInt: 3, AdverIntMs: 3000, SourceIP: "2001:db8::2"}, true},
		{name: "v3 IPv6 count over the data", frame: v6([]byte{0x31, 5, 200, 2, 0, 100, 0, 0}, "fe80::1")},
		{name: "v3 IPv4 count over the data", frame: v4(0x31, 5, 100, 255, 0, 100, 0, 0, 192, 0, 2, 1)},
		{name: "no address", frame: v4(0x31, 5, 100, 0, 0, 100, 0, 0)},
		{name: "cut header", frame: v4(0x31, 5, 100, 1, 0, 100, 0)},
		{name: "unknown type", frame: v4(0x32, 5, 100, 1, 0, 100, 0, 0, 192, 0, 2, 1)},
		{name: "unknown version", frame: v4(0x41, 5, 100, 1, 0, 100, 0, 0, 192, 0, 2, 1)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := parseVRRPPacket(decode(c.frame))
			if ok != c.ok {
				t.Fatalf("ok = %v, want %v (%+v)", ok, c.ok, got)
			}
			if !ok {
				return
			}
			got.Timestamp = ""
			c.want.SourceMAC = testSrcMAC.String()
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got  %+v\nwant %+v", got, c.want)
			}
		})
	}
}

type lldpTLV struct {
	typ   int
	value []byte
}

func lldpRaw(tlvs ...lldpTLV) []byte {
	b := append([]byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}, testSrcMAC...)
	b = append(b, 0x88, 0xcc)
	for _, v := range tlvs {
		b = binary.BigEndian.AppendUint16(b, uint16(v.typ<<9|len(v.value)))
		b = append(b, v.value...)
	}
	return b
}

// The parsers of what any host on the segment can send must not panic or loop
// on a broken frame. kind picks the protocol the bytes are wrapped in.
func FuzzProtocolParsers(f *testing.F) {
	f.Add(byte(0), hsrp2TLV(6, 4, 1, 100, 3000, 10000, srcIP(1)))
	f.Add(byte(0), []byte{0, 0, 16, 3, 10, 100, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1})
	f.Add(byte(0), []byte{4, 0, 3, 0, 1, 255})
	f.Add(byte(1), hsrp2TLV(6, 6, 1, 100, 3000, 10000, net.ParseIP("2001:db8::1")))
	f.Add(byte(2), []byte{0x31, 5, 100, 1, 0, 100, 0, 0, 192, 0, 2, 1})
	f.Add(byte(3), append([]byte{0x31, 5, 100, 1, 0, 100, 0, 0}, net.ParseIP("2001:db8::1")...))
	f.Add(byte(4), []byte{2, 6, 5, 1, 192, 0, 2, 1, 4, 2, 7, '1', 6, 2, 0, 120, 16, 12, 5, 1, 192, 0, 2, 1, 2, 0, 0, 0, 1, 0, 0, 0})
	f.Add(byte(4), []byte{2, 6, 5, 1, 192, 0, 2, 1, 4, 2, 7, '1', 6, 2, 0, 120, 16, 9, 0, 1, 2, 0, 0, 0, 1, 0, 0, 0, 0})
	f.Add(byte(5), lldpFrame("chassis", "sw"))
	head4 := func(proto byte, dst byte, body []byte) []byte {
		b := append([]byte{0x01, 0x00, 0x5e, 0, 0, dst}, testSrcMAC...)
		b = append(b, 0x08, 0x00, 0x45, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(20+len(body)))
		b = append(b, 0, 0, 0, 0, 255, proto, 0, 0)
		b = append(b, srcIP(2)...)
		b = append(b, 224, 0, 0, dst)
		return append(b, body...)
	}
	f.Fuzz(func(t *testing.T, kind byte, body []byte) {
		if len(body) > 9000 {
			return
		}
		frame := body
		switch kind % 6 {
		case 0:
			frame = head4(17, 102, udpBody(1985, body))
		case 1:
			frame = hsrp2Frame6(body)
		case 2:
			frame = head4(112, 18, body)
		case 3:
			frame = frame6("ff02::12", 112, body)
		case 4:
			frame = append(lldpRaw(), body...)
		}
		p := decode(frame)
		if e, ok := parseHSRPPacket(p); ok {
			if (e.Version != 1 && e.Version != 2) || net.ParseIP(e.VirtualIP) == nil || e.Priority < 0 || e.HelloTime < 0 || e.HoldTime < 0 {
				t.Errorf("HSRP %+v", e)
			}
		}
		if e, ok := parseVRRPPacket(p); ok {
			if len(e.IPAddresses) == 0 || len(e.IPAddresses) > 255 || e.AdverIntMs < 0 || e.AdverIntMs > 255000 {
				t.Errorf("VRRP %+v", e)
			}
		}
		parseLLDPPacket(p)
	})
}

func TestParseLLDPAddresses(t *testing.T) {
	ip4 := []byte(srcIP(7))
	ip6 := []byte(net.ParseIP("2001:db8::7"))
	mac := []byte(testSrcMAC)
	cat := func(head byte, rest ...[]byte) []byte {
		b := []byte{head}
		for _, r := range rest {
			b = append(b, r...)
		}
		return b
	}
	fam := func(f byte, a []byte) []byte { return cat(f, a) }
	mgmt := func(f byte, a []byte) []byte {
		return append(cat(byte(1+len(a)), []byte{f}, a), 2, 0, 0, 0, 1, 0)
	}
	cases := []struct {
		name                            string
		chassis, port, mgmt             []byte
		wantChassis, wantPort, wantMgmt string
	}{
		{"IPv4", cat(5, fam(1, ip4)), cat(4, fam(1, ip4)), mgmt(1, ip4), srcIP(7).String(), srcIP(7).String(), srcIP(7).String()},
		{"IPv6", cat(5, fam(2, ip6)), cat(4, fam(2, ip6)), mgmt(2, ip6), "2001:db8::7", "2001:db8::7", "2001:db8::7"},
		{"MAC", cat(4, mac), cat(3, mac), mgmt(6, mac), testSrcMAC.String(), testSrcMAC.String(), "020000000001"},
		{"MAC as a network address", cat(5, fam(6, mac)), cat(4, fam(6, mac)), mgmt(1, ip4), testSrcMAC.String(), testSrcMAC.String(), srcIP(7).String()},
		// Four bytes without the address family are read as IPv4, as before.
		{"family missing or of another length", cat(5, ip4), cat(4, fam(2, ip4)), mgmt(1, ip6), srcIP(7).String(), "02c0000207", "2001:db8::7"},
		{"text", cat(7, []byte("sw-a")), cat(5, []byte("Gi0/1")), mgmt(1, ip4), "sw-a", "Gi0/1", srcIP(7).String()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := lldpRaw(lldpTLV{1, c.chassis}, lldpTLV{2, c.port}, lldpTLV{3, []byte{0, 120}}, lldpTLV{5, []byte("sw")}, lldpTLV{8, c.mgmt}, lldpTLV{0, nil})
			e, ok := parseLLDPPacket(decode(f))
			if !ok {
				t.Fatal("not parsed")
			}
			if e.ChassisID != c.wantChassis || e.PortID != c.wantPort || e.MgmtAddr != c.wantMgmt || e.SysName != "sw" || e.TTL != 120 {
				t.Errorf("chassis %q port %q mgmt %q name %q ttl %d, want %q %q %q sw 120",
					e.ChassisID, e.PortID, e.MgmtAddr, e.SysName, e.TTL, c.wantChassis, c.wantPort, c.wantMgmt)
			}
		})
	}
}
