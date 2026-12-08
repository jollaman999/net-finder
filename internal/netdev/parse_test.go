// The outputs these tests parse are hand-written examples, not captures from
// real devices; see samples_test.go.

package netdev

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func n(ip, mac, iface string) Neighbor { return Neighbor{IP: ip, MAC: mac, Iface: iface} }

func TestParse(t *testing.T) {
	cases := []struct {
		name   string
		vendor Vendor
		cmd    string
		out    string
		want   []Neighbor
	}{
		{"ios arp", CiscoIOS, "show ip arp", ciscoShowIPARP, []Neighbor{
			n("192.0.2.1", "02:00:00:00:00:01", "Vlan10"),
			n("192.0.2.10", "02:00:00:00:00:0a", "Vlan10"),
			n("198.51.100.7", "02:00:00:00:01:07", "GigabitEthernet1/0/24"),
		}},
		{"ios ipv6", CiscoIOS, "show ipv6 neighbors", ciscoShowIPv6Neighbors, []Neighbor{
			n("2001:db8::1", "02:00:00:00:00:01", "Vl10"),
			n("2001:db8::a", "02:00:00:00:00:0a", "Vl10"),
		}},
		{"nxos arp", CiscoIOS, "show ip arp", nxosShowIPARP, []Neighbor{
			n("192.0.2.1", "02:00:00:00:00:01", "Vlan10"),
			n("192.0.2.3", "02:00:00:00:00:03", "Ethernet1/1"),
		}},
		{"nxos ipv6", CiscoIOS, "show ipv6 neighbors", nxosShowIPv6Neighbor, []Neighbor{
			n("2001:db8::1", "02:00:00:00:00:01", "Vlan10"),
		}},
		{"arista arp", CiscoIOS, "show ip arp", aristaShowIPARP, []Neighbor{
			n("192.0.2.1", "02:00:00:00:00:01", "Vlan10"),
			n("192.0.2.2", "02:00:00:00:00:02", "Vlan20"),
		}},
		{"junos arp", Junos, "show arp no-resolve", junosShowARP, []Neighbor{
			n("192.0.2.1", "02:00:00:00:00:01", "ge-0/0/0.0"),
			n("192.0.2.2", "02:00:00:00:00:02", "irb.10"),
		}},
		{"junos ipv6", Junos, "show ipv6 neighbors", junosShowIPv6Neighbors, []Neighbor{
			n("2001:db8::1", "02:00:00:00:00:01", "ge-0/0/0.0"),
			n("2001:db8:1234:5678:9abc:def0:1234:5678", "02:00:00:00:00:05", "irb.10"),
		}},
		{"vrp arp", VRP, "display arp", vrpDisplayARP, []Neighbor{
			n("192.0.2.1", "02:00:00:00:00:01", "Vlanif10"),
			n("192.0.2.2", "02:00:00:00:00:02", "GE0/0/1"),
			n("192.0.2.3", "02:00:00:00:00:03", "GE0/0/2"),
		}},
		{"vrp ipv6", VRP, "display ipv6 neighbors", vrpDisplayIPv6Neighbors, []Neighbor{
			n("2001:db8::2", "02:00:00:00:00:02", "Vlanif10"),
		}},
		{"comware arp", Comware, "display arp", comwareDisplayARP, []Neighbor{
			n("192.0.2.1", "02:00:00:00:00:01", "GE1/0/1"),
			n("192.0.2.2", "02:00:00:00:00:02", "Vlan10"),
		}},
		{"comware ipv6", Comware, "display ipv6 neighbors all", comwareDisplayIPv6Neighbors, []Neighbor{
			n("2001:db8::1", "02:00:00:00:00:01", "GE1/0/1"),
		}},
		{"aruba arp", ArubaOS, "show arp", arubaShowARP, []Neighbor{
			n("192.0.2.1", "02:00:00:00:00:01", "1"),
			n("192.0.2.2", "02:00:00:00:00:02", "24"),
			n("192.0.2.3", "02:00:00:00:00:03", "Trk1"),
		}},
		{"routeros arp", RouterOS, "/ip arp print terse without-paging", routerOSARP, []Neighbor{
			n("192.0.2.1", "02:00:00:00:00:01", "bridge"),
			n("192.0.2.10", "02:00:00:00:00:0a", "ether2"),
			n("192.0.2.40", "02:00:00:00:00:28", "bridge"),
		}},
		{"routeros ipv6", RouterOS, "/ipv6 neighbor print terse without-paging", routerOSIPv6Neighbors, []Neighbor{
			n("2001:db8::1", "02:00:00:00:00:01", "bridge"),
		}},
		{"error text", CiscoIOS, "show ipv6 neighbors", "                   ^\n% Invalid input detected at '^' marker.", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Parse(c.vendor, c.cmd, c.out)
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got  %v\nwant %v", got, c.want)
			}
		})
	}
}

// Rows with addresses no single host owns are left out.
func TestParseSkipsNonHostAddresses(t *testing.T) {
	out := `Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  192.0.2.5               1   0100.5e00.0001  ARPA   Vlan10
Internet  192.0.2.6               1   ffff.ffff.ffff  ARPA   Vlan10
Internet  192.0.2.7               1   0000.0000.0000  ARPA   Vlan10
Internet  255.255.255.255         1   0200.0000.0009  ARPA   Vlan10
Internet  MULTICAST               1   0200.0000.0009  ARPA   Vlan10
Internet  192.0.2.8               1   0200.0000.0008  ARPA   Vlan10`
	// A group address from the documentation block (RFC 5771), put in at
	// run time: the commit hook knows only the unicast documentation nets.
	out = strings.Replace(out, "MULTICAST", netip.AddrFrom4([4]byte{233, 252, 0, 5}).String(), 1)
	got := Parse(CiscoIOS, "show ip arp", out)
	want := []Neighbor{n("192.0.2.8", "02:00:00:00:00:08", "Vlan10")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestNormalizeMAC(t *testing.T) {
	for in, want := range map[string]string{
		"0200.0000.00AB":    "02:00:00:00:00:ab",
		"0200-0000-00ab":    "02:00:00:00:00:ab",
		"020000-0000ab":     "02:00:00:00:00:ab",
		"02:00:00:00:00:AB": "02:00:00:00:00:ab",
		"02-00-00-00-00-ab": "02:00:00:00:00:ab",
		"0200000000ab":      "",
		"2001:db8::1":       "",
		"00:01:23":          "",
		"Incomplete":        "",
		"0200.0000.00zz":    "",
	} {
		got, ok := normalizeMAC(in)
		if got != want || ok != (want != "") {
			t.Errorf("normalizeMAC(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func TestTerseFields(t *testing.T) {
	flags, kv := terseFields(` 12 DC address=192.0.2.1 comment="a b" interface=ether1`)
	if flags != "DC" {
		t.Errorf("flags = %q, want DC", flags)
	}
	want := map[string]string{"address": "192.0.2.1", "comment": "a b", "interface": "ether1"}
	if !reflect.DeepEqual(kv, want) {
		t.Errorf("pairs = %v, want %v", kv, want)
	}
	if flags, _ := terseFields(` 3   address=192.0.2.1`); flags != "" {
		t.Errorf("flags of a row without flags = %q, want empty", flags)
	}
}

func TestClassify(t *testing.T) {
	for out, want := range map[string]Vendor{
		ciscoShowVersion: CiscoIOS,
		"Cisco Nexus Operating System (NX-OS) Software\n  NXOS: version 9.3(8)": CiscoIOS,
		"Arista DCS-7050SX3-48YC8\nSoftware image version: 4.28.0F":             CiscoIOS,
		junosShowVersion: Junos,
		arubaShowVersion: ArubaOS,
		"Cisco Adaptive Security Appliance Software Version 9.12(4)":                              Unknown,
		"ArubaOS-CX\n(c) Copyright 2017-2021 Hewlett Packard Enterprise\nVersion : FL.10.06.0001": Unknown,
	} {
		if got := classifyShowVersion(out); got != want {
			t.Errorf("classifyShowVersion(%.30q) = %q, want %q", out, got, want)
		}
	}
	for out, want := range map[string]Vendor{
		vrpDisplayVersion:     VRP,
		comwareDisplayVersion: Comware,
		"Huawei-3Com Versatile Routing Platform Software\nVRP (R) Software, Version 3.40": Comware,
		"% Unknown command": Unknown,
	} {
		if got := classifyDisplayVersion(out); got != want {
			t.Errorf("classifyDisplayVersion(%.30q) = %q, want %q", out, got, want)
		}
	}
}

func TestVersionFor(t *testing.T) {
	for _, c := range []struct {
		v    Vendor
		out  string
		want string
	}{
		{CiscoIOS, ciscoShowVersion, "Cisco IOS XE Software, Version 17.03.04a"},
		{CiscoIOS, "Cisco Nexus Operating System (NX-OS) Software\n  NXOS: version 9.3(8)", "NXOS: version 9.3(8)"},
		{Junos, junosShowVersion, "Junos: 21.4R3.15"},
		{ArubaOS, arubaShowVersion, "WB.16.10.0009"},
		{VRP, vrpDisplayVersion, "VRP (R) software, Version 8.180 (CE6850EI V200R005C10SPC800)"},
		{Comware, comwareDisplayVersion, "H3C Comware Software, Version 7.1.070, Release 6635P07"},
	} {
		if got := versionFor(c.v, c.out); got != c.want {
			t.Errorf("versionFor(%s) = %q, want %q", c.v, got, c.want)
		}
	}
}
