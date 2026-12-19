package netutil

import (
	"net"
	"reflect"
	"testing"
)

func setScanInterface(t *testing.T, name string) {
	t.Helper()
	SetScanInterface(name)
	t.Cleanup(func() { SetScanInterface("") })
}

func ipStrings(ips []net.IP) []string {
	out := []string{}
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// Addresses routed out of another interface are split off; those on the scan
// interface and those whose interface cannot be told are kept.
func TestFilterOffInterfaceSplitsByEgress(t *testing.T) {
	setScanInterface(t, "eth0")
	routes := map[string]string{
		"192.0.2.1":    "eth0",
		"198.51.100.1": "wg0",
		"203.0.113.1":  "",
		"2001:db8::1":  "tun0",
		"2001:db8::2":  "wg0",
	}
	t.Cleanup(SetEgressLookup(func(ips []net.IP) []string {
		out := make([]string, len(ips))
		for i, ip := range ips {
			out[i] = routes[ip.String()]
		}
		return out
	}))
	in := []net.IP{
		net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.1"), net.ParseIP("203.0.113.1"),
		net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"),
	}
	kept, off, via := FilterOffInterface(in)
	if got, want := ipStrings(kept), []string{"192.0.2.1", "203.0.113.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("kept = %v, want %v", got, want)
	}
	if got, want := ipStrings(off), []string{"198.51.100.1", "2001:db8::1", "2001:db8::2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("off = %v, want %v", got, want)
	}
	if via != "wg0,tun0" {
		t.Errorf("via = %q, want wg0,tun0", via)
	}
}

// With no scan interface set nothing is left out, and the routes are not
// even looked up.
func TestFilterOffInterfaceUnsetKeepsAll(t *testing.T) {
	setScanInterface(t, "")
	asked := false
	t.Cleanup(SetEgressLookup(func(ips []net.IP) []string {
		asked = true
		out := make([]string, len(ips))
		for i := range out {
			out[i] = "wg0"
		}
		return out
	}))
	in := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}
	kept, off, via := FilterOffInterface(in)
	if got := ipStrings(kept); !reflect.DeepEqual(got, []string{"192.0.2.1", "2001:db8::1"}) || len(off) != 0 || via != "" || asked {
		t.Fatalf("kept %v off %v via %q looked up %v; want all kept, no lookup", got, ipStrings(off), via, asked)
	}
}

// The kernel lookup: the loopback goes out of lo. Connecting a UDP socket
// sends no packet.
func TestEgressInterfacesLoopback(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	got := EgressInterfaces([]net.IP{net.IPv4(127, 0, 0, 1), net.ParseIP("fe80::1")})
	if want := []string{lo.Name, ""}; !reflect.DeepEqual(got, want) {
		t.Fatalf("EgressInterfaces = %q, want %q (lo, and nothing for a link-local address without a zone)", got, want)
	}

	loop := []net.IP{net.IPv4(127, 0, 0, 1)}
	setScanInterface(t, "lo")
	if kept, off, _ := FilterOffInterface(loop); len(kept) != 1 || len(off) != 0 {
		t.Errorf("scan interface lo: kept %v off %v, want the loopback kept", kept, off)
	}
	SetScanInterface("nf-test0")
	kept, off, via := FilterOffInterface(loop)
	if len(kept) != 0 || len(off) != 1 || via != "lo" {
		t.Errorf("scan interface nf-test0: kept %v off %v via %q, want the loopback off via lo", kept, off, via)
	}
}
