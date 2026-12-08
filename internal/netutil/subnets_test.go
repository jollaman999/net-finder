package netutil

import (
	"net"
	"testing"
)

// -s with an IPv6 range in it used to put that range in the IPv4 list too,
// so it showed twice in the "Subnets:" log line (once from each list).
func TestParseSubnetsSplitsFamilies(t *testing.T) {
	s := "198.51.100.0/24, 2001:db8:100::/64,192.0.2.0/28"
	var v4 []string
	for _, n := range ParseSubnets(s, nil) {
		v4 = append(v4, n.String())
	}
	if len(v4) != 2 || v4[0] != "198.51.100.0/24" || v4[1] != "192.0.2.0/28" {
		t.Errorf("ParseSubnets = %v, want only the two IPv4 ranges", v4)
	}
	var v6 []string
	for _, n := range ParseSubnetsV6(s, nil) {
		v6 = append(v6, n.String())
	}
	if len(v6) != 1 || v6[0] != "2001:db8:100::/64" {
		t.Errorf("ParseSubnetsV6 = %v, want only the IPv6 range", v6)
	}
}

// An interface with a stable and a temporary address in one /64 listed that
// /64 twice in the "Subnets:" log line and in the status.
func TestSubnetsV6OnceEach(t *testing.T) {
	cidr := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	addrs := []net.Addr{
		cidr("2001:db8:100::5459:4c6a:1c0e:d491/64"),
		cidr("2001:db8:100::e12c:86a2:167:4646/64"),
		cidr("fe80::d338:92b5:df08:778/64"),
		cidr("198.51.100.7/24"),
	}
	var got []string
	for _, n := range subnetsV6Of(addrs) {
		got = append(got, n.String())
	}
	if len(got) != 2 || got[0] != "2001:db8:100::/64" || got[1] != "fe80::/64" {
		t.Errorf("subnetsV6Of = %v, want 2001:db8:100::/64 and fe80::/64 once each", got)
	}

	got = nil
	for _, n := range ParseSubnetsV6("2001:db8:100::/64, 2001:db8:100::1/64,2001:db8:200::/64", nil) {
		got = append(got, n.String())
	}
	if len(got) != 2 || got[0] != "2001:db8:100::/64" || got[1] != "2001:db8:200::/64" {
		t.Errorf("ParseSubnetsV6 = %v, want each range once", got)
	}
}
