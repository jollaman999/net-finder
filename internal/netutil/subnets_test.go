package netutil

import "testing"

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
