package netutil

import (
	"net"
	"testing"
)

func TestExpandCIDRSizes(t *testing.T) {
	cases := []struct {
		cidr  string
		count int
		first string
	}{
		{"192.0.2.0/24", 254, "192.0.2.1"},
		{"192.0.2.0/30", 2, "192.0.2.1"},
		{"192.0.2.0/31", 2, "192.0.2.0"}, // RFC 3021: both are hosts
		{"192.0.2.7/32", 1, "192.0.2.7"},
		{"127.0.0.0/16", 65534, "127.0.0.1"},
		{"127.0.0.0/15", 0, ""},
		{"127.0.0.0/8", 0, ""},
	}
	for _, c := range cases {
		_, sn, err := net.ParseCIDR(c.cidr)
		if err != nil {
			t.Fatal(err)
		}
		ips := ExpandCIDR(sn)
		if len(ips) != c.count {
			t.Errorf("%s: %d hosts, want %d", c.cidr, len(ips), c.count)
			continue
		}
		if c.count > 0 && ips[0].String() != c.first {
			t.Errorf("%s: first host %s, want %s", c.cidr, ips[0], c.first)
		}
	}
}
