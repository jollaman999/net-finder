package netutil

import (
	"net"
	"strings"
	"testing"
)

func TestParseRoutedSubnets(t *testing.T) {
	// Rows as the kernel writes them, addresses in little-endian hex. The
	// gateway is 198.51.100.254 on eth0.
	table := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
wg0	00000000	00000000	0001	0	0	0	00000000	0	0	0
eth0	00000000	FE6433C6	0003	0	0	100	00000000	0	0	0
eth0	006433C6	00000000	0001	0	0	100	00FFFFFF	0	0	0
eth0	007100CB	FE6433C6	0003	0	0	0	00FFFFFF	0	0	0
eth0	007100CB	FE6433C6	0003	0	0	50	00FFFFFF	0	0	0
eth0	097100CB	FE6433C6	0007	0	0	0	FFFFFFFF	0	0	0
eth0	000012C6	FE6433C6	0003	0	0	0	0000FFFF	0	0	0
eth0	000000C6	FE6433C6	0003	0	0	0	000000FF	0	0	0
eth0	000200C0	FE6433C6	0203	0	0	0	00FFFFFF	0	0	0
eth1	800200C0	FE6433C6	0003	0	0	0	80FFFFFF	0	0	0
`
	var got []string
	for _, sn := range parseRoutedSubnets(strings.NewReader(table), "eth0") {
		got = append(got, sn.String())
	}
	// Left out: the default routes, the on-link 198.51.100.0/24, the
	// repeat, the /32 host route, the /8 (wider than a sweep), the reject
	// route and eth1's route.
	// The /16 is in the benchmarking range (RFC 2544), there being no
	// documentation range that wide.
	wide := &net.IPNet{IP: net.IPv4(198, 18, 0, 0).To4(), Mask: net.CIDRMask(16, 32)}
	want := []string{"203.0.113.0/24", wide.String()}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("routed subnets = %v, want %v", got, want)
	}
}

func TestSweepableIPv4(t *testing.T) {
	for _, c := range []struct {
		ip   net.IP
		want bool
	}{
		{net.ParseIP("192.0.2.9"), true},
		{net.IPv4(169, 254, 7, 9), false}, // self-assigned
		{net.ParseIP("127.0.0.1"), false},
		{net.IPv4zero, false},
		{net.IPv4(224, 0, 0, 251), false}, // multicast
		{net.IPv4bcast, false},
		{net.ParseIP("2001:db8::1"), false},
	} {
		if got := SweepableIPv4(c.ip); got != c.want {
			t.Errorf("SweepableIPv4(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}
