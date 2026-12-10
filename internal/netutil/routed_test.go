package netutil

import (
	"net"
	"strings"
	"testing"

	"net-finder/internal/models"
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
	for _, sn := range parseRoutedSubnets(strings.NewReader(table), "eth0", func(string) bool { return false }) {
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

// A routed subnet that overlaps the on-link subnet of an interface that only
// leads inside the host is left out, unless the scan is on such an
// interface itself.
func TestParseRoutedSubnetsInternal(t *testing.T) {
	// The internal br-int and docker1 are on 203.0.113.0/25 and
	// 198.51.100.128/25; br-ext, which leads out, is on 192.0.2.0/25.
	// Through a gateway eth0 reaches 203.0.113.0/24, which overlaps br-int,
	// and 192.0.2.0/24; br-int reaches 198.51.100.0/24, which overlaps
	// docker1.
	table := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	006433C6	00000000	0001	0	0	100	00FFFFFF	0	0	0
br-int	007100CB	00000000	0001	0	0	0	80FFFFFF	0	0	0
docker1	806433C6	00000000	0001	0	0	0	80FFFFFF	0	0	0
br-ext	000200C0	00000000	0001	0	0	0	80FFFFFF	0	0	0
eth0	007100CB	FE6433C6	0003	0	0	0	00FFFFFF	0	0	0
eth0	000200C0	FE6433C6	0003	0	0	0	00FFFFFF	0	0	0
br-int	006433C6	017100CB	0003	0	0	0	00FFFFFF	0	0	0
`
	internal := func(name string) bool { return name == "br-int" || name == "docker1" }
	str := func(nets []*net.IPNet) string {
		var s []string
		for _, n := range nets {
			s = append(s, n.String())
		}
		return strings.Join(s, ",")
	}
	if got := str(parseRoutedSubnets(strings.NewReader(table), "eth0", internal)); got != "192.0.2.0/24" {
		t.Fatalf("routed subnets on eth0 = %s, want 192.0.2.0/24", got)
	}
	// Chosen with -i, an internal interface keeps its routes as they are.
	if got := str(parseRoutedSubnets(strings.NewReader(table), "br-int", internal)); got != "198.51.100.0/24" {
		t.Fatalf("routed subnets on br-int = %s", got)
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

// The automatic choice of an interface passes over one that only leads
// inside the host; naming it still picks it.
func TestAutoChoiceSkipsInternal(t *testing.T) {
	def := DefaultRouteInterface()
	if def == "" {
		t.Skip("no default route here")
	}
	if got, err := GetInterfaceForMode("", models.IPModeIPv4); err != nil || got.Name != def {
		t.Skipf("the default route interface %s is not the automatic choice here", def)
	}
	old := internalIface
	internalIface = func(name string) (bool, string) { return name == def, "a test" }
	t.Cleanup(func() { internalIface = old })

	if got, err := GetInterfaceForMode("", models.IPModeIPv4); err == nil && got.Name == def {
		t.Fatalf("GetInterfaceForMode chose %s", def)
	}
	if got, err := GetInterface(""); err == nil && got.Name == def {
		t.Fatalf("GetInterface chose %s", def)
	}
	if got, err := GetInterfaceForMode(def, models.IPModeIPv4); err != nil || got.Name != def {
		t.Fatalf("named %s, got %v, %v", def, got, err)
	}
}
