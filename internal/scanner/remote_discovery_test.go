package scanner

import (
	"net"
	"testing"
	"time"
)

func cidr(t *testing.T, ip net.IP, ones int) *net.IPNet {
	t.Helper()
	return &net.IPNet{IP: ip.Mask(net.CIDRMask(ones, 32)), Mask: net.CIDRMask(ones, 32)}
}

// A subnet the routing table sends through a gateway is behind a router, so
// ARP never reaches it: harvesting it held up the L3 probe by about a minute a
// subnet and found nothing. A secondary range on this link is still harvested.
func TestHarvestLeavesOutSubnetsBehindARouter(t *testing.T) {
	routedA := cidr(t, net.IPv4(192, 0, 2, 0), 24)
	routedWide := cidr(t, net.IPv4(198, 51, 0, 0), 16)
	onLink := cidr(t, net.IPv4(203, 0, 113, 0), 24)
	insideWide := cidr(t, net.IPv4(198, 51, 100, 0), 24)
	got := harvestTargets([]*net.IPNet{routedA, onLink, insideWide}, []*net.IPNet{routedA, routedWide})
	if len(got) != 1 || got[0].String() != onLink.String() {
		t.Fatalf("harvestTargets = %v, want only %v", got, onLink)
	}
	// A route narrower than the subnet does not cover all of it.
	wide := cidr(t, net.IPv4(203, 0, 112, 0), 23)
	if got := harvestTargets([]*net.IPNet{wide}, []*net.IPNet{onLink}); len(got) != 1 {
		t.Fatalf("harvestTargets = %v, want the /23 kept", got)
	}
}

// The hosts of routed subnets used to be listed only once the L3 probe had
// gone through every subnet, a quarter of an hour on thirteen /24s. They are
// now listed as the probe finds them.
func TestRemoteHostsListedWhileTheProbeRuns(t *testing.T) {
	s := loopbackScanner(t)
	oldFlush, oldRouted, oldProbe := l3FlushEvery, routedSubnets, l3ProbeStream
	t.Cleanup(func() { l3FlushEvery, routedSubnets, l3ProbeStream = oldFlush, oldRouted, oldProbe })
	l3FlushEvery = 20 * time.Millisecond

	remote := []*net.IPNet{cidr(t, net.IPv4(192, 0, 2, 0), 24)}
	// Behind a router: nothing to harvest, so no raw socket is needed.
	routedSubnets = func(string) []*net.IPNet { return remote }
	first, second := net.IPv4(192, 0, 2, 7).String(), net.IPv4(192, 0, 2, 9).String()
	listedEarly := make(chan bool, 1)
	l3ProbeStream = func(_ []*net.IPNet, _ net.IP, _ time.Duration, onAlive func(string)) map[string]bool {
		onAlive(first)
		seen := false
		for i := 0; i < 100 && !seen; i++ {
			time.Sleep(10 * time.Millisecond)
			for _, h := range s.GetHosts() {
				seen = seen || h.IP == first
			}
		}
		listedEarly <- seen
		onAlive(second)
		return map[string]bool{first: true, second: true}
	}

	s.discoverRemote(0, remote)
	if !<-listedEarly {
		t.Fatal("the first host was not listed while the probe went on")
	}
	got := map[string]bool{}
	for _, h := range s.GetHosts() {
		got[h.IP] = true
	}
	if !got[first] || !got[second] || len(got) != 2 {
		t.Fatalf("hosts after the probe = %v, want %s and %s", got, first, second)
	}
}
