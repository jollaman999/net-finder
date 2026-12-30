package scanner

import (
	"context"
	"net"
	"testing"
	"time"

	"net-finder/internal/protocol"
)

// A host the ARP watch keeps hearing stays listed though the re-check cannot
// reach it: one in a subnet we have no address in, routed out of another
// interface. Once it goes quiet it leaves as before.
func TestHeardHostStaysListed(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	t.Cleanup(s.nameJobs.Wait)
	setSelf(s, func(me *identity) { me.ip = net.IPv4(192, 0, 2, 1) })
	_, attached, _ := net.ParseCIDR("192.0.2.0/24")
	_, remote, _ := net.ParseCIDR("198.51.100.0/24")
	s.subnets = []*net.IPNet{attached, remote}
	setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "lo"} })
	oldProbe, oldL3, oldRemote := probeIPsFn, l3ProbeIPsFn, reprobeRemoteFn
	t.Cleanup(func() { probeIPsFn, l3ProbeIPsFn, reprobeRemoteFn = oldProbe, oldL3, oldRemote })
	reprobeRemoteFn = func(context.Context, *net.Interface, []*net.IPNet, []net.IP, []net.IP, *protocol.SubnetIdentityStore, time.Duration) *protocol.ARPResult {
		return nil
	}
	probeIPsFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, []net.IP, time.Duration) (*protocol.ARPResult, error) {
		return protocol.NewARPResult(), nil
	}
	l3ProbeIPsFn = func(context.Context, []net.IP, time.Duration) map[string]bool { return nil }

	const ip = "198.51.100.30"
	hear := func() {
		s.ingestObserved(s.dataGen, nil, map[string]string{ip: "00:11:22:33:44:55"}, map[string][]string{})
	}
	hear()
	for pass := range 3 * maxHostMisses {
		hear()
		s.reverifyIPv4(context.Background(), s.dataGen, s.me())
		if len(s.GetHosts()) != 1 {
			t.Fatalf("re-check %d took the host off the list though it was just heard", pass+1)
		}
	}
	for range maxHostMisses {
		s.reverifyIPv4(context.Background(), s.dataGen, s.me())
	}
	if n := len(s.GetHosts()); n != 0 {
		t.Errorf("%d hosts listed after the host went quiet, want none", n)
	}
}
