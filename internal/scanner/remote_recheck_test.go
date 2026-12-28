package scanner

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// The hosts of a secondary subnet on this link used to be taken off the list
// without having been asked: ARP went only to the subnets we have an address
// in, and the L3 probe leaves out what is routed out of another interface.
func TestSecondarySubnetHostsAreAskedOverARP(t *testing.T) {
	s := loopbackScanner(t)
	s.localIP = net.IPv4(192, 0, 2, 5).To4()
	own, onLink, routed := cidr(t, net.IPv4(192, 0, 2, 0), 24), cidr(t, net.IPv4(198, 51, 100, 0), 24), cidr(t, net.IPv4(203, 0, 113, 0), 24)
	s.subnets = []*net.IPNet{own, onLink, routed}
	const up, down, behind = "198.51.100.30", "198.51.100.31", "203.0.113.9"
	for _, h := range []models.HostEntry{{IP: up, MAC: "00:11:22:33:44:55"}, {IP: down, MAC: "00:11:22:33:44:56"}, {IP: behind}} {
		h.IPVersion = 4
		s.state.Hosts = append(s.state.Hosts, h)
	}

	oldProbe, oldL3, oldRemote, oldRouted := probeIPsFn, l3ProbeIPsFn, reprobeRemoteFn, routedSubnets
	t.Cleanup(func() {
		probeIPsFn, l3ProbeIPsFn, reprobeRemoteFn, routedSubnets = oldProbe, oldL3, oldRemote, oldRouted
	})
	routedSubnets = func(string) []*net.IPNet { return []*net.IPNet{routed} }
	probeIPsFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, []net.IP, time.Duration) (*protocol.ARPResult, error) {
		return protocol.NewARPResult(), nil
	}
	reprobeRemoteFn = func(_ context.Context, _ *net.Interface, subnets []*net.IPNet, _ []net.IP, _ *protocol.SubnetIdentityStore, _ time.Duration) *protocol.ARPResult {
		if len(subnets) != 1 || subnets[0].String() != onLink.String() {
			t.Errorf("asked over ARP in %v, want only %v", subnets, onLink)
		}
		res := protocol.NewARPResult()
		res.Add(net.ParseIP(up), net.HardwareAddr{0, 0x11, 0x22, 0x33, 0x44, 0x55})
		return res
	}
	l3ProbeIPsFn = func(ips []net.IP, _ time.Duration) map[string]bool {
		if slices.ContainsFunc(ips, net.ParseIP(up).Equal) {
			t.Errorf("%s answered over ARP and was probed again", up)
		}
		return map[string]bool{behind: true}
	}

	for range 2 * maxHostMisses {
		s.reverifyIPv4(context.Background(), s.dataGen)
	}
	var left []string
	for _, h := range s.GetHosts() {
		left = append(left, h.IP)
	}
	slices.Sort(left)
	if want := []string{up, behind}; !slices.Equal(left, want) {
		t.Errorf("hosts left = %v, want %v", left, want)
	}
}
