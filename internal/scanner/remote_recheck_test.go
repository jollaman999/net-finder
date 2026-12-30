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
	setSelf(s, func(me *identity) { me.ip = net.IPv4(192, 0, 2, 5).To4() })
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
	reprobeRemoteFn = func(_ context.Context, _ *net.Interface, subnets []*net.IPNet, _, _ []net.IP, _ *protocol.SubnetIdentityStore, _ time.Duration) *protocol.ARPResult {
		if len(subnets) != 1 || subnets[0].String() != onLink.String() {
			t.Errorf("asked over ARP in %v, want only %v", subnets, onLink)
		}
		res := protocol.NewARPResult()
		res.Add(net.ParseIP(up), net.HardwareAddr{0, 0x11, 0x22, 0x33, 0x44, 0x55})
		return res
	}
	l3ProbeIPsFn = func(_ context.Context, ips []net.IP, _ time.Duration) map[string]bool {
		if slices.ContainsFunc(ips, net.ParseIP(up).Equal) {
			t.Errorf("%s answered over ARP and was probed again", up)
		}
		return map[string]bool{behind: true}
	}

	for range 2 * maxHostMisses {
		s.reverifyIPv4(context.Background(), s.dataGen, s.me())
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

// recheckScanner returns a scanner with an attached subnet, 192.0.2.0/24,
// and one no gateway route covers, 198.51.100.0/24, listing hosts, whose
// ARP re-check of the latter is asked and whose L3 re-check is l3.
func recheckScanner(t *testing.T, hosts []models.HostEntry, asked func(ips []string) (answers map[string]string), l3 func(ctx context.Context, ips []string) map[string]bool) *Scanner {
	t.Helper()
	fakeLookups(t)
	s := loopbackScanner(t)
	setSelf(s, func(me *identity) { me.ip = net.IPv4(192, 0, 2, 5).To4() })
	s.subnets = []*net.IPNet{cidr(t, net.IPv4(192, 0, 2, 0), 24), cidr(t, net.IPv4(198, 51, 100, 0), 24)}
	for _, h := range hosts {
		h.IPVersion = 4
		s.state.Hosts = append(s.state.Hosts, h)
	}
	oldProbe, oldL3, oldRemote, oldRouted := probeIPsFn, l3ProbeIPsFn, reprobeRemoteFn, routedSubnets
	t.Cleanup(func() {
		probeIPsFn, l3ProbeIPsFn, reprobeRemoteFn, routedSubnets = oldProbe, oldL3, oldRemote, oldRouted
	})
	routedSubnets = func(string) []*net.IPNet { return nil }
	probeIPsFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, []net.IP, time.Duration) (*protocol.ARPResult, error) {
		return protocol.NewARPResult(), nil
	}
	reprobeRemoteFn = func(_ context.Context, _ *net.Interface, _ []*net.IPNet, ips, listed []net.IP, _ *protocol.SubnetIdentityStore, _ time.Duration) *protocol.ARPResult {
		// None of the hosts may be taken as the source address.
		if n := len(s.state.Hosts); len(listed) != n {
			t.Errorf("%d addresses handed over as listed, want all %d", len(listed), n)
		}
		res := protocol.NewARPResult()
		for ip, mac := range asked(sortedIPs(ips)) {
			res.Add(net.ParseIP(ip), mustMAC(t, mac))
		}
		return res
	}
	l3ProbeIPsFn = func(ctx context.Context, ips []net.IP, _ time.Duration) map[string]bool {
		return l3(ctx, sortedIPs(ips))
	}
	return s
}

func sortedIPs(ips []net.IP) []string {
	var out []string
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	slices.Sort(out)
	return out
}

func listedIPs(s *Scanner) []string {
	var out []string
	for _, h := range s.GetHosts() {
		out = append(out, h.IP)
	}
	slices.Sort(out)
	return out
}

// A subnet reached over the default route is not among the routed ones, so
// the hosts the L3 probe found behind the router were each asked over ARP
// at every re-check, which none can answer: 100 of them held it up for 27s.
// Those that answer the L3 probe get no ARP now; the hosts with a MAC seen
// at their address do as before.
func TestHostsFoundOnlyAtL3AreNotAskedOverARP(t *testing.T) {
	const (
		withMAC  = "198.51.100.30"
		conflict = "198.51.100.31"
		alerted  = "198.51.100.32"
		macSeen  = "198.51.100.33" // listed with no MAC, answered ARP since
		sshOnly  = "198.51.100.34" // an SSH target sees it, the scan never did
		sshMAC   = "198.51.100.99" // found at L3, its MAC from an SSH target
	)
	hosts := []models.HostEntry{{IP: withMAC, MAC: "00:11:22:33:44:30"}, {IP: conflict}, {IP: alerted}, {IP: macSeen}, {IP: sshMAC}}
	var l3Only []string
	for i := 100; i < 200; i++ {
		ip := net.IPv4(198, 51, 100, byte(i)).String()
		l3Only = append(l3Only, ip)
		hosts = append(hosts, models.HostEntry{IP: ip})
	}
	alive := make(map[string]bool)
	for _, h := range hosts {
		alive[h.IP] = true
	}
	var asked [][]string
	s := recheckScanner(t, hosts, func(ips []string) map[string]string {
		asked = append(asked, ips)
		return nil
	}, func(_ context.Context, ips []string) map[string]bool {
		for _, ip := range l3Only {
			if !slices.Contains(ips, ip) {
				t.Errorf("%s was not asked at L3", ip)
			}
		}
		return alive
	})
	macs := []string{"00:11:22:33:44:31", "00:aa:bb:33:44:31"}
	s.state.Conflicts = []models.ConflictEntry{{IP: conflict, MACs: macs}}
	s.state.ARPAlerts = []models.ARPSpoofAlert{{IP: alerted, OldMACs: macs[:1], NewMAC: macs[1]}}
	s.scanAnsweredLocked(macSeen, []string{"00:11:22:33:44:33"})
	s.ObserveSSH("t1", []models.SSHObservation{obs(sshMAC, "00:11:22:33:44:99", ""), obs(sshOnly, "00:11:22:33:44:34", "")})
	s.nameJobs.Wait()
	if h := hostsByIP(s)[sshMAC]; h.MAC != "00:11:22:33:44:99" {
		t.Fatalf("host = %+v, want the MAC the SSH target saw", h)
	}

	const passes = 2 * maxHostMisses
	for range passes {
		s.reverifyIPv4(context.Background(), s.dataGen, s.me())
	}
	want := []string{withMAC, conflict, alerted, macSeen, sshOnly, sshMAC}
	if len(asked) != passes {
		t.Fatalf("%d ARP re-checks, want %d", len(asked), passes)
	}
	for i, ips := range asked {
		if !slices.Equal(ips, want) {
			t.Fatalf("re-check %d asked %d hosts over ARP (%v), want %v", i+1, len(ips), ips, want)
		}
	}
	if n := len(listedIPs(s)); n != len(hosts)+1 {
		t.Errorf("%d hosts listed, want all %d", n, len(hosts)+1)
	}
}

// A host found at L3 that stops answering there may still be on this link.
// It is asked over ARP before it leaves the list, and as any host with a MAC
// once it has answered; one that answers neither leaves when it did before.
func TestSilentL3HostIsAskedOverARPBeforeItLeaves(t *testing.T) {
	const here, gone = "198.51.100.40", "198.51.100.41"
	asks := make(map[string]int)
	s := recheckScanner(t, []models.HostEntry{{IP: here}, {IP: gone}}, func(ips []string) map[string]string {
		answers := make(map[string]string)
		for _, ip := range ips {
			asks[ip]++
			if ip == here {
				answers[ip] = "00:11:22:33:44:40"
			}
		}
		return answers
	}, func(context.Context, []string) map[string]bool { return nil })

	for range maxHostMisses - 1 {
		s.reverifyIPv4(context.Background(), s.dataGen, s.me())
	}
	if got := listedIPs(s); !slices.Equal(got, []string{here, gone}) {
		t.Fatalf("hosts after %d re-checks = %v, want both", maxHostMisses-1, got)
	}
	if len(asks) != 0 {
		t.Errorf("asked over ARP while not about to leave: %v", asks)
	}
	s.reverifyIPv4(context.Background(), s.dataGen, s.me())
	if got := listedIPs(s); !slices.Equal(got, []string{here}) {
		t.Fatalf("hosts after %d re-checks = %v, want only %s", maxHostMisses, got, here)
	}
	for range 2 * maxHostMisses {
		s.reverifyIPv4(context.Background(), s.dataGen, s.me())
	}
	if got := listedIPs(s); !slices.Equal(got, []string{here}) {
		t.Errorf("hosts = %v, want %s to stay", got, here)
	}
	if asks[gone] != 1 || asks[here] != 1+2*maxHostMisses {
		t.Errorf("ARP asks = %v, want 1 for %s and one a re-check for %s since its answer", asks, gone, here)
	}
}

// Stop ends the L3 part of a re-check too. The hosts it had not asked by
// then have missed nothing; those that had answered are taken.
func TestStopDuringTheL3RecheckCountsNoMiss(t *testing.T) {
	const answered, silent = "198.51.100.50", "198.51.100.51"
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	s := recheckScanner(t, []models.HostEntry{{IP: answered}, {IP: silent}}, func([]string) map[string]string {
		return nil
	}, func(ctx context.Context, _ []string) map[string]bool {
		stop()
		if ctx.Err() == nil {
			t.Error("the L3 probe goes on after Stop")
		}
		return map[string]bool{answered: true}
	})
	s.hostMissCount[answered], s.hostMissCount[silent] = 2, maxHostMisses-1
	s.reverifyIPv4(ctx, s.dataGen, s.me())
	if got := listedIPs(s); !slices.Equal(got, []string{answered, silent}) {
		t.Errorf("hosts = %v, want both to stay", got)
	}
	if a, b := s.hostMissCount[answered], s.hostMissCount[silent]; a != 0 || b != maxHostMisses-1 {
		t.Errorf("misses = %d and %d, want 0 and %d", a, b, maxHostMisses-1)
	}
}

// An SSH target sees one MAC at the address of a host found at L3, and
// another device on our link answers ARP for it with another. The re-check
// has to ask over ARP to hear of it, or the conflict is never opened.
func TestConflictWithTheMACAnSSHTargetSees(t *testing.T) {
	const (
		ip       = "198.51.100.60"
		sshSees  = "00:11:22:33:44:60"
		answered = "00:aa:bb:33:44:60"
	)
	s := recheckScanner(t, []models.HostEntry{{IP: ip}}, func(ips []string) map[string]string {
		answers := make(map[string]string)
		if slices.Contains(ips, ip) {
			answers[ip] = answered
		}
		return answers
	}, func(_ context.Context, ips []string) map[string]bool { return map[string]bool{ip: true} })
	for range 2 {
		s.ObserveSSH("t1", []models.SSHObservation{obs(ip, sshSees, "")})
		s.reverifyIPv4(context.Background(), s.dataGen, s.me())
	}
	s.ObserveSSH("t1", []models.SSHObservation{obs(ip, sshSees, "")})
	s.nameJobs.Wait()
	macs := slices.Sorted(slices.Values(conflictsByIP(s)[ip].MACs))
	if want := []string{sshSees, answered}; !slices.Equal(macs, want) {
		t.Errorf("conflict MACs = %v, want %v", macs, want)
	}
}
