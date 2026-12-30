package scanner

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/netutil"
	"net-finder/internal/protocol"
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
	l3ProbeStream = func(_ context.Context, _ []*net.IPNet, _ net.IP, _ time.Duration, onAlive func(string)) map[string]bool {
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

	s.discoverRemote(context.Background(), 0, s.me(), remote)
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

// The sweep of a subnet learned in the background used to go on probing
// through every address after Stop, and to report a background scan for
// seconds after it. The probe is handed the generation's stop now: nothing is
// sent after Stop, and the sweep ends with it.
func TestStopEndsTheSweepOfALearnedSubnet(t *testing.T) {
	s := loopbackScanner(t)
	setSelf(s, func(me *identity) { me.ip = net.IPv4(192, 0, 2, 5).To4() })
	routed := cidr(t, net.IPv4(198, 51, 100, 0), 24)
	oldFlush, oldRouted, oldProbe := l3FlushEvery, routedSubnets, l3ProbeStream
	t.Cleanup(func() { l3FlushEvery, routedSubnets, l3ProbeStream = oldFlush, oldRouted, oldProbe })
	l3FlushEvery = 50 * time.Millisecond
	routedSubnets = func(string) []*net.IPNet { return []*net.IPNet{routed} }
	// Stand-in for the probe: one address every 10ms across the subnet, as
	// the real one walks its targets under the probe limit, until ctx is done.
	var sent atomic.Int64
	l3ProbeStream = func(ctx context.Context, _ []*net.IPNet, _ net.IP, _ time.Duration, _ func(string)) map[string]bool {
		for i := 1; i < 255 && ctx.Err() == nil; i++ {
			sent.Add(1)
			time.Sleep(10 * time.Millisecond)
		}
		return nil
	}

	s.runMu.Lock()
	s.gen, s.active, s.running = 1, true, true
	s.stopCh, s.bgStopCh = make(chan struct{}), make(chan struct{})
	bg := s.bgStopCh
	s.runMu.Unlock()
	s.state.Mu.Lock()
	s.dataGen = 1
	s.state.Mu.Unlock()

	done := make(chan struct{})
	go func() { s.sweepSubnets(1, bg, []*net.IPNet{routed}); close(done) }()
	time.Sleep(200 * time.Millisecond)
	s.Stop()
	atStop, stoppedAt := sent.Load(), time.Now()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the sweep did not end within 2s of Stop")
	}
	ended := time.Since(stoppedAt)
	time.Sleep(100 * time.Millisecond)
	after := sent.Load()
	t.Logf("sent before Stop %d, after %d; sweep ended %v after Stop", atStop, after, ended)
	if atStop == 0 {
		t.Fatal("nothing was sent before Stop; the test proves nothing")
	}
	if after-atStop > 1 {
		t.Errorf("%d addresses probed after Stop, want at most 1", after-atStop)
	}
	if ended > 500*time.Millisecond {
		t.Errorf("the sweep ended %v after Stop, want within 500ms", ended)
	}
	if s.bgScanning() {
		t.Error("a background scan is still reported after the sweep ended")
	}
}

// The subnets without the scanner's address are split into those behind a
// router, probed from the start beside the ARP scan, and those that may share
// the link, harvested after it.
func TestSplitRemote(t *testing.T) {
	own := cidr(t, net.IPv4(203, 0, 113, 0), 24)
	behind := cidr(t, net.IPv4(192, 0, 2, 0), 24)
	onLink := cidr(t, net.IPv4(198, 51, 100, 0), 24)
	gotBehind, gotOnLink := splitRemote([]*net.IPNet{own, behind, onLink}, net.IPv4(203, 0, 113, 7), []*net.IPNet{behind})
	if len(gotBehind) != 1 || gotBehind[0] != behind || len(gotOnLink) != 1 || gotOnLink[0] != onLink {
		t.Fatalf("splitRemote = %v, %v; want [%v], [%v]", gotBehind, gotOnLink, behind, onLink)
	}
}

// The L3 probe of routed subnets now runs beside the ARP scan, so its hosts
// can be listed before the ARP scan rebuilds the IPv4 list. The rebuild used
// to keep only IPv6 hosts and drop them; it keeps the hosts with no MAC that
// the ARP scan did not answer for.
func TestARPRebuildKeepsHostsTheL3ProbeListed(t *testing.T) {
	s := loopbackScanner(t)
	routed := net.IPv4(192, 0, 2, 7).String()
	stale := net.IPv4(198, 51, 100, 9).String()
	answered := net.IPv4(198, 51, 100, 10)
	s.addHosts(0, []models.HostEntry{
		{IP: routed, IPVersion: 4},
		{IP: stale, MAC: "02:00:00:00:00:09", IPVersion: 4},
	})
	res := protocol.NewARPResult()
	res.Add(answered, net.HardwareAddr{2, 0, 0, 0, 0, 10})
	s.processARPResults(0, res)
	got := map[string]bool{}
	for _, h := range s.GetHosts() {
		got[h.IP] = true
	}
	if !got[routed] || !got[answered.String()] || got[stale] {
		t.Fatalf("hosts after the ARP rebuild = %v, want %s kept, %s added and %s dropped", got, routed, answered, stale)
	}
}

// The ARP scan of a stopped scan ends with the answers of part of its
// subnets. Those are added to the host list; rebuilding the list from them
// dropped the hosts not reached yet. A finished scan still rebuilds it.
func TestStoppedARPScanAddsToTheHostList(t *testing.T) {
	listed := net.IPv4(192, 0, 2, 30).String()
	answered := net.IPv4(192, 0, 2, 31)
	for _, tc := range []struct {
		name       string
		stopped    bool
		keepListed bool
	}{
		{"stopped", true, true},
		{"finished", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := loopbackScanner(t)
			old := resolveHostnamesFn
			resolveHostnamesFn = func(context.Context, []string) []models.HostnameEntry { return nil }
			t.Cleanup(func() { resolveHostnamesFn = old })
			s.addHosts(0, []models.HostEntry{{IP: listed, MAC: "02:00:00:00:00:30", IPVersion: 4}})
			res := protocol.NewARPResult()
			res.Add(answered, net.HardwareAddr{2, 0, 0, 0, 0, 0x31})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.stopped {
				cancel()
			}
			s.applyARPScan(ctx, 0, res)
			got := map[string]bool{}
			for _, h := range s.GetHosts() {
				got[h.IP] = true
			}
			if !got[answered.String()] || got[listed] != tc.keepListed {
				t.Fatalf("hosts = %v, want %s listed and %s kept = %v", got, answered, listed, tc.keepListed)
			}
		})
	}
}

// A host the scan exclusion list covers is listed, marked, and the mark
// follows the list as it changes.
func TestHostsMarkedExcluded(t *testing.T) {
	s := loopbackScanner(t)
	covered := net.IPv4(192, 0, 2, 20).String()
	byVendor := net.IPv4(192, 0, 2, 21).String()
	free := net.IPv4(192, 0, 2, 22).String()
	s.addHosts(0, []models.HostEntry{
		{IP: covered, MAC: "02:00:00:00:00:20", IPVersion: 4},
		{IP: byVendor, MAC: "0a:00:00:00:00:21", IPVersion: 4},
		{IP: free, MAC: "02:00:00:00:00:22", IPVersion: 4},
	})
	r, err := netutil.ParseExcludeRules([]string{covered, "0a:00:00"})
	if err != nil {
		t.Fatal(err)
	}
	netutil.SetExcludeRules(r)
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })
	marked := func() map[string]bool {
		out := map[string]bool{}
		for _, h := range s.GetHosts() {
			out[h.IP] = h.Excluded
		}
		return out
	}
	if got := marked(); !got[covered] || !got[byVendor] || got[free] {
		t.Fatalf("marks = %v, want %s and %s marked", got, covered, byVendor)
	}
	netutil.SetExcludeRules(nil)
	if got := marked(); got[covered] || got[byVendor] {
		t.Fatalf("marks after the list was emptied = %v, want none", got)
	}
}

// Nothing is sent to an excluded host, so no scan answers for it. It used to
// drop out of the list at the next ARP rebuild; it stays as it was found,
// with its MAC and name, through a rebuild and through the start of a new
// scan, while a host that is not excluded and did not answer still goes.
func TestExcludedHostStaysAsFound(t *testing.T) {
	s := loopbackScanner(t)
	excluded := net.IPv4(192, 0, 2, 26).String()
	gone := net.IPv4(192, 0, 2, 27).String()
	s.addHosts(0, []models.HostEntry{
		{IP: excluded, MAC: "02:00:00:00:00:26", Hostname: "quiet-box", IPVersion: 4},
		{IP: gone, MAC: "02:00:00:00:00:27", IPVersion: 4},
	})
	r, err := netutil.ParseExcludeRules([]string{excluded})
	if err != nil {
		t.Fatal(err)
	}
	netutil.SetExcludeRules(r)
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })

	s.processARPResults(0, protocol.NewARPResult())
	hosts := s.GetHosts()
	if len(hosts) != 1 || hosts[0].IP != excluded || hosts[0].MAC != "02:00:00:00:00:26" || hosts[0].Hostname != "quiet-box" || !hosts[0].Excluded {
		t.Fatalf("hosts after the ARP rebuild = %+v, want only %s, as found and marked", hosts, excluded)
	}

	subs := []*net.IPNet{cidr(t, net.IPv4(192, 0, 2, 0), 24)}
	if got := keptExcluded(s.state.Hosts, subs); len(got) != 1 || got[0].Hostname != "quiet-box" {
		t.Fatalf("keptExcluded = %+v, want the excluded host as found", got)
	}
	if got := keptExcluded(s.state.Hosts, []*net.IPNet{cidr(t, net.IPv4(198, 51, 100, 0), 24)}); len(got) != 0 {
		t.Fatalf("keptExcluded outside the subnets = %+v, want none", got)
	}
	netutil.SetExcludeRules(nil)
	if got := keptExcluded(s.state.Hosts, subs); len(got) != 0 {
		t.Fatalf("keptExcluded once the rule is gone = %+v, want none", got)
	}
}
