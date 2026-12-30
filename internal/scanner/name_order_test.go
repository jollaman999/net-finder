package scanner

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// nameLog stands in for the name lookups: it gives the names in names, asks
// nothing and records what was asked.
type nameLog struct {
	mu    sync.Mutex
	names map[string]string
	calls [][]string
	// during, when set, runs in each lookup.
	during func(ctx context.Context, ips []string)
}

func recordNames(t *testing.T, s *Scanner) *nameLog {
	t.Helper()
	l := &nameLog{names: map[string]string{}}
	old := resolveHostnamesFn
	resolveHostnamesFn = func(ctx context.Context, ips []string) []models.HostnameEntry {
		l.mu.Lock()
		l.calls = append(l.calls, slices.Clone(ips))
		during := l.during
		l.mu.Unlock()
		if during != nil {
			during(ctx, ips)
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		var out []models.HostnameEntry
		for _, ip := range ips {
			if n := l.names[ip]; n != "" {
				out = append(out, models.HostnameEntry{IP: ip, Hostname: n})
			}
		}
		return out
	}
	t.Cleanup(func() {
		s.nameJobs.Wait()
		resolveHostnamesFn = old
	})
	return l
}

// asked returns how many times each address was asked.
func (l *nameLog) asked() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := map[string]int{}
	for _, c := range l.calls {
		for _, ip := range c {
			n[ip]++
		}
	}
	return n
}

func (l *nameLog) setDuring(f func(ctx context.Context, ips []string)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.during = f
}

const learnedV6 = "2001:db8:0:1:"

// The scan phase, and with it the start of the ARP and NDP watches and of the
// service scan, does not wait for the names of the hosts of learned subnets.
func TestSilentLearnedHostsDoNotDelayTheScan(t *testing.T) {
	const forged = 500
	s := loopbackScanner(t)
	l := recordSYN(t)
	names := recordNames(t, s)
	setSelf(s, func(me *identity) { me.ll6 = net.ParseIP("fe80::ff") })
	s.subnetsV6 = []*net.IPNet{parseNet(t, "2001:db8::/64"), parseNet(t, "2001:db8:0:1::/64")}
	markSubnets(s, 6, fromWatch, parseNet(t, "2001:db8:0:1::/64"))
	s.SetIPMode(models.IPModeIPv6)

	var called sync.Mutex // orders the last call of a fake before its removal
	oldARP, oldNDP, oldFrom, oldMon := arpScanFn, ndpScanFn, ndpScanFromFn, monitorNDPFn
	t.Cleanup(func() {
		s.Stop()
		for _, fn := range []string{"run", "backgroundNDPMonitor", "reverifyLoop", "backgroundResolveNotes"} {
			if !waitUntil(10*time.Second, func() bool { return countGoroutines("(*Scanner)."+fn+"(") == 0 }) {
				t.Errorf("%s did not end after Stop", fn)
			}
		}
		called.Lock()
		defer called.Unlock()
		arpScanFn, ndpScanFn, ndpScanFromFn, monitorNDPFn = oldARP, oldNDP, oldFrom, oldMon
	})
	arpScanFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, time.Duration) (*protocol.ARPResult, error) {
		return protocol.NewARPResult(), nil
	}
	var real, all []string
	found := func() *protocol.NDPResult {
		res := &protocol.NDPResult{Entries: map[string][]net.HardwareAddr{}}
		for i, ip := range all {
			res.Entries[ip] = []net.HardwareAddr{{2, 0, 0, 1, byte(i >> 8), byte(i)}}
		}
		return res
	}
	for i := range 3 {
		ip := fmt.Sprintf("2001:db8::%x", 0x20+i)
		real = append(real, ip)
		names.names[ip] = fmt.Sprintf("real-%d", i)
	}
	all = slices.Clone(real)
	for i := range forged {
		all = append(all, fmt.Sprintf("%s:%x", learnedV6, 0x1000+i))
	}
	lastForged := all[len(all)-1]
	names.names[lastForged] = "late-name"
	ndpScanFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, time.Duration) (*protocol.NDPResult, error) {
		return found(), nil
	}
	ndpScanFromFn = func(context.Context, *net.Interface, []net.IP, net.HardwareAddr, []*net.IPNet, time.Duration) (*protocol.NDPResult, error) {
		return found(), nil
	}
	watching := make(chan struct{})
	var once sync.Once
	monitorNDPFn = func(_ string, _ map[string][]string, _ string, _ time.Duration, stop <-chan struct{}) ([]models.NDPSpoofAlert, map[string]string, error) {
		called.Lock()
		//lint:ignore SA2001 the lock only orders this call before the fake is taken away
		called.Unlock()
		once.Do(func() { close(watching) })
		<-stop
		return nil, nil, nil
	}
	release := make(chan struct{})
	names.setDuring(func(ctx context.Context, ips []string) {
		if !slices.ContainsFunc(ips, func(ip string) bool { return strings.HasPrefix(ip, learnedV6) }) {
			return
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
	})

	s.Start()
	if !waitUntil(5*time.Second, func() bool { return s.GetStatus()["status"] == "done" }) {
		t.Error("the scan phase waits for the names of the learned subnet's hosts")
	}
	if !waitUntil(5*time.Second, func() bool { return closed(watching) }) {
		t.Error("the NDP watch had not started while those names were looked up")
	}
	if !waitUntil(5*time.Second, func() bool { return l.batchCount() > 0 }) {
		t.Error("the service scan had not started while those names were looked up")
	}
	hosts := hostsByIP(s)
	for _, ip := range real {
		if got := hosts[ip].Hostname; got != names.names[ip] {
			t.Errorf("%s named %q while the others were looked up, want %q", ip, got, names.names[ip])
		}
	}
	close(release)
	if !waitUntil(10*time.Second, func() bool { return hostsByIP(s)[lastForged].Hostname == "late-name" }) {
		t.Errorf("%s of the learned subnet got no name", lastForged)
	}
	if !waitUntil(10*time.Second, func() bool { return len(names.asked()) == len(all) }) {
		t.Errorf("%d hosts asked for a name, want %d", len(names.asked()), len(all))
	}
	s.Stop()
	s.nameJobs.Wait()
	for ip, n := range names.asked() {
		if n != 1 {
			t.Errorf("%s asked %d times, want once", ip, n)
			break
		}
	}
}

// A host outside the learned subnets that a watch adds is named while the
// names of theirs are still being looked up.
func TestNewHostNamedDuringLearnedLookups(t *testing.T) {
	s, own := orderScanner(t, 4)
	names := recordNames(t, s)
	addForged(s, 4, 100)
	ip := hostIn(own[1], 30)
	names.names[ip] = "new-host"
	release := make(chan struct{})
	names.setDuring(func(_ context.Context, ips []string) {
		if s.noteOrder().group(ips[len(ips)-1]) != notLearned {
			<-release
		}
	})
	s.resolveWatchNames()
	if !waitUntil(5*time.Second, func() bool { return len(names.asked()) > 0 }) {
		t.Fatal("no name was looked up")
	}
	s.addWatchedHosts(0, []models.HostEntry{{IP: ip, MAC: "02:00:00:00:00:30", IPVersion: 4}})
	if !waitUntil(2*time.Second, func() bool { return hostsByIP(s)[ip].Hostname == "new-host" }) {
		t.Error("the new host waits for the names of the learned subnets' hosts")
	}
	close(release)
}

// A lookup asked for during a scan, while another runs, does not start once
// Stop has ended the scan.
func TestNoNameLookupAfterStop(t *testing.T) {
	for _, tc := range []struct {
		name string
		ask  func(s *Scanner)
	}{
		{"hosts a watch added", (*Scanner).resolveWatchNames},
		{"hosts an SSH target sees", (*Scanner).resolveSSHNames},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, own := orderScanner(t, 1)
			names := recordNames(t, s)
			s.state.Hosts = []models.HostEntry{{IP: hostIn(own[0], 7), IPVersion: 4}, {IP: hostIn(forgedNet(0), 7), IPVersion: 4}}
			liveGen(s)
			started := make(chan struct{}, 8)
			names.setDuring(func(ctx context.Context, _ []string) {
				started <- struct{}{}
				<-ctx.Done()
			})
			tc.ask(s)
			waitSignal(t, started, "the first lookup")
			tc.ask(s)
			names.setDuring(nil)
			s.Stop()
			s.nameJobs.Wait()
			waitSSHNames(t, s)
			if n := len(names.asked()); n != 1 || len(names.calls) != 1 {
				t.Errorf("%d lookups of %d addresses, want only the one Stop cut short", len(names.calls), n)
			}
		})
	}
}

// waitNames waits until no name lookup runs in the background.
func waitNames(t *testing.T, s *Scanner) {
	t.Helper()
	done := make(chan struct{})
	go func() { s.nameJobs.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the name lookups did not end")
	}
}

// Every host of the learned subnets is asked for its name once, in batches
// the subnets share, also when that takes longer than hostnameRetry, and the
// names are listed as each batch is done.
func TestLearnedHostsAskedOnceInTurns(t *testing.T) {
	const nets, perNet = 4, 150
	s, own := orderScanner(t, nets)
	names := recordNames(t, s)
	old := hostnameRetry
	t.Cleanup(func() { hostnameRetry = old })
	hostnameRetry = time.Millisecond
	forged := addForged(s, nets, perNet)
	first := hostIn(own[0], 7)
	s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: first, IPVersion: 4})
	for _, ip := range forged[:60] {
		names.names[ip] = "name-of-" + ip
	}
	var listed []int
	names.setDuring(func(context.Context, []string) {
		n := 0
		for _, h := range s.GetHosts() {
			if h.Hostname != "" {
				n++
			}
		}
		names.mu.Lock()
		listed = append(listed, n)
		names.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	})

	s.resolveHostnames(context.Background())
	waitNames(t, s)

	var sizes []int
	for _, c := range names.calls {
		sizes = append(sizes, len(c))
	}
	if want := []int{1, 200, 200, 200}; !slices.Equal(sizes, want) || names.calls[0][0] != first {
		t.Fatalf("lookups of %v hosts, want %v with %s first", sizes, want, first)
	}
	asked := names.asked()
	for _, ip := range forged {
		if asked[ip] != 1 {
			t.Errorf("%s asked %d times, want once", ip, asked[ip])
			break
		}
	}
	perSubnet := map[int]int{}
	for _, ip := range names.calls[1] {
		perSubnet[s.noteOrder().group(ip)]++
	}
	if len(perSubnet) != nets || perSubnet[0] != nameBatchSize/nets {
		t.Errorf("hosts of each learned subnet in the first batch: %v, want %d of each", perSubnet, nameBatchSize/nets)
	}
	if want := []int{0, 0, 50, 60}; !slices.Equal(listed, want) {
		t.Errorf("hosts listed with a name as each lookup began: %v, want %v", listed, want)
	}
	hosts := hostsByIP(s)
	for _, ip := range forged {
		if got := hosts[ip].Hostname; got != names.names[ip] {
			t.Errorf("%s named %q, want %q", ip, got, names.names[ip])
			break
		}
	}
	if got := len(s.GetHostnames()); got != 60 {
		t.Errorf("%d names listed, want 60", got)
	}
}

// Without learned subnets every host is asked in one lookup that is waited
// for, and none runs in the background.
func TestNamesWithoutLearnedSubnets(t *testing.T) {
	s, own := orderScanner(t, 0)
	names := recordNames(t, s)
	var want []string
	for i := range 600 {
		ip := hostIn(own[i%3], 1+i/3)
		want = append(want, ip)
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, IPVersion: 4})
	}
	s.resolveHostnames(context.Background())
	if len(names.calls) != 1 || !slices.Equal(names.calls[0], want) {
		t.Errorf("%d lookups, want one of all %d hosts in the order of the list", len(names.calls), len(want))
	}
	if s.learnedNames.running {
		t.Error("a lookup runs in the background")
	}
	if len(s.hostnameMiss) != len(want) {
		t.Errorf("%d hosts recorded as without a name, want %d", len(s.hostnameMiss), len(want))
	}
}

// A host of a learned subnet that came back empty is left alone until
// hostnameRetry has passed, and then asked after those never asked.
func TestLearnedMissAskedAgainLater(t *testing.T) {
	s, _ := orderScanner(t, 1)
	names := recordNames(t, s)
	ips := addForged(s, 1, 210)
	missed := ips[:20]
	for _, ip := range missed {
		s.hostnameMiss[ip] = time.Now()
	}
	s.resolveHostnames(context.Background())
	waitNames(t, s)
	if asked := names.asked(); len(asked) != 190 || asked[missed[0]] != 0 {
		t.Fatalf("%d hosts asked, want the 190 that were not asked just now", len(asked))
	}

	names.calls = nil
	clear(s.hostnameMiss)
	for _, ip := range missed {
		s.hostnameMiss[ip] = time.Now().Add(-hostnameRetry - time.Second)
	}
	s.resolveHostnames(context.Background())
	waitNames(t, s)
	last := names.calls[len(names.calls)-1]
	if len(names.asked()) != 210 || !slices.Contains(missed, last[len(last)-1]) || slices.Contains(missed, names.calls[0][189]) {
		t.Errorf("%d hosts asked, want all 210, those asked before last", len(names.asked()))
	}
}

// What a background lookup finds for an address that passed to another device
// meanwhile is dropped, and the device there now is asked.
func TestLearnedHostForgottenDuringLookup(t *testing.T) {
	s, _ := orderScanner(t, 1)
	names := recordNames(t, s)
	ip := addForged(s, 1, 1)[0]
	names.names[ip] = "old-device"
	var n int
	names.setDuring(func(context.Context, []string) {
		if n++; n == 1 {
			s.state.Mu.Lock()
			s.forgetHosts([]string{ip})
			s.state.Mu.Unlock()
			s.resolveHostnames(context.Background()) // as adoptReprobedMACs does
			return
		}
		names.mu.Lock()
		names.names[ip] = "new-device"
		names.mu.Unlock()
	})
	s.resolveHostnames(context.Background())
	waitNames(t, s)
	if got := hostsByIP(s)[ip].Hostname; got != "new-device" || n != 2 {
		t.Errorf("named %q after %d lookups, want new-device after 2", got, n)
	}
	if len(s.nameLookups) != 0 || len(s.nameGen) != 0 {
		t.Errorf("lookups still out: %v, %v", s.nameLookups, s.nameGen)
	}
}

// A host of a learned subnet that shares its MAC with a named one, a second
// address of a router say, keeps the name it has of its own, and is given the
// other's when it has none.
func TestLearnedHostKeepsItsOwnName(t *testing.T) {
	const mac = "02:00:00:00:00:77"
	s, own := orderScanner(t, 1)
	names := recordNames(t, s)
	router, second, third := hostIn(own[0], 1), hostIn(forgedNet(0), 1), hostIn(forgedNet(0), 2)
	names.names[router], names.names[second] = "router", "router-second"
	for _, ip := range []string{router, second, third} {
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip, MAC: mac, IPVersion: 4})
	}
	s.resolveHostnames(context.Background())
	waitNames(t, s)
	hosts := hostsByIP(s)
	if hosts[router].Hostname != "router" || hosts[second].Hostname != "router-second" || hosts[third].Hostname == "" {
		t.Errorf("named %q, %q and %q, want router, router-second and a name shared by MAC",
			hosts[router].Hostname, hosts[second].Hostname, hosts[third].Hostname)
	}
}

// Stop ends the lookup of learned hosts, which records nothing for those it
// did not ask, and the next scan's asks them without waiting for it.
func TestLearnedLookupsEndWithTheScan(t *testing.T) {
	s, _ := orderScanner(t, 2)
	names := recordNames(t, s)
	addForged(s, 2, 200)
	bg := liveGen(s)
	started := make(chan struct{}, 8)
	names.setDuring(func(ctx context.Context, _ []string) {
		started <- struct{}{}
		<-ctx.Done()
	})
	ctx, cancel := stopContext(bg)
	s.resolveHostnames(ctx)
	cancel() // the caller is done; the background lookup is not
	waitSignal(t, started, "the lookup of learned hosts")
	s.Stop()
	waitNames(t, s)
	if len(names.calls) != 1 || len(s.hostnameMiss) != 0 {
		t.Errorf("%d lookups and %d hosts recorded as without a name, want 1 cut short and none", len(names.calls), len(s.hostnameMiss))
	}

	// A host reported late, after Stop, starts no lookup nothing would end.
	names.setDuring(nil)
	s.resolveHostnames(context.Background())
	waitNames(t, s)
	if len(names.calls) != 1 {
		t.Errorf("%d lookups after Stop, want no more", len(names.calls)-1)
	}

	s.runMu.Lock()
	s.gen, s.active, s.bgStopCh = 2, true, make(chan struct{})
	s.runMu.Unlock()
	ctx, cancel = s.genContext(2)
	defer cancel()
	s.resolveHostnames(ctx)
	waitNames(t, s)
	if n := len(names.calls); n != 3 || len(s.hostnameMiss) != 400 {
		t.Errorf("%d lookups by the next scan and %d hosts without a name, want 2 and 400", n-1, len(s.hostnameMiss))
	}
}

// A lookup nothing ends, asked for outside a scan, gives way to the scan's.
func TestScanTakesOverNameLookup(t *testing.T) {
	s, own := orderScanner(t, 0)
	names := recordNames(t, s)
	s.state.Hosts = []models.HostEntry{{IP: hostIn(own[0], 7), IPVersion: 4}}
	started := make(chan struct{}, 1)
	names.setDuring(func(ctx context.Context, _ []string) {
		names.setDuring(nil)
		started <- struct{}{}
		<-ctx.Done()
	})
	s.resolveWatchNames()
	waitSignal(t, started, "the first lookup")
	liveGen(s)
	s.resolveWatchNames()
	waitNames(t, s)
	if len(names.calls) != 2 || len(s.hostnameMiss) != 1 {
		t.Errorf("%d lookups, %d hosts done, want 2 and 1", len(names.calls), len(s.hostnameMiss))
	}
}

// In IPv6-only mode an IPv6 host of a learned subnet is still named after the
// IPv4 address its device has, for which the IPv4 subnets are ARP-scanned once.
func TestLearnedIPv6HostNamedFromIPv4(t *testing.T) {
	const v4 = "192.0.2.40"
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 0x40}
	s := loopbackScanner(t)
	names := recordNames(t, s)
	names.names[v4] = "named-by-ptr"
	s.SetIPMode(models.IPModeIPv6)
	s.subnetsV6 = []*net.IPNet{parseNet(t, "2001:db8:0:1::/64")}
	markSubnets(s, 6, fromWatch, parseNet(t, "2001:db8:0:1::/64"))
	v6 := learnedV6 + ":40"
	s.state.Hosts = []models.HostEntry{{IP: v6, MAC: mac.String(), IPVersion: 6}}
	scans := 0
	old := arpScanFn
	t.Cleanup(func() { arpScanFn = old })
	arpScanFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, time.Duration) (*protocol.ARPResult, error) {
		scans++
		res := protocol.NewARPResult()
		res.Add(net.ParseIP(v4), mac)
		return res, nil
	}
	s.resolveHostnames(context.Background())
	waitNames(t, s)
	if got := hostsByIP(s)[v6].Hostname; got != "named-by-ptr" {
		t.Errorf("named %q, want named-by-ptr", got)
	}
	if asked := names.asked(); scans != 1 || asked[v6] != 1 || asked[v4] != 1 {
		t.Errorf("%d ARP scans, asked %v, want 1 and each address once", scans, asked)
	}
}
