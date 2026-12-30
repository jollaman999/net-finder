package scanner

import (
	"context"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// fakeSender stands in for an ARP or NDP scan: it sends one packet every
// 10ms until its context is done, as the real ones walk their targets under
// the ARP limit. Only its first call sends; a later one returns at once.
type fakeSender struct {
	calls   atomic.Int64
	sent    atomic.Int64
	started chan struct{} // closed at the first send
	ended   chan struct{} // closed when the first call returns
}

func newFakeSender() *fakeSender {
	return &fakeSender{started: make(chan struct{}), ended: make(chan struct{})}
}

func (f *fakeSender) run(ctx context.Context) {
	if f.calls.Add(1) != 1 {
		return
	}
	defer close(f.ended)
	for i := 0; i < 500 && ctx.Err() == nil; i++ {
		if f.sent.Add(1) == 1 {
			close(f.started)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// stopMidway waits for the first send, stops s, and checks that at most one
// more packet goes out and the scan returns soon after.
func (f *fakeSender) stopMidway(t *testing.T, s *Scanner) {
	t.Helper()
	waitSignal(t, f.started, "the first send")
	time.Sleep(50 * time.Millisecond)
	s.Stop()
	atStop, stoppedAt := f.sent.Load(), time.Now()
	select {
	case <-f.ended:
	case <-time.After(2 * time.Second):
		t.Fatal("the scan did not return within 2s of Stop")
	}
	ended := time.Since(stoppedAt)
	time.Sleep(100 * time.Millisecond)
	after := f.sent.Load()
	t.Logf("sent before Stop %d, after %d; returned %v after Stop", atStop, after-atStop, ended)
	if after-atStop > 1 {
		t.Errorf("%d packets sent after Stop, want at most 1", after-atStop)
	}
	if ended > 500*time.Millisecond {
		t.Errorf("the scan returned %v after Stop, want within 500ms", ended)
	}
}

// liveGen makes s look like a scan of generation 1 in its background phase
// and returns that generation's bg channel.
func liveGen(s *Scanner) <-chan struct{} {
	s.runMu.Lock()
	s.gen, s.active, s.running = 1, true, false
	s.stopCh, s.bgStopCh = make(chan struct{}), make(chan struct{})
	bg := s.bgStopCh
	s.runMu.Unlock()
	s.state.Mu.Lock()
	s.dataGen = 1
	s.state.Mu.Unlock()
	return bg
}

// fakeARPForNames replaces the name lookups with none and the ARP scan of
// IPv6-only mode with f, and puts s in IPv6-only mode.
func fakeARPForNames(t *testing.T, s *Scanner, f *fakeSender) {
	t.Helper()
	oldNames, oldARP := resolveHostnamesFn, arpScanFn
	t.Cleanup(func() { resolveHostnamesFn, arpScanFn = oldNames, oldARP })
	resolveHostnamesFn = func(context.Context, []string) []models.HostnameEntry { return nil }
	arpScanFn = func(ctx context.Context, _ *net.Interface, _ net.IP, _ net.HardwareAddr, _ []*net.IPNet, _ time.Duration) (*protocol.ARPResult, error) {
		f.run(ctx)
		return protocol.NewARPResult(), nil
	}
	s.SetIPMode(models.IPModeIPv6)
}

// In IPv6-only mode a name lookup first ARP-scans the IPv4 subnets. That scan
// went on through every address after Stop; whichever path asked for the
// names, it now ends with the generation.
func TestStopEndsTheARPScanForHostnames(t *testing.T) {
	answered := protocol.NewARPResult()
	answered.Add(net.IPv4(192, 0, 2, 40), net.HardwareAddr{2, 0, 0, 0, 0, 0x40})
	sshResolved := func(s *Scanner) bool {
		s.sshNames.mu.Lock()
		defer s.sshNames.mu.Unlock()
		return !s.sshNames.running
	}
	for _, tc := range []struct {
		name string
		ask  func(s *Scanner) (wait func() bool) // wait reports whether the lookup ended
	}{
		{"hosts a sweep added", func(s *Scanner) func() bool {
			done := make(chan struct{})
			go func() { s.mergeARPResult(1, answered); close(done) }()
			return func() bool { return waitUntil(2*time.Second, func() bool { return closed(done) }) }
		}},
		{"hosts a watch added", func(s *Scanner) func() bool {
			s.resolveWatchNames()
			return func() bool { s.nameJobs.Wait(); return true }
		}},
		{"hosts an SSH target sees", func(s *Scanner) func() bool {
			s.resolveSSHNames()
			return func() bool { return waitUntil(2*time.Second, func() bool { return sshResolved(s) }) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := loopbackScanner(t)
			f := newFakeSender()
			fakeARPForNames(t, s, f)
			liveGen(s)
			wait := tc.ask(s)
			f.stopMidway(t, s)
			if !wait() {
				t.Fatal("the name lookup did not end within 2s of Stop")
			}
		})
	}
}

// Outside a scan, before the first Start or after Stop, a host an SSH target
// sees in IPv6-only mode still has its IPv4 neighbours ARP-scanned for a name
// to share by MAC, as before Stop learned to end that scan.
func TestSSHHostNamedFromIPv4OutsideAScan(t *testing.T) {
	const mac = "02:00:00:00:00:40"
	v4 := net.IPv4(192, 0, 2, 40).String()
	for _, tc := range []struct {
		name    string
		stopped bool
	}{
		{"never started", false},
		{"after Stop", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := loopbackScanner(t)
			s.SetIPMode(models.IPModeIPv6)
			_, v6, _ := net.ParseCIDR("2001:db8::/64")
			s.subnetsV6 = []*net.IPNet{v6}
			var scans atomic.Int64
			oldNames, oldARP := resolveHostnamesFn, arpScanFn
			t.Cleanup(func() { resolveHostnamesFn, arpScanFn = oldNames, oldARP })
			resolveHostnamesFn = func(_ context.Context, ips []string) []models.HostnameEntry {
				var out []models.HostnameEntry
				for _, ip := range ips {
					if ip == v4 {
						out = append(out, models.HostnameEntry{IP: ip, Hostname: "named-by-ptr"})
					}
				}
				return out
			}
			arpScanFn = func(ctx context.Context, _ *net.Interface, _ net.IP, _ net.HardwareAddr, _ []*net.IPNet, _ time.Duration) (*protocol.ARPResult, error) {
				res := protocol.NewARPResult()
				if ctx.Err() == nil {
					scans.Add(1)
					res.Add(net.ParseIP(v4), mustMAC(t, mac))
				}
				return res, nil
			}
			if tc.stopped {
				liveGen(s)
				s.Stop()
			}

			s.ObserveSSH("t1", []models.SSHObservation{obs("2001:db8::40", mac, "")})
			waitSSHNames(t, s)
			if n := scans.Load(); n != 1 {
				t.Errorf("%d ARP scans for names, want 1", n)
			}
			if got := hostsByIP(s)["2001:db8::40"].Hostname; got != "named-by-ptr" {
				t.Errorf("IPv6 host named %q, want the name of its IPv4 address", got)
			}
		})
	}
}

// The work of a generation that has ended starts no ARP scan for names. A
// generation a new Start replaced writes nothing more. One Stop ended without
// a new Start still has its late results listed and named, from what is
// known; only the ARP scan is left out.
func TestNoARPScanForHostnamesOfAnEndedGeneration(t *testing.T) {
	late := net.IPv4(192, 0, 2, 41)
	for _, tc := range []struct {
		name     string
		replaced bool
	}{
		{"replaced by a new Start", true},
		{"stopped", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := loopbackScanner(t)
			f := newFakeSender()
			fakeARPForNames(t, s, f)
			var mu sync.Mutex
			var asked []string
			resolveHostnamesFn = func(_ context.Context, ips []string) []models.HostnameEntry {
				mu.Lock()
				asked = append(asked, ips...)
				mu.Unlock()
				return nil
			}
			liveGen(s)
			live, cancelLive := s.genContext(1)
			defer cancelLive()
			if live.Err() != nil {
				t.Fatal("the live generation's context is done")
			}
			s.Stop()
			if tc.replaced {
				s.runMu.Lock()
				s.gen, s.active = 2, true
				s.stopCh, s.bgStopCh = make(chan struct{}), make(chan struct{})
				s.runMu.Unlock()
				s.state.Mu.Lock()
				s.dataGen = 2
				s.state.Mu.Unlock()
			}
			ended, cancel := s.genContext(1)
			defer cancel()
			if ended.Err() == nil {
				t.Fatal("the ended generation's context is not done")
			}

			res := protocol.NewARPResult()
			res.Add(late, net.HardwareAddr{2, 0, 0, 0, 0, 0x41})
			s.mergeARPResult(1, res)
			if n := f.calls.Load(); n != 0 {
				t.Errorf("the ARP scan for names ran %d times, want none", n)
			}
			_, listed := hostsByIP(s)[late.String()]
			mu.Lock()
			named := slices.Contains(asked, late.String())
			mu.Unlock()
			if listed != !tc.replaced || named != !tc.replaced {
				t.Errorf("late host listed %v, name looked up %v; want both %v", listed, named, !tc.replaced)
			}
		})
	}
}

// The NDP sweep of a prefix learned in the background went on to its retry
// after Stop. It ends with the generation now.
func TestStopEndsTheNDPSweepOfALearnedPrefix(t *testing.T) {
	s := loopbackScanner(t)
	setSelf(s, func(me *identity) { me.ip6 = net.ParseIP("2001:db8::1") })
	_, v6, _ := net.ParseCIDR("2001:db8::/64")
	s.subnetsV6 = []*net.IPNet{v6}
	f := newFakeSender()
	old := ndpScanFn
	t.Cleanup(func() { ndpScanFn = old })
	ndpScanFn = func(ctx context.Context, _ *net.Interface, _ net.IP, _ net.HardwareAddr, _ []*net.IPNet, _ time.Duration) (*protocol.NDPResult, error) {
		f.run(ctx)
		return protocol.NewNDPResult(), nil
	}

	bg := liveGen(s)
	s.ingestObservedV6(1, bg, map[string]string{"2001:db8:1::5": senderMAC(5)}, map[string][]string{})
	f.stopMidway(t, s)
	if !waitUntil(time.Second, func() bool { return !s.bgScanning() }) {
		t.Error("a background scan is still reported after the sweep ended")
	}
}

// The scan phase's NDP scan went on to its retry after Stop.
func TestStopEndsTheNDPScanOfTheScanPhase(t *testing.T) {
	s := loopbackScanner(t)
	setSelf(s, func(me *identity) { me.ip6 = net.ParseIP("2001:db8::1") })
	s.SetIPMode(models.IPModeIPv6)
	f := newFakeSender()
	old := ndpScanFn
	t.Cleanup(func() { ndpScanFn = old })
	ndpScanFn = func(ctx context.Context, _ *net.Interface, _ net.IP, _ net.HardwareAddr, _ []*net.IPNet, _ time.Duration) (*protocol.NDPResult, error) {
		f.run(ctx)
		return protocol.NewNDPResult(), nil
	}
	s.Start()
	f.stopMidway(t, s)
}

// The re-check of the listed hosts went on probing through all of them after
// Stop. It stops sending now. What the hosts that answered said is still
// taken, as a stopped scan's late results are, but the hosts it had not asked
// yet are not counted as silent. A re-check that runs to its end counts them.
func TestStoppedReverifyCountsNoMisses(t *testing.T) {
	for _, version := range []int{4, 6} {
		for _, stop := range []bool{true, false} {
			name := map[int]string{4: "IPv4", 6: "IPv6"}[version] + map[bool]string{true: " stopped", false: " finished"}[stop]
			t.Run(name, func(t *testing.T) {
				s := loopbackScanner(t)
				f := newFakeSender()
				// A MAC taken over has the host named anew; those lookups
				// find nothing and send nothing.
				oldNames, oldARP := resolveHostnamesFn, arpScanFn
				t.Cleanup(func() { resolveHostnamesFn, arpScanFn = oldNames, oldARP })
				resolveHostnamesFn = func(context.Context, []string) []models.HostnameEntry { return nil }
				arpScanFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, time.Duration) (*protocol.ARPResult, error) {
					return protocol.NewARPResult(), nil
				}
				ip := func(i int) string {
					if version == 4 {
						return net.IPv4(192, 0, 2, byte(i)).String()
					}
					a := net.ParseIP("2001:db8::")
					a[15] = byte(i)
					return a.String()
				}
				const movedMAC = "02:00:00:00:09:10"
				answered, silent := ip(10), ip(11)
				probe := func(ctx context.Context, add func(ip net.IP, mac net.HardwareAddr)) {
					if stop {
						f.run(ctx)
					}
					add(net.ParseIP(answered), mustMAC(t, movedMAC))
				}
				if version == 4 {
					setSelf(s, func(me *identity) { me.ip = net.IPv4(192, 0, 2, 5).To4() })
					s.subnets = []*net.IPNet{cidr(t, net.IPv4(192, 0, 2, 0), 24)}
					oldProbe, oldL3 := probeIPsFn, l3ProbeIPsFn
					t.Cleanup(func() { probeIPsFn, l3ProbeIPsFn = oldProbe, oldL3 })
					probeIPsFn = func(ctx context.Context, _ *net.Interface, _ net.IP, _ net.HardwareAddr, _ []*net.IPNet, _ []net.IP, _ time.Duration) (*protocol.ARPResult, error) {
						res := protocol.NewARPResult()
						probe(ctx, res.Add)
						return res, nil
					}
					l3ProbeIPsFn = func(context.Context, []net.IP, time.Duration) map[string]bool { return nil }
				} else {
					s.SetIPMode(models.IPModeIPv6)
					setSelf(s, func(me *identity) { me.ll6 = net.ParseIP("fe80::1") })
					old := ndpScanFromFn
					t.Cleanup(func() { ndpScanFromFn = old })
					ndpScanFromFn = func(ctx context.Context, _ *net.Interface, _ []net.IP, _ net.HardwareAddr, _ []*net.IPNet, _ time.Duration) (*protocol.NDPResult, error) {
						res := protocol.NewNDPResult()
						probe(ctx, res.Add)
						return res, nil
					}
				}
				var hosts []models.HostEntry
				for i := 10; i < 20; i++ {
					hosts = append(hosts, models.HostEntry{IP: ip(i), MAC: senderMAC(i), IPVersion: version})
				}
				bg := liveGen(s)
				s.addHosts(1, hosts)
				s.hostMissMu.Lock()
				s.hostMissCount[answered], s.hostMissCount[silent] = 1, 1
				s.hostMissMu.Unlock()

				ctx, cancel := stopContext(bg)
				defer cancel()
				done := make(chan struct{})
				go func() { s.reverifyHostsAndConflicts(ctx, 1); close(done) }()
				if stop {
					f.stopMidway(t, s)
				}
				waitSignal(t, done, "the re-check")
				s.nameJobs.Wait()

				s.hostMissMu.Lock()
				misses := maps.Clone(s.hostMissCount)
				s.hostMissMu.Unlock()
				want := map[string]int{silent: 1}
				if !stop {
					for _, h := range hosts {
						want[h.IP] = 1
					}
					want[silent] = 2
					delete(want, answered)
				}
				if !maps.Equal(misses, want) {
					t.Errorf("miss counts = %v, want %v", misses, want)
				}
				listed := hostsByIP(s)
				if len(listed) != len(hosts) {
					t.Errorf("%d hosts listed, want %d", len(listed), len(hosts))
				}
				if got := listed[answered].MAC; got != movedMAC {
					t.Errorf("the host that answered from a new MAC is listed with %s, want %s", got, movedMAC)
				}
			})
		}
	}
}

// A conflict marked as one machine's second NIC turns genuine when the
// re-check finds that NIC's host silent. A re-check cut short by Stop may not
// have asked it, so it leaves the mark as it is.
func TestStoppedReverifyKeepsTheConflictKind(t *testing.T) {
	const (
		a = "00:11:22:00:00:60"
		b = "00:aa:bb:00:00:61"
	)
	for _, stop := range []bool{true, false} {
		t.Run(map[bool]string{true: "stopped", false: "finished"}[stop], func(t *testing.T) {
			s := loopbackScanner(t)
			f := newFakeSender()
			setSelf(s, func(me *identity) { me.ip = net.IPv4(192, 0, 2, 5).To4() })
			s.subnets = []*net.IPNet{cidr(t, net.IPv4(192, 0, 2, 0), 24)}
			oldProbe, oldL3 := probeIPsFn, l3ProbeIPsFn
			t.Cleanup(func() { probeIPsFn, l3ProbeIPsFn = oldProbe, oldL3 })
			probeIPsFn = func(ctx context.Context, _ *net.Interface, _ net.IP, _ net.HardwareAddr, _ []*net.IPNet, _ []net.IP, _ time.Duration) (*protocol.ARPResult, error) {
				if stop {
					f.run(ctx)
				}
				res := protocol.NewARPResult()
				res.Add(net.IPv4(192, 0, 2, 60), mustMAC(t, a))
				res.Add(net.IPv4(192, 0, 2, 60), mustMAC(t, b))
				return res, nil
			}
			l3ProbeIPsFn = func(context.Context, []net.IP, time.Duration) map[string]bool { return nil }

			bg := liveGen(s)
			s.state.Mu.Lock()
			s.state.Hosts = []models.HostEntry{
				{IP: "192.0.2.60", MAC: a, IPVersion: 4},
				{IP: "192.0.2.61", MAC: b, IPVersion: 4},
			}
			s.state.Conflicts = []models.ConflictEntry{{IP: "192.0.2.60", MACs: []string{a, b}}}
			classifyConflicts(s.state.Conflicts, s.state.Hosts, nil)
			s.state.Mu.Unlock()

			ctx, cancel := stopContext(bg)
			defer cancel()
			done := make(chan struct{})
			go func() { s.reverifyHostsAndConflicts(ctx, 1); close(done) }()
			if stop {
				f.stopMidway(t, s)
			}
			waitSignal(t, done, "the re-check")

			want := "conflict"
			if stop {
				want = "likely"
			}
			if got := conflictsByIP(s)["192.0.2.60"].Kind; got != want {
				t.Errorf("conflict kind = %q, want %q", got, want)
			}
		})
	}
}
