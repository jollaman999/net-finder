package scanner

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/netutil"
	"net-finder/internal/protocol"
)

// waitUntil polls cond until it holds or d has passed.
func waitUntil(d time.Duration, cond func() bool) bool {
	end := time.Now().Add(d)
	for !cond() {
		if time.Now().After(end) {
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
	return true
}

// getHostsTime returns how long GetHosts took, or limit when it had not
// returned by then (it then goes on in the background).
func getHostsTime(s *Scanner, limit time.Duration) time.Duration {
	start := time.Now()
	done := make(chan struct{})
	go func() { s.GetHosts(); close(done) }()
	select {
	case <-done:
		return time.Since(start)
	case <-time.After(limit):
		return limit
	}
}

type arpWindow struct {
	alerts   []models.ARPSpoofAlert
	observed map[string]string
}

type ndpWindow struct {
	alerts   []models.NDPSpoofAlert
	observed map[string]string
}

// fakeARPWatch replaces the ARP capture: watch window i returns windows[i],
// and the windows after the last wait for the stop and return nothing.
func fakeARPWatch(t *testing.T, windows ...arpWindow) {
	var mu sync.Mutex
	n := 0
	old := monitorARPFn
	monitorARPFn = func(_ string, _ map[string][]string, _ string, _ func(string) string, _ time.Duration, stop <-chan struct{}) ([]models.ARPSpoofAlert, map[string]string, error) {
		mu.Lock()
		i := n
		n++
		mu.Unlock()
		if i < len(windows) {
			return windows[i].alerts, windows[i].observed, nil
		}
		<-stop
		return nil, nil, nil
	}
	t.Cleanup(func() { monitorARPFn = old })
}

// fakeNDPWatch is fakeARPWatch for the NDP capture.
func fakeNDPWatch(t *testing.T, windows ...ndpWindow) {
	var mu sync.Mutex
	n := 0
	old := monitorNDPFn
	monitorNDPFn = func(_ string, _ map[string][]string, _ string, _ time.Duration, stop <-chan struct{}) ([]models.NDPSpoofAlert, map[string]string, error) {
		mu.Lock()
		i := n
		n++
		mu.Unlock()
		if i < len(windows) {
			return windows[i].alerts, windows[i].observed, nil
		}
		<-stop
		return nil, nil, nil
	}
	t.Cleanup(func() { monitorNDPFn = old })
}

// startWatch runs watch on its own goroutine; the returned func stops it
// and waits for it to return.
func startWatch(watch func(gen uint64, bg <-chan struct{})) (stop func()) {
	bg := make(chan struct{})
	done := make(chan struct{})
	go func() { defer close(done); watch(0, bg) }()
	var once sync.Once
	return func() {
		once.Do(func() { close(bg) })
		<-done
	}
}

// slowLookups makes the name lookups of resolveHostnames wait until release
// is called. entered is signalled each time one starts.
func slowLookups(t *testing.T) (entered <-chan struct{}, release func()) {
	in := make(chan struct{}, 16)
	gate := make(chan struct{})
	var once sync.Once
	old := resolveHostnamesFn
	resolveHostnamesFn = func(context.Context, []string) []models.HostnameEntry {
		select {
		case in <- struct{}{}:
		default:
		}
		<-gate
		return nil
	}
	t.Cleanup(func() { resolveHostnamesFn = old })
	return in, func() { once.Do(func() { close(gate) }) }
}

// The vendor of a MAC only an online lookup knows can take 2 x 5s to come.
// The re-check and the ARP and NDP watches look vendors up before they take
// state.Mu, so a read of the API (GetHosts here) does not wait for it.
func TestOnlineVendorLookupHoldsNoLock(t *testing.T) {
	const (
		v4     = "192.0.2.60"
		v6     = "2001:db8::60"
		listed = "00:11:22:00:00:60"
	)
	cases := []struct {
		name string
		// start sets the scanner up and starts the work that looks the
		// vendor of unknownMAC1 up; landed reports that the work wrote what
		// it found; stop ends it.
		start  func(t *testing.T, s *Scanner) (stop func())
		landed func(s *Scanner) bool
	}{
		{
			name: "ARP watch",
			start: func(t *testing.T, s *Scanner) func() {
				s.arpResult = protocol.NewARPResult()
				s.state.Hosts = []models.HostEntry{{IP: v4, MAC: listed, IPVersion: 4}}
				fakeARPWatch(t, arpWindow{alerts: []models.ARPSpoofAlert{
					{IP: v4, OldMACs: []string{listed}, NewMAC: unknownMAC1, AlertType: "arp_spoof", Count: 1},
				}})
				return startWatch(s.backgroundARPMonitor)
			},
			landed: func(s *Scanner) bool { return len(s.GetARPAlerts()) == 1 },
		},
		{
			name: "NDP watch",
			start: func(t *testing.T, s *Scanner) func() {
				s.ndpResult = protocol.NewNDPResult()
				s.state.Hosts = []models.HostEntry{{IP: v6, MAC: listed, IPVersion: 6}}
				fakeNDPWatch(t, ndpWindow{alerts: []models.NDPSpoofAlert{
					{IP: v6, OldMACs: []string{listed}, NewMAC: unknownMAC1, AlertType: "ndp_spoof", Count: 1},
				}})
				return startWatch(s.backgroundNDPMonitor)
			},
			landed: func(s *Scanner) bool { return len(s.GetNDPAlerts()) == 1 },
		},
		{
			name: "IPv4 re-check",
			start: func(t *testing.T, s *Scanner) func() {
				s.state.Hosts = []models.HostEntry{{IP: v4, MAC: listed, IPVersion: 4}}
				oldProbe, oldL3 := probeIPsFn, l3ProbeIPsFn
				probeIPsFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, []net.IP, time.Duration) (*protocol.ARPResult, error) {
					r := protocol.NewARPResult()
					r.Entries[v4] = []net.HardwareAddr{mustMAC(t, unknownMAC1)}
					return r, nil
				}
				l3ProbeIPsFn = func(context.Context, []net.IP, time.Duration) map[string]bool { return nil }
				t.Cleanup(func() { probeIPsFn, l3ProbeIPsFn = oldProbe, oldL3 })
				done := make(chan struct{})
				go func() { defer close(done); s.reverifyIPv4(context.Background(), 0, s.me()) }()
				return func() { <-done }
			},
			landed: func(s *Scanner) bool { return hostsByIP(s)[v4].MAC == unknownMAC1 },
		},
		{
			name: "IPv6 re-check",
			start: func(t *testing.T, s *Scanner) func() {
				s.state.Hosts = []models.HostEntry{{IP: v6, MAC: listed, IPVersion: 6}}
				old := ndpScanFromFn
				ndpScanFromFn = func(context.Context, *net.Interface, []net.IP, net.HardwareAddr, []*net.IPNet, time.Duration) (*protocol.NDPResult, error) {
					r := protocol.NewNDPResult()
					r.Entries[v6] = []net.HardwareAddr{mustMAC(t, unknownMAC1)}
					return r, nil
				}
				t.Cleanup(func() { ndpScanFromFn = old })
				done := make(chan struct{})
				go func() { defer close(done); s.reverifyIPv6(context.Background(), 0, s.me()) }()
				return func() { <-done }
			},
			landed: func(s *Scanner) bool { return hostsByIP(s)[v6].MAC == unknownMAC1 },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newStalledServer(t)
			s, _ := sshScanner(t, nil, nil)
			t.Cleanup(s.nameJobs.Wait)
			setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "nf-test0"} })
			stop := tc.start(t, s)
			t.Cleanup(func() { srv.stop(); stop() })

			if !waitUntil(5*time.Second, func() bool { return srv.accepted.Load() > 0 }) {
				t.Fatal("no online vendor lookup was started")
			}
			took := getHostsTime(s, time.Second)
			t.Logf("GetHosts took %v while the vendor lookup was out", took)
			if took >= time.Second {
				t.Fatalf("GetHosts waited %v for the online vendor lookup", took)
			}
			srv.stop()
			if !waitUntil(5*time.Second, func() bool { return tc.landed(s) }) {
				t.Fatal("what the work found was not written after the lookup ended")
			}
			// The lookup goes on after the work is over: let it end before
			// the test puts the HTTP transport back.
			waitVendorKnown(t, s.ouiDB(), unknownMAC1)
		})
	}
}

// The ARP watch used to look up the names of the hosts it had just listed
// before it went on watching. The lookups take minutes on many silent hosts
// (PTR, NetBIOS, mDNS, TLS, SMTP), and no spoofing was seen meanwhile.
func TestARPWatchGoesOnWhileNamesResolve(t *testing.T) {
	s := newBaselineScanner(t)
	entered, release := slowLookups(t)
	s.arpResult = protocol.NewARPResult()
	s.state.Hosts = []models.HostEntry{{IP: "192.0.2.61", MAC: "02:00:00:00:00:61", IPVersion: 4}}
	spoof := models.ARPSpoofAlert{IP: "192.0.2.61", OldMACs: []string{"02:00:00:00:00:61"}, NewMAC: "02:00:00:00:01:61", AlertType: "arp_spoof", Count: 1}
	fakeARPWatch(t,
		arpWindow{observed: map[string]string{"192.0.2.77": "02:00:00:00:00:77"}},
		arpWindow{alerts: []models.ARPSpoofAlert{spoof}},
	)
	stop := startWatch(s.backgroundARPMonitor)
	t.Cleanup(func() { release(); stop(); s.nameJobs.Wait() })

	waitSignal(t, entered, "the name lookup of the new host")
	if _, ok := hostsByIP(s)["192.0.2.77"]; !ok {
		t.Fatal("the host the watch saw was not listed")
	}
	if !waitUntil(2*time.Second, func() bool { return len(s.GetARPAlerts()) == 1 }) {
		t.Fatal("the next watch window's spoofing was not reported while a name lookup was out")
	}
	if got := s.GetARPAlerts()[0]; got.IP != spoof.IP || got.NewMAC != spoof.NewMAC {
		t.Fatalf("alert = %+v, want %s from %s", got, spoof.IP, spoof.NewMAC)
	}
}

// The NDP watch goes on the same way.
func TestNDPWatchGoesOnWhileNamesResolve(t *testing.T) {
	s := newBaselineScanner(t)
	_, v6, _ := net.ParseCIDR("2001:db8::/64")
	s.subnetsV6 = []*net.IPNet{v6}
	entered, release := slowLookups(t)
	s.ndpResult = protocol.NewNDPResult()
	s.state.Hosts = []models.HostEntry{{IP: "2001:db8::61", MAC: "02:00:00:00:00:61", IPVersion: 6}}
	spoof := models.NDPSpoofAlert{IP: "2001:db8::61", OldMACs: []string{"02:00:00:00:00:61"}, NewMAC: "02:00:00:00:01:61", AlertType: "ndp_spoof", Count: 1}
	fakeNDPWatch(t,
		ndpWindow{observed: map[string]string{"2001:db8::77": "02:00:00:00:00:77"}},
		ndpWindow{alerts: []models.NDPSpoofAlert{spoof}},
	)
	stop := startWatch(s.backgroundNDPMonitor)
	t.Cleanup(func() { release(); stop(); s.nameJobs.Wait() })

	waitSignal(t, entered, "the name lookup of the new host")
	if _, ok := hostsByIP(s)["2001:db8::77"]; !ok {
		t.Fatal("the host the watch saw was not listed")
	}
	if !waitUntil(2*time.Second, func() bool { return len(s.GetNDPAlerts()) == 1 }) {
		t.Fatal("the next watch window's spoofing was not reported while a name lookup was out")
	}
}

// Names the watches ask for while a lookup is out are looked up once more
// after it, by one lookup at a time.
func TestWatchNamesOneLookupAtATime(t *testing.T) {
	s := newBaselineScanner(t)
	var mu sync.Mutex
	running, most, calls := 0, 0, 0
	asked := make(map[string]bool)
	entered := make(chan struct{}, 4)
	gate := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(gate) }) }
	old := resolveHostnamesFn
	resolveHostnamesFn = func(_ context.Context, ips []string) []models.HostnameEntry {
		mu.Lock()
		running++
		calls++
		most = max(most, running)
		for _, ip := range ips {
			asked[ip] = true
		}
		mu.Unlock()
		entered <- struct{}{}
		<-gate
		mu.Lock()
		running--
		mu.Unlock()
		return nil
	}
	t.Cleanup(func() { resolveHostnamesFn = old })
	var ingests sync.WaitGroup
	t.Cleanup(func() { release(); ingests.Wait(); s.nameJobs.Wait() })

	ingest := func(i int) {
		ip := fmt.Sprintf("192.0.2.%d", 80+i)
		done := make(chan struct{})
		ingests.Add(1)
		go func() {
			defer ingests.Done()
			defer close(done)
			s.ingestObserved(0, nil, map[string]string{ip: fmt.Sprintf("02:00:00:00:00:%02x", 80+i)}, map[string][]string{})
		}()
		waitSignal(t, done, "the watch to take "+ip)
	}
	ingest(0)
	waitSignal(t, entered, "the first name lookup")
	ingest(1)
	ingest(2)
	release()
	s.nameJobs.Wait()

	mu.Lock()
	defer mu.Unlock()
	if most != 1 {
		t.Errorf("%d name lookups ran at once, want 1", most)
	}
	if calls != 2 {
		t.Errorf("%d name lookups, want 2 (one, then one for what came meanwhile)", calls)
	}
	for i := range 3 {
		if ip := fmt.Sprintf("192.0.2.%d", 80+i); !asked[ip] {
			t.Errorf("the name of %s was never looked up", ip)
		}
	}
}

// GetHosts used to work out which hosts the exclusion list covers while it
// held state.Mu, and every scan write waited for that: about 20ms with 5000 hosts
// and 1024 rules. It now copies the list under the lock and works the marks
// out after.
func TestGetHostsHoldsNoLockForExclusion(t *testing.T) {
	const nHosts, nRules = 5000, 1024
	var lines []string
	for i := range nRules {
		lines = append(lines, fmt.Sprintf("02:aa:00:00:%02x:%02x", i>>8, i&0xff))
	}
	rules, err := netutil.ParseExcludeRules(lines)
	if err != nil {
		t.Fatal(err)
	}
	netutil.SetExcludeRules(rules)
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })

	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	want := make(map[string]bool)
	for i := range nHosts {
		h := models.HostEntry{IP: fmt.Sprintf("2001:db8::%x", i+1), MAC: fmt.Sprintf("02:bb:00:00:%02x:%02x", i>>8, i&0xff), IPVersion: 6}
		if i%7 == 0 {
			h.MAC = lines[i%nRules]
		}
		want[h.IP] = i%7 == 0
		s.state.Hosts = append(s.state.Hosts, h)
	}

	got := s.GetHosts()
	if len(got) != nHosts {
		t.Fatalf("%d hosts, want %d", len(got), nHosts)
	}
	for _, h := range got {
		if h.Excluded != want[h.IP] {
			t.Fatalf("%s (%s) excluded = %v, want %v", h.IP, h.MAC, h.Excluded, want[h.IP])
		}
	}

	// The shortest of a few runs is what the check costs when nothing else
	// gets in its way.
	check := time.Duration(1<<63 - 1)
	for range 3 {
		start := time.Now()
		for _, h := range got {
			netutil.ExcludedHost(h.IP, h.MAC)
		}
		check = min(check, time.Since(start))
	}

	stop := make(chan struct{})
	readerDone := make(chan struct{})
	var reads atomic.Int64
	go func() {
		defer close(readerDone)
		for {
			select {
			case <-stop:
				return
			default:
				s.GetHosts()
				reads.Add(1)
			}
		}
	}()
	// The median wait, not the longest: on a busy machine a writer now and
	// then waits a few ms on the copy GetHosts takes under the lock, while
	// with the check under the lock nearly every writer waits for most of it.
	var waits []time.Duration
	end, giveUp := time.Now().Add(time.Second), time.Now().Add(30*time.Second)
	for time.Now().Before(end) || reads.Load() < 3 {
		if time.Now().After(giveUp) {
			break
		}
		t0 := time.Now()
		s.state.Mu.Lock()
		waits = append(waits, time.Since(t0))
		s.state.Mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	close(stop)
	<-readerDone

	if n := reads.Load(); n < 3 {
		t.Fatalf("GetHosts ran %d times while the writer measured, want at least 3", n)
	}
	slices.Sort(waits)
	median, worst := waits[len(waits)/2], waits[len(waits)-1]
	t.Logf("exclusion check of %d hosts against %d rules: %v; a writer waited on GetHosts %v at the median, %v at most (%d waits)", nHosts, nRules, check, median, worst, len(waits))
	if median > check/4 {
		t.Fatalf("a writer waited %v (median) on GetHosts, the exclusion check takes %v: it runs under the lock", median, check)
	}
}

// What a forget marks for the note scan is used by a note scan that takes
// queued hosts. With none running, as while no scan was started or after
// Stop, the marks were kept until the next Start: an SSH target seeing
// addresses come and go grew the map by every address it ever dropped.
func TestForgetMarksKeptOnlyForRunningNoteScan(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	t.Cleanup(s.nameJobs.Wait)
	marks := func() int {
		s.noteScanMu.RLock()
		defer s.noteScanMu.RUnlock()
		return len(s.noteForget)
	}
	round := func(first int) {
		var sightings []models.SSHObservation
		for i := range 40 {
			sightings = append(sightings, obs(fmt.Sprintf("192.0.2.%d", first+i), fmt.Sprintf("00:11:22:00:01:%02x", first+i), ""))
		}
		s.ObserveSSH("t1", sightings)
		if n := len(s.GetHosts()); n != 40 {
			t.Fatalf("%d hosts listed, want 40", n)
		}
		s.ForgetSSH("t1")
		if n := len(s.GetHosts()); n != 0 {
			t.Fatalf("%d hosts left after the target was forgotten, want 0", n)
		}
	}

	for r := range 5 {
		round(10 + 40*r)
	}
	if n := marks(); n != 0 {
		t.Fatalf("%d forget marks kept with no note scan running, want 0", n)
	}

	s.noteScanMu.Lock()
	s.noteQueueSig = make(chan struct{}, 1)
	s.noteScanMu.Unlock()
	round(10)
	if n := marks(); n != 40 {
		t.Fatalf("%d forget marks with a note scan running, want 40", n)
	}
}
