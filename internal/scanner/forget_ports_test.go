package scanner

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"net-finder/internal/models"
)

// fakeSYNScan replaces the IPv4 SYN scan with one that signals entered,
// waits for release, closes bg so resolveNotes probes no service, and
// returns open. It is restored when the test ends.
func fakeSYNScan(t *testing.T, bg chan struct{}, open map[string][]int) (entered, release chan struct{}) {
	entered = make(chan struct{})
	release = make(chan struct{})
	old := synScanIPv4Fn
	synScanIPv4Fn = func(_ *net.Interface, _ net.IP, _ []net.IP, _ []int, _ time.Duration, _ <-chan struct{}) (map[string][]int, error) {
		close(entered)
		<-release
		close(bg)
		return open, nil
	}
	t.Cleanup(func() { synScanIPv4Fn = old })
	return entered, release
}

func openPortsOf(s *Scanner, ip string) []int {
	s.sameHost.mu.Lock()
	defer s.sameHost.mu.Unlock()
	return slices.Clone(s.sameHost.openPorts[ip])
}

// The open ports a SYN scan still out when the address passes to another
// device found are the old device's, and are not kept for the new one.
func TestOpenPortsBeforeForgetDropped(t *testing.T) {
	const moved, stayed = "192.0.2.30", "192.0.2.31"
	asked := fakeLookups(t)
	bg := make(chan struct{})
	entered, release := fakeSYNScan(t, bg, map[string][]int{moved: {22, 8080}, stayed: {443}})

	s := NewScanner(nil, net.ParseIP("192.0.2.1"), nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	s.state.Hosts = []models.HostEntry{
		{IP: moved, MAC: "00:1b:21:00:00:01", IPVersion: 4},
		{IP: stayed, MAC: "00:1b:21:00:00:03", IPVersion: 4},
	}

	done := make(chan struct{})
	go func() { s.resolveNotes(s.noteScanGen, bg, []string{moved, stayed}, nil); close(done) }()
	waitSignal(t, entered, "the SYN scan")

	s.state.Mu.Lock()
	s.adoptReprobedMACs(4, map[string]map[string]bool{moved: {"00:1b:21:00:00:02": true}}, map[string]string{})
	s.state.Mu.Unlock()
	waitSignal(t, asked, "the lookup after the MAC change")

	close(release)
	waitSignal(t, done, "resolveNotes")

	if got := openPortsOf(s, moved); len(got) != 0 {
		t.Fatalf("open ports of %s are %v, the old device's; want none", moved, got)
	}
	if got := openPortsOf(s, stayed); !slices.Equal(got, []int{443}) {
		t.Fatalf("open ports of %s are %v, want [443]", stayed, got)
	}
}

// Forgetting an address drops the open ports found on the device there.
func TestForgetDropsOpenPorts(t *testing.T) {
	const ip = "192.0.2.32"
	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	s.noteOpenPorts([]string{ip}, map[string][]int{ip: {22, 3389}})
	if got := openPortsOf(s, ip); !slices.Equal(got, []int{22, 3389}) {
		t.Fatalf("before the forget the ports are %v, want [22 3389]", got)
	}
	s.state.Mu.Lock()
	s.forgetHosts([]string{ip})
	s.state.Mu.Unlock()
	if got := openPortsOf(s, ip); len(got) != 0 {
		t.Fatalf("after the forget the ports are %v, want none", got)
	}
}

// blockingLookups makes the first lookup signal entered, wait for release
// and return name for every address it was asked (nothing for ""); later
// lookups find nothing. It is restored when the test ends.
func blockingLookups(t *testing.T, name string) (entered, release chan struct{}) {
	entered = make(chan struct{})
	release = make(chan struct{})
	var mu sync.Mutex
	calls := 0
	old := resolveHostnamesFn
	resolveHostnamesFn = func(_ context.Context, ips []string) []models.HostnameEntry {
		mu.Lock()
		calls++
		first := calls == 1
		mu.Unlock()
		if !first {
			return nil
		}
		close(entered)
		<-release
		if name == "" {
			return nil
		}
		var out []models.HostnameEntry
		for _, ip := range ips {
			out = append(out, models.HostnameEntry{IP: ip, Hostname: name})
		}
		return out
	}
	t.Cleanup(func() { resolveHostnamesFn = old })
	return entered, release
}

// A lookup still out when a new scan clears the names does not put what it
// found into the new scan's cache.
func TestLookupBeforeClearNamesDropped(t *testing.T) {
	const ip = "192.0.2.40"
	entered, release := blockingLookups(t, "before-start")

	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	s.state.Hosts = []models.HostEntry{{IP: ip, MAC: "00:1b:21:00:00:04", IPVersion: 4}}

	done := make(chan struct{})
	go func() { s.resolveHostnames(context.Background()); close(done) }()
	waitSignal(t, entered, "the lookup")
	s.clearNames()
	close(release)
	waitSignal(t, done, "resolveHostnames")

	s.hostnameMu.RLock()
	name, cached := s.hostnameMap[ip]
	s.hostnameMu.RUnlock()
	if cached {
		t.Fatalf("the cleared cache holds %q for %s from the lookup before", name, ip)
	}
}

// A miss found by a lookup still out when a new scan clears the names does
// not keep the new scan from asking the address.
func TestMissBeforeClearNamesDropped(t *testing.T) {
	const ip = "192.0.2.41"
	entered, release := blockingLookups(t, "")

	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	s.state.Hosts = []models.HostEntry{{IP: ip, MAC: "00:1b:21:00:00:05", IPVersion: 4}}

	done := make(chan struct{})
	go func() { s.resolveHostnames(context.Background()); close(done) }()
	waitSignal(t, entered, "the lookup")
	s.clearNames()
	close(release)
	waitSignal(t, done, "resolveHostnames")

	s.hostnameMu.RLock()
	_, missed := s.hostnameMiss[ip]
	s.hostnameMu.RUnlock()
	if missed {
		t.Fatalf("the cleared cache marks %s as missed by the lookup before", ip)
	}
}

// Forgetting many addresses, with and without a lookup out, does not leave
// a forget mark per address behind once no lookup is out.
func TestNameGenBounded(t *testing.T) {
	const n = 300
	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	old := resolveHostnamesFn
	t.Cleanup(func() { resolveHostnamesFn = old })

	for i := range n {
		ip := fmt.Sprintf("2001:db8::%x", i+1)
		entered := make(chan struct{})
		release := make(chan struct{})
		resolveHostnamesFn = func(context.Context, []string) []models.HostnameEntry {
			close(entered)
			<-release
			return nil
		}
		s.state.Mu.Lock()
		s.state.Hosts = []models.HostEntry{{IP: ip, MAC: "00:1b:21:00:00:06", IPVersion: 6}}
		s.state.Mu.Unlock()

		done := make(chan struct{})
		go func() { s.resolveHostnames(context.Background()); close(done) }()
		waitSignal(t, entered, "the lookup")
		s.state.Mu.Lock()
		s.state.Hosts = nil
		s.forgetHosts([]string{ip})
		s.state.Mu.Unlock()
		close(release)
		waitSignal(t, done, "resolveHostnames")

		// And one forgotten while nothing is out.
		s.state.Mu.Lock()
		s.forgetHosts([]string{fmt.Sprintf("2001:db8:1::%x", i+1)})
		s.state.Mu.Unlock()
	}

	s.hostnameMu.RLock()
	size := len(s.nameGen)
	s.hostnameMu.RUnlock()
	if size != 0 {
		t.Fatalf("nameGen holds %d addresses after %d forgets with no lookup out, want 0", size, 2*n)
	}
}

// A forget mark is kept while a lookup that started before it is still out,
// even when other lookups start and end in between: the result of the first
// is dropped.
func TestForgetKeptForLongLookup(t *testing.T) {
	const ip = "192.0.2.50"
	entered, release := blockingLookups(t, "old-device")

	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	s.state.Hosts = []models.HostEntry{{IP: ip, MAC: "00:1b:21:00:00:07", IPVersion: 4}}

	done := make(chan struct{})
	go func() { s.resolveHostnames(context.Background()); close(done) }()
	waitSignal(t, entered, "the long lookup")

	for range 3 {
		s.state.Mu.Lock()
		s.forgetHosts([]string{ip})
		s.state.Mu.Unlock()
		// A lookup that starts and ends while the long one is out.
		s.resolveHostnames(context.Background())
	}

	close(release)
	waitSignal(t, done, "the long lookup")

	s.hostnameMu.RLock()
	name, cached := s.hostnameMap[ip]
	size := len(s.nameGen)
	s.hostnameMu.RUnlock()
	if cached && name == "old-device" {
		t.Fatalf("hostnameMap holds %q for %s from the lookup started before the forget", name, ip)
	}
	if size != 0 {
		t.Fatalf("nameGen holds %d addresses after every lookup ended, want 0", size)
	}
}
