package scanner

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/models"
)

// probeTestHosts makes a scanner that knows n IPv4 hosts and a SYN scan that
// finds port 80 open on each, and returns the scanner and the addresses.
func probeTestHosts(t *testing.T, n int) (*Scanner, []string) {
	t.Helper()
	s := NewScanner(nil, net.ParseIP("192.0.2.1"), nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	ips := make([]string, n)
	for i := range n {
		ips[i] = fmt.Sprintf("192.0.2.%d", 10+i)
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ips[i], MAC: fmt.Sprintf("00:1b:21:00:01:%02x", i), IPVersion: 4})
	}
	old := synScanIPv4Fn
	synScanIPv4Fn = func(_ *net.Interface, _ net.IP, targets []net.IP, _ []int, _ time.Duration, _ <-chan struct{}) (map[string][]int, error) {
		open := make(map[string][]int, len(targets))
		for _, ip := range targets {
			open[ip.String()] = []int{80}
		}
		return open, nil
	}
	t.Cleanup(func() { synScanIPv4Fn = old })
	return s, ips
}

func noteScanDoneOf(s *Scanner) int {
	s.noteScanMu.RLock()
	defer s.noteScanMu.RUnlock()
	return s.noteScanDone
}

// After a SYN scan the hosts are service-probed 16 at once, not one after
// another, and every host still gets its own note.
func TestServiceProbesRunHostsInParallel(t *testing.T) {
	const n, workers = 40, 16
	const perHost = 150 * time.Millisecond
	fakeLookups(t)
	s, ips := probeTestHosts(t, n)

	var mu sync.Mutex
	calls := map[string]int{}
	var inflight, peak atomic.Int32
	old := probeServicesFn
	probeServicesFn = func(ip string, ports []int, _ <-chan struct{}) (string, string) {
		mu.Lock()
		calls[ip]++
		mu.Unlock()
		cur := inflight.Add(1)
		for {
			p := peak.Load()
			if cur <= p || peak.CompareAndSwap(p, cur) {
				break
			}
		}
		time.Sleep(perHost)
		inflight.Add(-1)
		return fmt.Sprintf("HTTP %v %s", ports, ip), ""
	}
	t.Cleanup(func() { probeServicesFn = old })

	begin := time.Now()
	s.resolveNotes(s.noteScanGen, make(chan struct{}), ips, nil)
	elapsed := time.Since(begin)
	t.Logf("%d hosts at %v each took %v", n, perHost, elapsed)

	if got := peak.Load(); got != workers {
		t.Errorf("at most %d hosts were probed at once, want %d", got, workers)
	}
	if limit := n * perHost / 2; elapsed >= limit {
		t.Errorf("probing %d hosts at %v each took %v, want under %v", n, perHost, elapsed, limit)
	}
	for _, ip := range ips {
		if calls[ip] != 1 {
			t.Errorf("%s was probed %d times, want 1", ip, calls[ip])
		}
	}
	for _, h := range s.GetHosts() {
		if want := fmt.Sprintf("HTTP [80] %s", h.IP); h.Note != want {
			t.Errorf("note of %s is %q, want %q", h.IP, h.Note, want)
		}
	}
	if got := noteScanDoneOf(s); got != n {
		t.Errorf("%d hosts counted done, want %d", got, n)
	}
}

// Once the scan is stopped no new host is probed: only the hosts whose
// probes were already out finish. Stopped in the common ports step, no host
// counts done, as none has had its other ports scanned.
func TestServiceProbesStopStartsNoNewHost(t *testing.T) {
	const n, workers = 40, 16
	fakeLookups(t)
	s, ips := probeTestHosts(t, n)

	var calls atomic.Int32
	entered := make(chan struct{}, n)
	release := make(chan struct{})
	old := probeServicesFn
	probeServicesFn = func(string, []int, <-chan struct{}) (string, string) {
		calls.Add(1)
		entered <- struct{}{}
		<-release
		return "", ""
	}
	t.Cleanup(func() { probeServicesFn = old })

	bg := make(chan struct{})
	done := make(chan struct{})
	go func() { s.resolveNotes(s.noteScanGen, bg, ips, nil); close(done) }()
	for i := range workers {
		waitSignal(t, entered, fmt.Sprintf("probe %d of the first %d", i+1, workers))
	}
	close(bg)
	close(release)
	waitSignal(t, done, "resolveNotes")

	if got := calls.Load(); got != workers {
		t.Fatalf("%d hosts were probed, want only the %d out when the scan stopped", got, workers)
	}
	if got := noteScanDoneOf(s); got != 0 {
		t.Fatalf("%d hosts counted done, want 0", got)
	}
}
