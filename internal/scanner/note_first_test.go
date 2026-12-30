package scanner

import (
	"context"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"net-finder/internal/hostname"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// The first note of a service scan over many hosts comes once the common
// ports are SYN-scanned, not after the whole port range of the first batch,
// and every port of every host is still sent once and only once.
func TestFirstNoteBeforeFullPortSweep(t *testing.T) {
	const n = 300
	want := []int{80, 40000}
	fakeLookups(t)
	s := NewScanner(nil, net.ParseIP("192.0.2.1"), nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	ips := make([]string, n)
	for i := range n {
		if i < 200 {
			ips[i] = fmt.Sprintf("192.0.2.%d", 10+i)
		} else {
			ips[i] = fmt.Sprintf("198.51.100.%d", 10+i-200)
		}
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ips[i], IPVersion: 4})
	}

	var mu sync.Mutex
	sent := map[string]*[65536]uint8{}
	pairs := 0
	firstProbeAt := -1
	probed := map[string][]int{}
	oldSYN := synScanIPv4Fn
	synScanIPv4Fn = func(_ *net.Interface, _ net.IP, targets []net.IP, ports []int, _ time.Duration, _ <-chan struct{}) (map[string][]int, error) {
		mu.Lock()
		defer mu.Unlock()
		open := map[string][]int{}
		for _, ip := range targets {
			seen := sent[ip.String()]
			if seen == nil {
				seen = new([65536]uint8)
				sent[ip.String()] = seen
			}
			for _, p := range ports {
				seen[p]++
			}
			pairs += len(ports)
			for _, p := range want {
				if slices.Contains(ports, p) {
					open[ip.String()] = append(open[ip.String()], p)
				}
			}
		}
		return open, nil
	}
	t.Cleanup(func() { synScanIPv4Fn = oldSYN })
	oldProbe := probeServicesFn
	probeServicesFn = func(ip string, ports []int, _ <-chan struct{}) (string, string) {
		mu.Lock()
		defer mu.Unlock()
		if firstProbeAt < 0 {
			firstProbeAt = pairs
		}
		probed[ip] = append(probed[ip], ports...)
		return fmt.Sprintf("HTTP %s", ip), ""
	}
	t.Cleanup(func() { probeServicesFn = oldProbe })

	if retry := s.resolveNotes(s.noteScanGen, make(chan struct{}), ips, nil); len(retry) != 0 {
		t.Fatalf("left for a later pass: %v, want none", retry)
	}

	mu.Lock()
	defer mu.Unlock()
	if full := noteBatchSize * 65535; firstProbeAt < 0 || firstProbeAt >= full {
		t.Errorf("the first host was probed after %d port SYNs, want fewer than the %d of the first batch's full sweep", firstProbeAt, full)
	} else if common := n * len(hostname.TopPorts()); firstProbeAt > common {
		t.Errorf("the first host was probed after %d port SYNs, want no more than the %d of the common ports of every host", firstProbeAt, common)
	}
	if total := n * 65535; pairs != total {
		t.Errorf("%d port SYNs in all, want %d (every port of every host once)", pairs, total)
	}
	for _, ip := range ips {
		seen := sent[ip]
		if seen == nil {
			t.Errorf("%s: no SYN sent", ip)
			break
		}
		if seen[0] != 0 {
			t.Errorf("%s: port 0 sent %d times", ip, seen[0])
			break
		}
		if p := slices.IndexFunc(seen[1:], func(c uint8) bool { return c != 1 }); p >= 0 {
			t.Errorf("%s: port %d sent %d times, want 1..65535 each once", ip, p+1, seen[p+1])
			break
		}
	}
	for _, ip := range ips {
		got := slices.Compact(slices.Sorted(slices.Values(probed[ip])))
		if !slices.Equal(got, want) {
			t.Errorf("%s: probed ports %v, want %v", ip, got, want)
			break
		}
	}
	s.sameHost.mu.Lock()
	for _, ip := range ips {
		if got := slices.Sorted(slices.Values(s.sameHost.openPorts[ip])); !slices.Equal(got, want) {
			t.Errorf("%s: open ports recorded %v, want %v", ip, got, want)
			break
		}
	}
	s.sameHost.mu.Unlock()
	if total, done, running := noteCounts(s); total != n || done != n || running {
		t.Errorf("note scan total=%d done=%d running=%v, want %d %d false", total, done, running, n, n)
	}
	s.state.Mu.Lock()
	for _, h := range s.state.Hosts {
		if h.Note != "HTTP "+h.IP {
			t.Errorf("%s: note %q, want %q", h.IP, h.Note, "HTTP "+h.IP)
			break
		}
	}
	s.state.Mu.Unlock()
}

// A host the common ports step reached but the step of the other ports could
// not send to is left for a later pass and not counted, while the other host
// is probed on what each step found.
func TestSYNSecondStepFailureLeavesHostForNextPass(t *testing.T) {
	const reached, missed = "192.0.2.70", "192.0.2.71"
	fakeLookups(t)
	s := NewScanner(nil, net.ParseIP("192.0.2.1"), nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	s.state.Hosts = []models.HostEntry{{IP: reached, IPVersion: 4}, {IP: missed, IPVersion: 4}}
	buf := captureLog(t, logx.LevelInfo)

	var calls int
	oldSYN := synScanIPv4Fn
	synScanIPv4Fn = func(_ *net.Interface, _ net.IP, targets []net.IP, ports []int, _ time.Duration, _ <-chan struct{}) (map[string][]int, error) {
		calls++
		if calls == 1 {
			return map[string][]int{reached: {80}, missed: {22}}, nil
		}
		return map[string][]int{reached: {40000}}, &protocol.SYNScanError{Hosts: []string{missed}, Err: syscall.ENOBUFS}
	}
	t.Cleanup(func() { synScanIPv4Fn = oldSYN })
	var mu sync.Mutex
	probed := map[string][][]int{}
	oldProbe := probeServicesFn
	probeServicesFn = func(ip string, ports []int, _ <-chan struct{}) (string, string) {
		mu.Lock()
		defer mu.Unlock()
		probed[ip] = append(probed[ip], ports)
		return "", ""
	}
	t.Cleanup(func() { probeServicesFn = oldProbe })

	retry := s.resolveNotes(s.noteScanGen, make(chan struct{}), []string{reached, missed}, nil)

	if want := []string{missed}; !slices.Equal(retry, want) {
		t.Errorf("left for a later pass: %v, want %v", retry, want)
	}
	if calls != 2 {
		t.Errorf("%d SYN scans, want 2 (common ports, then the rest)", calls)
	}
	mu.Lock()
	if want := map[string][][]int{reached: {{80}, {40000}}, missed: {{22}}}; !reflect.DeepEqual(probed, want) {
		t.Errorf("probed %v, want %v", probed, want)
	}
	mu.Unlock()
	if got := openPortsOf(s, reached); !slices.Equal(got, []int{80, 40000}) {
		t.Errorf("open ports of %s are %v, want [80 40000]", reached, got)
	}
	if total, done, running := noteCounts(s); total != 1 || done != 1 || running || commonCount(s) != 1 {
		t.Errorf("note scan total=%d done=%d common=%d running=%v, want 1 1 1 false", total, done, commonCount(s), running)
	}
	if n := strings.Count(buf.String(), "SYN scan could not run for 1 of 2 IPv4 hosts"); n != 1 {
		t.Errorf("%d warnings for the failed scan, want 1:\n%s", n, buf.String())
	}
}

// A host whose certificate names differ by port is named after the lowest
// one, as when all its ports were probed at once, even when that port is
// not a common one and the common ports step named it first. A name a
// lookup found is kept.
func TestCertNameOfLowestPortAcrossSteps(t *testing.T) {
	const ip, named = "192.0.2.80", "192.0.2.81"
	certs := map[int]string{4433: "cert-4433", 8443: "cert-8443"}
	fakeLookups(t)
	s := NewScanner(nil, net.ParseIP("192.0.2.1"), nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	s.state.Hosts = []models.HostEntry{{IP: ip, IPVersion: 4}, {IP: named, IPVersion: 4, Hostname: "looked-up"}}
	s.hostnameMap[named] = "looked-up"

	oldSYN := synScanIPv4Fn
	synScanIPv4Fn = func(_ *net.Interface, _ net.IP, targets []net.IP, ports []int, _ time.Duration, _ <-chan struct{}) (map[string][]int, error) {
		open := map[string][]int{}
		for _, t := range targets {
			for p := range certs {
				if slices.Contains(ports, p) {
					open[t.String()] = append(open[t.String()], p)
				}
			}
		}
		return open, nil
	}
	t.Cleanup(func() { synScanIPv4Fn = oldSYN })
	// Like hostname.ServiceProbe: the name is that of the lowest port with
	// a certificate among all the ports given so far.
	var mu sync.Mutex
	lowest := map[string]int{}
	var calls [][]int
	oldProbe := probeServicesFn
	probeServicesFn = func(ip string, ports []int, _ <-chan struct{}) (string, string) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, slices.Clone(ports))
		for _, p := range ports {
			if lowest[ip] == 0 || p < lowest[ip] {
				lowest[ip] = p
			}
		}
		return "HTTPS", certs[lowest[ip]]
	}
	t.Cleanup(func() { probeServicesFn = oldProbe })

	s.resolveNotes(s.noteScanGen, make(chan struct{}), []string{ip, named}, nil)

	mu.Lock()
	if len(calls) != 4 {
		t.Errorf("probed %v, want each host once per step", calls)
	}
	mu.Unlock()
	s.state.Mu.Lock()
	got := map[string]string{ip: s.state.Hosts[0].Hostname, named: s.state.Hosts[1].Hostname}
	s.state.Mu.Unlock()
	if want := map[string]string{ip: "cert-4433", named: "looked-up"}; !reflect.DeepEqual(got, want) {
		t.Errorf("host names %v, want %v", got, want)
	}
	s.hostnameMu.RLock()
	cert := s.certNames[ip]
	s.hostnameMu.RUnlock()
	if cert != "cert-4433" {
		t.Errorf("certificate name of %s is %q, want %q", ip, cert, "cert-4433")
	}

	s.resolveHostnames(context.Background())
	s.state.Mu.Lock()
	got = map[string]string{ip: s.state.Hosts[0].Hostname, named: s.state.Hosts[1].Hostname}
	s.state.Mu.Unlock()
	if want := map[string]string{ip: "cert-4433", named: "looked-up"}; !reflect.DeepEqual(got, want) {
		t.Errorf("host names after a name lookup %v, want %v", got, want)
	}
}

// commonCount returns how many hosts the note scan counts as done with
// their common ports.
func commonCount(s *Scanner) int {
	s.noteScanMu.RLock()
	defer s.noteScanMu.RUnlock()
	return s.noteScanCommon
}

// The hosts done with their common ports are counted while the common ports
// step runs, before any host is done with every port, and the status shows
// both counts.
func TestCommonPortsCountedBeforeDone(t *testing.T) {
	const n = 300
	fakeLookups(t)
	s := NewScanner(nil, net.ParseIP("192.0.2.1"), nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	ips := make([]string, n)
	for i := range n {
		if i < 200 {
			ips[i] = fmt.Sprintf("192.0.2.%d", 10+i)
		} else {
			ips[i] = fmt.Sprintf("198.51.100.%d", 10+i-200)
		}
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ips[i], IPVersion: 4})
	}

	type counts struct{ common, done int }
	var mu sync.Mutex
	var atRest []counts
	var duringCommon []int
	probes := 0
	oldSYN := synScanIPv4Fn
	synScanIPv4Fn = func(_ *net.Interface, _ net.IP, targets []net.IP, ports []int, _ time.Duration, _ <-chan struct{}) (map[string][]int, error) {
		mu.Lock()
		defer mu.Unlock()
		open := map[string][]int{}
		if slices.Contains(ports, 80) {
			for _, ip := range targets {
				open[ip.String()] = []int{80}
			}
		} else {
			_, done, _ := noteCounts(s)
			atRest = append(atRest, counts{commonCount(s), done})
		}
		return open, nil
	}
	t.Cleanup(func() { synScanIPv4Fn = oldSYN })
	oldProbe := probeServicesFn
	probeServicesFn = func(string, []int, <-chan struct{}) (string, string) {
		_, done, _ := noteCounts(s)
		mu.Lock()
		probes++
		if done == 0 {
			duringCommon = append(duringCommon, commonCount(s))
		}
		mu.Unlock()
		return "HTTP", ""
	}
	t.Cleanup(func() { probeServicesFn = oldProbe })

	s.resolveNotes(s.noteScanGen, make(chan struct{}), ips, nil)

	mu.Lock()
	defer mu.Unlock()
	if probes != n || slices.Max(append(duringCommon, 0)) == 0 {
		t.Errorf("%d probes, highest common ports count while no host was done %d; want %d probes and a count that rises",
			probes, slices.Max(append(duringCommon, 0)), n)
	}
	// The probes of one SYN scan may still run in the next one, those of the
	// scan before it do not.
	least := []counts{{0, 0}, {n, 0}, {n, 128}}
	if len(atRest) != len(least) {
		t.Fatalf("%d batches of the other ports, want %d", len(atRest), len(least))
	}
	for i, c := range atRest {
		if c.common < least[i].common || c.done < least[i].done || c.done > i*noteBatchSize || c.common > n || c.done > c.common {
			t.Errorf("(common, done) as batch %d of the other ports began: %v, want at least %v", i+1, c, least[i])
		}
	}
	ns := s.GetStatus()["noteScan"].(map[string]interface{})
	if ns["commonDone"] != n || ns["done"] != n || ns["total"] != n {
		t.Errorf("noteScan status %v, want commonDone, done and total %d", ns, n)
	}
}

// A host the connect scan is done with is done with its common ports too.
func TestConnectScanCountsCommonPorts(t *testing.T) {
	ips := []string{"192.0.2.40", "192.0.2.41"}
	fakeLookups(t)
	oldStream := resolveNotesStreamFn
	resolveNotesStreamFn = func(ips []string, _ <-chan struct{}, _ func(ip, note, name string), onHostDone func()) {
		for range ips {
			onHostDone()
		}
	}
	t.Cleanup(func() { resolveNotesStreamFn = oldStream })
	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)

	s.resolveNotes(s.noteScanGen, make(chan struct{}), ips, nil)

	if total, done, _ := noteCounts(s); total != 2 || done != 2 || commonCount(s) != 2 {
		t.Errorf("total=%d done=%d common=%d, want 2 2 2", total, done, commonCount(s))
	}
}
