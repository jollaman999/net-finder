package scanner

import (
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// A SYN scan that could not run (no raw socket without root) leaves its
// hosts unmarked, so the next pass of the note scan tries them again
// instead of taking them for hosts with no open port, and says so once.
func TestSYNScanFailureLeavesHostsForNextPass(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the raw socket has to fail: run as a user other than root")
	}
	const first, second = "192.0.2.60", "192.0.2.61"
	s := loopbackScanner(t)
	setSelf(s, func(me *identity) { me.ip = net.ParseIP("127.0.0.1") })
	var buf lockedBuf
	logx.SetOutput(&buf)
	old := noteQueueDelay
	noteQueueDelay = 10 * time.Millisecond
	t.Cleanup(func() { noteQueueDelay = old })
	oldProbe := probeServicesFn
	probeServicesFn = func(string, []int, <-chan struct{}) (string, string) { return "", "" }
	t.Cleanup(func() { probeServicesFn = oldProbe })

	var mu sync.Mutex
	calls := map[string]int{}
	oldSYN := synScanIPv4Fn
	synScanIPv4Fn = func(iface *net.Interface, src net.IP, targets []net.IP, ports []int, timeout time.Duration, stop <-chan struct{}) (map[string][]int, error) {
		mu.Lock()
		for _, ip := range targets {
			calls[ip.String()]++
		}
		mu.Unlock()
		return protocol.SYNScanIPv4(iface, src, targets, ports, timeout, stop)
	}
	t.Cleanup(func() { synScanIPv4Fn = oldSYN })
	callsOf := func(ip string) int {
		mu.Lock()
		defer mu.Unlock()
		return calls[ip]
	}

	s.noteScanMu.Lock()
	s.noteScanGen = 1
	s.noteScanMu.Unlock()
	s.state.Mu.Lock()
	s.state.Hosts = []models.HostEntry{{IP: first, IPVersion: 4}}
	s.state.Mu.Unlock()

	bg := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		s.backgroundResolveNotes(1, bg)
		close(finished)
	}()
	defer func() {
		close(bg)
		select {
		case <-finished:
		case <-time.After(30 * time.Second):
			t.Fatal("the note scan did not end after bg closed")
		}
	}()

	waitPass := func(ip string) {
		t.Helper()
		for range 400 {
			total, done, running := noteCounts(s)
			if callsOf(ip) > 0 && total == done && !running {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		total, done, running := noteCounts(s)
		t.Fatalf("pass for %s: SYN scans %d, total=%d done=%d running=%v", ip, callsOf(ip), total, done, running)
	}
	waitPass(first)

	s.addHosts(0, []models.HostEntry{{IP: second, IPVersion: 4}})
	waitPass(second)

	if n := callsOf(first); n != 2 {
		t.Errorf("%s was SYN-scanned %d times, want 2: the failed scan marked it done", first, n)
	}
	buf.mu.Lock()
	logged := buf.b.String()
	buf.mu.Unlock()
	if n := strings.Count(logged, "SYN scan could not run"); n != 2 {
		t.Errorf("%d warnings for the failed scans, want one per pass (2):\n%s", n, logged)
	}
}

// When the IPv6 SYN scan could send to only some hosts (one source
// address's socket failed), the others are probed on what it found, and
// only the left-out ones are returned for a later pass, with one warning.
func TestSYNScanPartialFailureProbesTheRest(t *testing.T) {
	const reached, missed = "2001:db8::1", "fe80::1"
	fakeLookups(t)
	s := NewScanner(nil, nil, net.ParseIP("2001:db8::ff"), net.ParseIP("fe80::ff"), nil, nil, nil, models.IPModeIPv6, nil)
	t.Cleanup(s.nameJobs.Wait)
	var buf lockedBuf
	logx.SetOutput(&buf)
	t.Cleanup(func() { logx.SetOutput(os.Stderr) })

	oldSYN := synScanIPv6Fn
	synScanIPv6Fn = func(_ *net.Interface, _, _ net.IP, _ []net.IP, _ []int, _ time.Duration, _ <-chan struct{}) (map[string][]int, error) {
		return map[string][]int{reached: {443}}, &protocol.SYNScanError{Hosts: []string{missed}, Err: syscall.EADDRNOTAVAIL}
	}
	t.Cleanup(func() { synScanIPv6Fn = oldSYN })
	var mu sync.Mutex
	probed := map[string][]int{}
	oldProbe := probeServicesFn
	probeServicesFn = func(ip string, ports []int, _ <-chan struct{}) (string, string) {
		mu.Lock()
		probed[ip] = ports
		mu.Unlock()
		return "", ""
	}
	t.Cleanup(func() { probeServicesFn = oldProbe })

	retry := s.resolveNotes(s.noteScanGen, make(chan struct{}), nil, []string{reached, missed})

	if want := []string{missed}; !slices.Equal(retry, want) {
		t.Errorf("left for a later pass: %v, want %v", retry, want)
	}
	mu.Lock()
	want := map[string][]int{reached: {443}}
	if !reflect.DeepEqual(probed, want) {
		t.Errorf("probed %v, want %v", probed, want)
	}
	mu.Unlock()
	if total, done, running := noteCounts(s); total != 1 || done != 1 || running {
		t.Errorf("note scan total=%d done=%d running=%v, want 1 1 false: the left-out host is not counted", total, done, running)
	}
	buf.mu.Lock()
	logged := buf.b.String()
	buf.mu.Unlock()
	if n := strings.Count(logged, "SYN scan could not run for 1 of 2 IPv6 hosts"); n != 1 {
		t.Errorf("%d warnings for the left-out host, want 1:\n%s", n, logged)
	}
}

// A host the SYN scan keeps failing on is tried again with every pass, but
// the progress counts it at most once: with hosts coming in pass after
// pass, the total never exceeds the hosts there are, and done never
// exceeds the total.
func TestSYNScanRetryKeepsProgressWithinHosts(t *testing.T) {
	const failing = "192.0.2.70"
	s := loopbackScanner(t)
	setSelf(s, func(me *identity) { me.ip = net.ParseIP("127.0.0.1") })
	old := noteQueueDelay
	noteQueueDelay = 10 * time.Millisecond
	t.Cleanup(func() { noteQueueDelay = old })
	oldProbe := probeServicesFn
	probeServicesFn = func(string, []int, <-chan struct{}) (string, string) { return "", "" }
	t.Cleanup(func() { probeServicesFn = oldProbe })

	var mu sync.Mutex
	calls := map[string]int{}
	oldSYN := synScanIPv4Fn
	synScanIPv4Fn = func(_ *net.Interface, _ net.IP, targets []net.IP, _ []int, _ time.Duration, _ <-chan struct{}) (map[string][]int, error) {
		mu.Lock()
		defer mu.Unlock()
		open := map[string][]int{}
		for _, ip := range targets {
			calls[ip.String()]++
			if ip.String() != failing {
				open[ip.String()] = []int{80}
			}
		}
		return open, &protocol.SYNScanError{Hosts: []string{failing}, Err: syscall.EPERM}
	}
	t.Cleanup(func() { synScanIPv4Fn = oldSYN })
	callsOf := func(ip string) int {
		mu.Lock()
		defer mu.Unlock()
		return calls[ip]
	}

	s.noteScanMu.Lock()
	s.noteScanGen = 1
	s.noteScanMu.Unlock()
	s.state.Mu.Lock()
	s.state.Hosts = []models.HostEntry{{IP: failing, IPVersion: 4}}
	s.state.Mu.Unlock()

	bg := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		s.backgroundResolveNotes(1, bg)
		close(finished)
	}()
	defer func() {
		close(bg)
		select {
		case <-finished:
		case <-time.After(30 * time.Second):
			t.Fatal("the note scan did not end after bg closed")
		}
	}()

	waitPass := func(ip string, n int) {
		t.Helper()
		for range 400 {
			if _, _, running := noteCounts(s); callsOf(ip) >= n && !running {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("no pass scanned %s %d times", ip, n)
	}
	waitPass(failing, 1)

	const passes = 5
	for i := range passes {
		ip := net.IPv4(192, 0, 2, byte(80+i)).String()
		s.addHosts(0, []models.HostEntry{{IP: ip, IPVersion: 4}})
		waitPass(ip, 1)
		waitPass(failing, i+2)

		s.state.Mu.RLock()
		hosts := len(s.state.Hosts)
		s.state.Mu.RUnlock()
		total, done, _ := noteCounts(s)
		if total > hosts || done > total {
			t.Fatalf("after pass %d: total=%d done=%d with %d hosts, want total <= hosts and done <= total", i+2, total, done, hosts)
		}
	}
	if n := callsOf(failing); n != passes+1 {
		t.Errorf("%s was SYN-scanned %d times, want %d: once a pass", failing, n, passes+1)
	}
	if total, done, _ := noteCounts(s); total != passes || done != passes {
		t.Errorf("total=%d done=%d, want %d each: the hosts that were scanned", total, done, passes)
	}
}

// The batch and pass log lines count only the hosts the SYN scan reached:
// a host it could not send to has no open ports or probes to report.
func TestServiceScanLogLeavesOutSYNFailedHosts(t *testing.T) {
	const n, failed = 20, 3
	fakeLookups(t)
	s, ips := probeTestHosts(t, n)
	found := synScanIPv4Fn
	synScanIPv4Fn = func(iface *net.Interface, src net.IP, targets []net.IP, ports []int, timeout time.Duration, bg <-chan struct{}) (map[string][]int, error) {
		open, _ := found(iface, src, targets, ports, timeout, bg)
		return open, &protocol.SYNScanError{Hosts: ips[:failed], Err: syscall.EPERM}
	}
	oldProbe := probeServicesFn
	probeServicesFn = func(string, []int, <-chan struct{}) (string, string) { return "", "" }
	t.Cleanup(func() { probeServicesFn = oldProbe })
	buf := captureLog(t, logx.LevelInfo)

	s.resolveNotes(s.noteScanGen, make(chan struct{}), ips, nil)

	batches := logMatches(buf, batchLineRE)
	if len(batches) != 1 || atoi(t, batches[0][4]) != n-failed || atoi(t, batches[0][5]) != n-failed {
		t.Fatalf("batch lines %q, want one of %d hosts and %d open ports", batches, n-failed, n-failed)
	}
	passes := logMatches(buf, passLineRE)
	if len(passes) != 1 || atoi(t, passes[0][2]) != n-failed || atoi(t, passes[0][6]) != n-failed {
		t.Fatalf("pass lines %q, want one of %d IPv4 hosts and %d open ports", passes, n-failed, n-failed)
	}
}
