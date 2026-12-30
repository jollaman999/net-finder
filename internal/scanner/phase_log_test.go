package scanner

import (
	"context"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
)

// captureLog sends the shared logger's lines to a buffer at level lv until
// the test ends.
func captureLog(t *testing.T, lv logx.Level) *lockedBuf {
	t.Helper()
	var buf lockedBuf
	oldLevel := logx.GetLevel()
	logx.SetOutput(&buf)
	logx.SetLevel(lv)
	t.Cleanup(func() {
		logx.SetOutput(os.Stderr)
		logx.SetLevel(oldLevel)
	})
	return &buf
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// logMatches returns the submatches of every logged line re matches.
func logMatches(buf *lockedBuf, re *regexp.Regexp) [][]string {
	var out [][]string
	for _, line := range strings.Split(buf.String(), "\n") {
		if m := re.FindStringSubmatch(line); m != nil {
			out = append(out, m)
		}
	}
	return out
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func parseDur(t *testing.T, s string) time.Duration {
	t.Helper()
	d, err := time.ParseDuration(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

var (
	commonLineRE = regexp.MustCompile(`\[(INFO|DEBUG)\] service scan common ports \(IPv4\) complete: (\d+) hosts, (\d+) open ports, SYN scan (\S+), probes (\S+)$`)
	batchLineRE  = regexp.MustCompile(`\[(INFO|DEBUG)\] service scan batch (\d+)/(\d+) \(IPv4\) complete: (\d+) hosts, (\d+) open ports, SYN scan (\S+), probes (\S+)$`)
	passLineRE   = regexp.MustCompile(`\[(INFO|DEBUG)\] service scan of (\d+) IPv4 and (\d+) IPv6 hosts complete in (\S+): (\d+) batches, (\d+) open ports, SYN scan (\S+), probes (\S+)(?: \(\S+ of it during SYN scans\))?$`)
)

// A service scan pass logs how long its SYN scans and its service probes
// took, each on its own, so a slow pass shows which of the two was slow:
// once for the common ports step, once for each batch of the other ports,
// and in all.
func TestServiceScanLogsSYNAndProbeTimeApart(t *testing.T) {
	const n = 20
	const slow = 300 * time.Millisecond
	for _, tc := range []struct {
		name            string
		synWait, prWait time.Duration
	}{
		{"slow SYN scan", slow, 0},
		{"slow probes", 0, slow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeLookups(t)
			s, ips := probeTestHosts(t, n)
			fakeSYN := synScanIPv4Fn
			synScanIPv4Fn = func(iface *net.Interface, src net.IP, targets []net.IP, ports []int, timeout time.Duration, bg <-chan struct{}) (map[string][]int, error) {
				time.Sleep(tc.synWait)
				return fakeSYN(iface, src, targets, ports, timeout, bg)
			}
			oldProbe := probeServicesFn
			probeServicesFn = func(string, []int, <-chan struct{}) (string, string) {
				time.Sleep(tc.prWait)
				return "", ""
			}
			t.Cleanup(func() { probeServicesFn = oldProbe })
			buf := captureLog(t, logx.LevelInfo)

			s.resolveNotes(s.noteScanGen, make(chan struct{}), ips, nil)

			commons := logMatches(buf, commonLineRE)
			if len(commons) != 1 {
				t.Fatalf("%d common ports lines, want 1:\n%s", len(commons), buf.String())
			}
			c := commons[0]
			if c[1] != "INFO" || atoi(t, c[2]) != n || atoi(t, c[3]) != n {
				t.Fatalf("common ports line %q, want INFO of %d hosts with %d open ports", c[0], n, n)
			}
			batches := logMatches(buf, batchLineRE)
			if len(batches) != 1 {
				t.Fatalf("%d batch lines, want 1:\n%s", len(batches), buf.String())
			}
			b := batches[0]
			if b[1] != "INFO" || b[2] != "1" || b[3] != "1" || atoi(t, b[4]) != n || atoi(t, b[5]) != n {
				t.Fatalf("batch line %q, want INFO batch 1/1 of %d hosts with %d open ports", b[0], n, n)
			}
			// Port 80 is a common port: it is probed in the first step and
			// the second finds nothing new to probe.
			cSyn, cProbe := parseDur(t, c[4]), parseDur(t, c[5])
			syn, probe := parseDur(t, b[6]), parseDur(t, b[7])
			if tc.synWait > 0 && (cSyn < slow || syn < slow || cProbe >= slow || probe >= slow) {
				t.Fatalf("lines %q and %q: want SYN scans of at least %v and probes under it", c[0], b[0], slow)
			}
			if tc.prWait > 0 && (cProbe < slow || cSyn >= slow || syn >= slow) {
				t.Fatalf("lines %q and %q: want the common ports probes at least %v and SYN scans under it", c[0], b[0], slow)
			}

			passes := logMatches(buf, passLineRE)
			if len(passes) != 1 {
				t.Fatalf("%d pass lines, want 1:\n%s", len(passes), buf.String())
			}
			p := passes[0]
			if p[1] != "INFO" || atoi(t, p[2]) != n || p[3] != "0" || p[5] != "1" || atoi(t, p[6]) != n {
				t.Fatalf("pass line %q, want INFO with %d IPv4 hosts, 1 batch, %d open ports", p[0], n, n)
			}
			near := func(a, b time.Duration) bool { return (a - b).Abs() <= 2*time.Millisecond }
			if !near(parseDur(t, p[7]), cSyn+syn) || !near(parseDur(t, p[8]), cProbe+probe) {
				t.Fatalf("pass line %q: SYN and probe totals differ from the steps' %v and %v", p[0], cSyn+syn, cProbe+probe)
			}
			if took := parseDur(t, p[4]); took < slow {
				t.Fatalf("pass line %q: took %v, want at least %v", p[0], took, slow)
			}
		})
	}
}

// A pass of more batches than noteBatchInfoMax logs each batch at debug
// and only its total at info, so a big scan does not fill the log.
func TestServiceScanBatchLinesAtDebugWhenMany(t *testing.T) {
	const n = 200 // two batches
	for _, tc := range []struct {
		infoMax   int
		wantLevel string
	}{
		{1, "DEBUG"},
		{2, "INFO"},
	} {
		t.Run(tc.wantLevel, func(t *testing.T) {
			fakeLookups(t)
			s, ips := probeTestHosts(t, n)
			oldProbe, oldMax := probeServicesFn, noteBatchInfoMax
			probeServicesFn = func(string, []int, <-chan struct{}) (string, string) { return "", "" }
			noteBatchInfoMax = tc.infoMax
			t.Cleanup(func() { probeServicesFn, noteBatchInfoMax = oldProbe, oldMax })
			buf := captureLog(t, logx.LevelDebug)

			s.resolveNotes(s.noteScanGen, make(chan struct{}), ips, nil)

			batches := logMatches(buf, batchLineRE)
			if len(batches) != 2 {
				t.Fatalf("%d batch lines, want 2:\n%s", len(batches), buf.String())
			}
			hosts := 0
			for i, b := range batches {
				if b[1] != tc.wantLevel || atoi(t, b[2]) != i+1 || b[3] != "2" {
					t.Fatalf("batch line %q, want %s batch %d/2", b[0], tc.wantLevel, i+1)
				}
				hosts += atoi(t, b[4])
			}
			if hosts != n {
				t.Fatalf("batch lines count %d hosts, want %d", hosts, n)
			}
			passes := logMatches(buf, passLineRE)
			if len(passes) != 1 || passes[0][1] != "INFO" || atoi(t, passes[0][2]) != n || passes[0][5] != "2" || atoi(t, passes[0][6]) != n {
				t.Fatalf("pass lines %q, want one INFO line of %d IPv4 hosts, 2 batches, %d open ports", passes, n, n)
			}
		})
	}
}

// The L3 probe of routed subnets logs how long it took and what it found.
func TestL3ProbeLogsItsEnd(t *testing.T) {
	fakeLookups(t)
	s := loopbackScanner(t)
	oldRouted, oldProbe := routedSubnets, l3ProbeStream
	t.Cleanup(func() { routedSubnets, l3ProbeStream = oldRouted, oldProbe })
	remote := []*net.IPNet{cidr(t, net.IPv4(192, 0, 2, 0), 24), cidr(t, net.IPv4(198, 51, 100, 0), 24)}
	routedSubnets = func(string) []*net.IPNet { return remote }
	const wait = 200 * time.Millisecond
	l3ProbeStream = func(_ context.Context, _ []*net.IPNet, _ net.IP, _ time.Duration, onAlive func(string)) map[string]bool {
		time.Sleep(wait)
		onAlive("192.0.2.7")
		onAlive("198.51.100.9")
		onAlive("198.51.100.10")
		return nil
	}
	s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: "198.51.100.10", IPVersion: 4})
	buf := captureLog(t, logx.LevelInfo)

	s.discoverRemote(context.Background(), 0, s.me(), remote)

	re := regexp.MustCompile(`\[INFO\] L3 probe of (\d+) routed subnets complete in (\S+) \(MAC harvest (\S+)\): (\d+) hosts answered, (\d+) new$`)
	m := logMatches(buf, re)
	if len(m) != 1 {
		t.Fatalf("%d L3 probe lines, want 1:\n%s", len(m), buf.String())
	}
	if m[0][1] != "2" || m[0][4] != "3" || m[0][5] != "2" {
		t.Fatalf("L3 probe line %q, want 2 subnets, 3 hosts answered, 2 new", m[0][0])
	}
	if took := parseDur(t, m[0][2]); took < wait {
		t.Fatalf("L3 probe line %q: took %v, want at least %v", m[0][0], took, wait)
	}
}

// The end of the scan phase is logged with its length and the hosts found.
func TestScanCompleteLogged(t *testing.T) {
	s := loopbackScanner(t)
	buf := captureLog(t, logx.LevelInfo)
	s.Start()
	st := waitStatus(t, s, "done")
	hosts := len(s.GetHosts())

	re := regexp.MustCompile(`\[INFO\] scan complete in (\S+): (\d+) hosts$`)
	m := logMatches(buf, re)
	if len(m) != 1 {
		t.Fatalf("%d scan complete lines, want 1:\n%s", len(m), buf.String())
	}
	if atoi(t, m[0][2]) != hosts {
		t.Fatalf("scan complete line %q, want %d hosts", m[0][0], hosts)
	}
	took := parseDur(t, m[0][1])
	elapsed := time.Duration(st["elapsedMs"].(int64)) * time.Millisecond
	if diff := took - elapsed; diff < -time.Millisecond || diff > time.Millisecond {
		t.Fatalf("scan complete line %q: took %v, want the status's elapsed %v", m[0][0], took, elapsed)
	}
}
