package scanner

import (
	"context"
	"net"
	"testing"
	"time"

	"net-finder/internal/protocol"
)

// learnCase is passive learning of one IP version: a frame from an address
// in no known subnet, the list it goes to and the sweep that follows.
type learnCase struct {
	name    string
	ingest  func(s *Scanner, gen uint64, bg <-chan struct{})
	subnets func(s *Scanner) []*net.IPNet
	learned func(s *Scanner) int
}

func learnCases() []learnCase {
	v4 := map[string]string{net.IPv4(10, 77, 0, 9).String(): "00:11:22:00:00:77"}
	v6 := map[string]string{"2001:db8:77::9": "00:11:22:00:00:77"}
	return []learnCase{
		{"arp",
			func(s *Scanner, gen uint64, bg <-chan struct{}) { s.ingestObserved(gen, bg, v4, map[string][]string{}) },
			(*Scanner).snapshotSubnets, func(s *Scanner) int { return learnedCount(s, 4) }},
		{"ndp",
			func(s *Scanner, gen uint64, bg <-chan struct{}) {
				s.ingestObservedV6(gen, bg, v6, map[string][]string{})
			},
			(*Scanner).snapshotSubnetsV6, func(s *Scanner) int { return learnedCount(s, 6) }},
	}
}

// learnScanner returns a scanner whose sweeps of learned subnets send
// nothing and tell sweeps whether they were live.
func learnScanner(t *testing.T) (s *Scanner, sweeps chan bool) {
	t.Helper()
	s = loopbackScanner(t)
	setSelf(s, func(me *identity) { me.ip = net.IPv4(192, 0, 2, 5).To4() })
	setSelf(s, func(me *identity) { me.ip6 = net.ParseIP("2001:db8::5") })
	fakeLookups(t)
	t.Cleanup(s.nameJobs.Wait)
	sweeps = make(chan bool, 8)
	oldRouted, oldStream, oldNDP := routedSubnets, l3ProbeStream, ndpScanFn
	t.Cleanup(func() { routedSubnets, l3ProbeStream, ndpScanFn = oldRouted, oldStream, oldNDP })
	// Behind a router, so no ARP is sent.
	routedSubnets = func(string) []*net.IPNet { return []*net.IPNet{cidr(t, net.IPv4(10, 0, 0, 0), 8)} }
	l3ProbeStream = func(ctx context.Context, _ []*net.IPNet, _ net.IP, _ time.Duration, _ func(string)) map[string]bool {
		sweeps <- ctx.Err() == nil
		return nil
	}
	ndpScanFn = func(ctx context.Context, _ *net.Interface, _ net.IP, _ net.HardwareAddr, _ []*net.IPNet, _ time.Duration) (*protocol.NDPResult, error) {
		sweeps <- ctx.Err() == nil
		return protocol.NewNDPResult(), nil
	}
	return s, sweeps
}

// The watch of a scan that was replaced used to add the subnet it had just
// heard of to the new scan's list, after the new scan had taken its copy, and
// its own sweep of the subnet ended at once. The new scan's watch then knew
// the subnet, so nothing ever swept it.
func TestReplacedWatchLeavesNewSubnetsToTheNewOne(t *testing.T) {
	for _, c := range learnCases() {
		t.Run(c.name, func(t *testing.T) {
			s, sweeps := learnScanner(t)
			oldBG, newBG := make(chan struct{}), make(chan struct{})
			t.Cleanup(func() { close(newBG) })
			close(oldBG)
			s.dataGen = 2
			before := len(c.subnets(s))

			c.ingest(s, 1, oldBG)
			if got := c.subnets(s); len(got) != before || c.learned(s) != 0 {
				t.Errorf("the replaced watch added %v (%d learned)", got[before:], c.learned(s))
			}
			c.ingest(s, 2, newBG)
			if got := len(c.subnets(s)) - before; got != 1 || c.learned(s) != 1 {
				t.Errorf("%d subnets added, %d learned, want 1", got, c.learned(s))
			}
			select {
			case live := <-sweeps:
				if !live {
					t.Error("the subnet's sweep had been stopped before it began")
				}
			case <-time.After(5 * time.Second):
				t.Error("nothing swept the new subnet")
			}
		})
	}
}

// A scan begins by moving dataGen under state.Mu, so a subnet is added under
// it too: while it is held, by a scan about to begin, none is.
func TestSubnetIsLearnedUnderTheGenerationLock(t *testing.T) {
	for _, c := range learnCases() {
		t.Run(c.name, func(t *testing.T) {
			s, sweeps := learnScanner(t)
			bg := make(chan struct{})
			t.Cleanup(func() { close(bg) })
			before := len(c.subnets(s))
			s.state.Mu.RLock()
			done := make(chan struct{})
			go func() { c.ingest(s, 0, bg); close(done) }()
			waiting := writerWaiting(s)
			got := len(c.subnets(s))
			s.state.Mu.RUnlock()
			waitSignal(t, done, "the watch window")
			if !waiting || got != before {
				t.Errorf("a subnet was added while state.Mu was held (waiting for it: %v, %d added)", waiting, got-before)
			}
			select {
			case <-sweeps:
			case <-time.After(5 * time.Second):
				t.Error("nothing swept the new subnet")
			}
		})
	}
}
