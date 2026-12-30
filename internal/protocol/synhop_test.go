package protocol

import (
	"net"
	"syscall"
	"testing"
	"time"

	"net-finder/internal/netutil"
)

// fakeHops routes every host through hop(i) and has the kernel hold no more
// than synHeldMin SYNs for a next hop that is unresolved: the first answers
// polls times that it still is. It counts what arrives for each (host, port)
// and what is dropped.
func fakeHops(t *testing.T, hop func(i int) string, polls map[string]int) (arrived map[[2]int]int, dropped *int, send func(i, port int)) {
	t.Helper()
	oldHops, oldUnresolved, oldPoll := nextHopsFn, unresolvedFn, hopPoll
	t.Cleanup(func() { nextHopsFn, unresolvedFn, hopPoll = oldHops, oldUnresolved, oldPoll })
	hopPoll = 50 * time.Microsecond
	arrived, dropped = map[[2]int]int{}, new(int)
	held := map[string]int{}
	unresolvedFn = func(byte) map[string]bool {
		out := map[string]bool{}
		for h, n := range polls {
			if n != 0 && held[h] > 0 {
				out[h] = true
				polls[h]--
			}
		}
		return out
	}
	return arrived, dropped, func(i, port int) {
		h := hop(i)
		if polls[h] != 0 {
			if held[h]++; held[h] > synHeldMin {
				*dropped++
				return
			}
		}
		arrived[[2]int{i, port}]++
	}
}

// No SYN is dropped for a next hop the kernel has yet to resolve, whether it
// is a gateway many hosts share or a host that takes many ports, and every
// port of every host still gets one.
func TestSYNsWaitForNextHop(t *testing.T) {
	netutil.SetSYNScanRate(0)
	for _, c := range []struct {
		name         string
		hosts, ports int
		hop          func(i int) string
		polls        map[string]int
	}{
		{"hosts behind a gateway", 350, 146, func(int) string { return "gw" }, map[string]int{"gw": 20}},
		{"one host, many ports", 1, 5000, func(int) string { return "h" }, map[string]int{"h": 20}},
		{"gateway and a host on the link", 50, 1000, func(i int) string {
			if i == 7 {
				return "h"
			}
			return "gw"
		}, map[string]int{"gw": 20, "h": 5}},
	} {
		t.Run(c.name, func(t *testing.T) {
			arrived, dropped, send := fakeHops(t, c.hop, c.polls)
			hosts, ports, hops := make([]net.IP, c.hosts), make([]int, c.ports), make([]string, c.hosts)
			for i := range hosts {
				hosts[i], hops[i] = net.IPv4(127, 1, byte(i>>8), byte(i)), c.hop(i)
			}
			for i := range ports {
				ports[i] = i + 1
			}
			sendSYNRounds(hosts, ports, nil, resolveFirst(syscall.AF_INET, hosts, func() []string { return hops }, ports, nil, send))
			if *dropped != 0 {
				t.Errorf("%d SYNs dropped for an unresolved next hop, want 0", *dropped)
			}
			if len(arrived) != c.hosts*c.ports {
				t.Errorf("%d of %d (host, port) got a SYN", len(arrived), c.hosts*c.ports)
			}
			for k, n := range arrived {
				if n != 1 {
					t.Fatalf("host %d port %d got %d SYNs, want 1", k[0], k[1], n)
				}
			}
		})
	}
}

// A next hop that never answers holds the scan up for a bounded time, a host
// of its own for less than a shared one, and closing stopCh ends the wait.
func TestNextHopWaitIsBounded(t *testing.T) {
	netutil.SetSYNScanRate(0)
	oldShared, oldSingle := sharedHopWait, singleHopWait
	t.Cleanup(func() { sharedHopWait, singleHopWait = oldShared, oldSingle })
	hosts := []net.IP{net.IPv4(127, 1, 0, 1), net.IPv4(127, 1, 0, 2)}
	ports := make([]int, 1000)
	wait := func(shared, single time.Duration, hops []string, stop chan struct{}) time.Duration {
		sharedHopWait, singleHopWait = shared, single
		_, _, send := fakeHops(t, func(i int) string { return hops[i] }, map[string]int{"a": -1, "b": -1})
		begin := time.Now()
		resolveFirst(syscall.AF_INET, hosts, func() []string { return hops }, ports, stop, send)
		return time.Since(begin)
	}
	const short, long = 20 * time.Millisecond, time.Hour
	if took := wait(long, short, []string{"a", "b"}, nil); took < short {
		t.Errorf("two silent hosts: went on after %v, want %v", took, short)
	}
	if took := wait(3*short, short, []string{"a", "a"}, nil); took < 3*short {
		t.Errorf("a silent gateway: went on after %v, want %v", took, 3*short)
	}
	stop := make(chan struct{})
	time.AfterFunc(short, func() { close(stop) })
	wait(long, long, []string{"a", "a"}, stop)
}
