package protocol

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"net-finder/internal/netutil"
)

// fakeLink has 198.51.100.0/24 on the link of the scan interface and
// everything else behind a gateway. The addresses of answers give an answer
// once they were asked that many times. asked counts the requests of each
// address, and tokens the ARP tokens taken.
func fakeLink(t *testing.T, answers map[string]int, heard ...string) (asked map[string]int, tokens *int) {
	t.Helper()
	oldSources, oldHeard, oldPace, oldOpen := onLinkSources, onLinkHeard, paceKernelARP, openOnLink
	oldAcquire, oldWait, oldL3Wait := arpAcquire, onLinkWait, l3Wait
	t.Cleanup(func() {
		onLinkSources, onLinkHeard, paceKernelARP, openOnLink = oldSources, oldHeard, oldPace, oldOpen
		arpAcquire, onLinkWait, l3Wait = oldAcquire, oldWait, oldL3Wait
	})
	fakeRoutes(t, "lan0", nil)
	link := net.IPNet{IP: net.IPv4(198, 51, 100, 0).To4(), Mask: net.CIDRMask(24, 32)}
	var mu sync.Mutex
	asked, tokens = map[string]int{}, new(int)
	onLinkWait = time.Millisecond
	l3Wait = func(*netutil.NeighborWait, context.Context, []net.IP, func() []net.IP) {}
	onLinkSources = func(ips []net.IP, _ string) []net.IP {
		out := make([]net.IP, len(ips))
		for i, ip := range ips {
			if link.Contains(ip) {
				out[i] = net.IPv4(192, 0, 2, 1)
			}
		}
		return out
	}
	onLinkHeard = func(ip net.IP) bool {
		mu.Lock()
		defer mu.Unlock()
		n := answers[ip.String()]
		return slices.Contains(heard, ip.String()) || n > 0 && asked[ip.String()] >= n
	}
	paceKernelARP = func(net.IP, string) {}
	arpAcquire = func(ctx context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		*tokens++
		return ctx.Err()
	}
	openOnLink = func(string) (func(src, ip net.IP), func(), error) {
		return func(src, ip net.IP) {
			if !src.Equal(net.IPv4(192, 0, 2, 1)) {
				t.Errorf("asked from %v", src)
			}
			mu.Lock()
			defer mu.Unlock()
			asked[ip.String()]++
		}, func() {}, nil
	}
	return asked, tokens
}

// dialled records the addresses the L3 probe dials; all of them refuse.
func dialled(t *testing.T) func() []string {
	t.Helper()
	oldDial := l3Dial
	t.Cleanup(func() { l3Dial = oldDial })
	stubICMP(t, noPing)
	var mu sync.Mutex
	seen := map[string]bool{}
	l3Dial = func(_ context.Context, addr string, _ time.Duration) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		mu.Lock()
		defer mu.Unlock()
		seen[host] = true
		return nil, syscall.ECONNREFUSED
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		var out []string
		for ip := range seen {
			out = append(out, ip)
		}
		slices.Sort(out)
		return out
	}
}

// The kernel sends three ARP requests for each address on this link that
// nobody has. The L3 probe asks itself, within -arp-rate, and sends nothing
// to one that does not answer; one behind a gateway is probed as it is.
func TestL3ProbeAsksOnLinkAddressesFirst(t *testing.T) {
	netutil.SetProbeRate(0)
	defer netutil.SetProbeRate(300)
	asked, tokens := fakeLink(t, map[string]int{"198.51.100.5": 1, "198.51.100.77": 3}, "198.51.100.9")
	seen := dialled(t)
	targets := netutil.ExpandCIDR(&net.IPNet{IP: net.IPv4(198, 51, 100, 0).To4(), Mask: net.CIDRMask(25, 32)})
	n := len(targets)
	targets = append(targets, net.ParseIP("203.0.113.8"))

	alive := L3ProbeIPs(context.Background(), targets, time.Millisecond)

	want := []string{"198.51.100.5", "198.51.100.77", "198.51.100.9", "203.0.113.8"}
	if got := seen(); !slices.Equal(got, want) {
		t.Errorf("probed %v, want %v", got, want)
	}
	if len(alive) != len(want) {
		t.Errorf("alive %v, want %v", alive, want)
	}
	if asked["198.51.100.5"] != 1 || asked["198.51.100.77"] != 3 || asked["198.51.100.6"] != 3 ||
		asked["198.51.100.9"] != 0 || asked["203.0.113.8"] != 0 {
		t.Errorf("asked %v", asked)
	}
	if want := (n-2)*3 + 1; *tokens != want {
		t.Errorf("took %d ARP tokens, want %d", *tokens, want)
	}
}

// A sweep asks the quiet addresses of a /24 again only where one answered.
func TestOnLinkSweepAsksEmptySubnetsOnce(t *testing.T) {
	ips := netutil.ExpandCIDR(&net.IPNet{IP: net.IPv4(198, 51, 100, 0).To4(), Mask: net.CIDRMask(25, 32)})
	srcs := make([]net.IP, len(ips))
	for i := range srcs {
		srcs[i] = net.IPv4(192, 0, 2, 1)
	}
	for _, c := range []struct {
		answers map[string]int
		tokens  int
		found   int
	}{
		{nil, 126, 0},
		{map[string]int{"198.51.100.3": 1, "198.51.100.90": 2}, 126 + 125 + 124, 2},
	} {
		_, tokens := fakeLink(t, c.answers)
		found := map[string]int{}
		askOnLink(context.Background(), "lan0", ips, srcs, true, func(ip net.IP) { found[ip.String()]++ })
		if *tokens != c.tokens || len(found) != c.found {
			t.Errorf("%v: %d tokens, found %v, want %d and %d", c.answers, *tokens, found, c.tokens, c.found)
		}
		for ip, n := range found {
			if n != 1 {
				t.Errorf("%s found %d times", ip, n)
			}
		}
	}
}

// Without a socket for the ARP the addresses are probed as before.
func TestOnLinkWithoutSocket(t *testing.T) {
	fakeLink(t, nil)
	openOnLink = func(string) (func(src, ip net.IP), func(), error) {
		return nil, nil, errors.New("not permitted")
	}
	ip := net.ParseIP("198.51.100.5")
	var found []net.IP
	askOnLink(context.Background(), "lan0", []net.IP{ip}, []net.IP{ip}, false, func(ip net.IP) { found = append(found, ip) })
	if len(found) != 1 {
		t.Errorf("found %v, want %v", found, ip)
	}
}

func TestOnLinkStopsWithItsContext(t *testing.T) {
	asked, _ := fakeLink(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ip := net.ParseIP("198.51.100.5")
	askOnLink(ctx, "lan0", []net.IP{ip}, []net.IP{ip}, false, func(ip net.IP) { t.Errorf("found %v", ip) })
	if len(asked) != 0 {
		t.Errorf("asked %v", asked)
	}
}
