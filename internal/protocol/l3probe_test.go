package protocol

import (
	"net"
	"sync"
	"testing"
	"time"

	"net-finder/internal/netutil"
)

// onAlive hears of each live address once, as it answers: the loopback
// refuses the probe ports, and a refusal proves a host is there.
func TestL3ProbeCallsOnAliveOncePerHost(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	lo := net.IPv4(127, 0, 0, 1)
	alive := l3Probe([]net.IP{lo, lo}, 100*time.Millisecond, func(ip string) {
		mu.Lock()
		calls[ip]++
		mu.Unlock()
	})
	if !alive[lo.String()] {
		t.Fatalf("alive = %v, want the loopback", alive)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls[lo.String()] != 1 {
		t.Fatalf("onAlive calls = %v, want one for the loopback", calls)
	}
}

// An address that answers nothing used to cost the connect timeout once per
// probe port, fifteen seconds, since the ports were tried one after another.
// They are tried at once now, so it costs the timeout once. Where the test
// address is not routed at all the connects fail at once either way.
func TestL3ProbeTriesThePortsOfAnAddressAtOnce(t *testing.T) {
	quiet := net.IPv4(192, 0, 2, 1) // TEST-NET-1: nothing answers there
	start := time.Now()
	alive := l3Probe([]net.IP{quiet}, 10*time.Millisecond, nil)
	if took := time.Since(start); took > 4*time.Second {
		t.Fatalf("probing one quiet address took %v, want about the 1s connect timeout", took)
	}
	if alive[quiet.String()] {
		t.Fatalf("alive = %v, want nothing", alive)
	}
}

// An address on the scan exclusion list gets no probe: the loopback, which
// refuses every probe port and so always counts as alive, is not reached.
func TestL3ProbeSkipsExcludedAddresses(t *testing.T) {
	r, err := netutil.ParseExcludeRules([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	netutil.SetExcludeRules(r)
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })
	called := false
	alive := l3Probe([]net.IP{net.IPv4(127, 0, 0, 1)}, 10*time.Millisecond, func(string) { called = true })
	if len(alive) != 0 || called {
		t.Fatalf("alive = %v, onAlive called %v; want the excluded loopback left alone", alive, called)
	}
}
