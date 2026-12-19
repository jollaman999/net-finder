package protocol

import (
	"context"
	"net"
	"os"
	"sync"
	"sync/atomic"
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
	alive := l3Probe(context.Background(), []net.IP{lo, lo}, 100*time.Millisecond, func(ip string) {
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
	alive := l3Probe(context.Background(), []net.IP{quiet}, 10*time.Millisecond, nil)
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
	alive := l3Probe(context.Background(), []net.IP{net.IPv4(127, 0, 0, 1)}, 10*time.Millisecond, func(string) { called = true })
	if len(alive) != 0 || called {
		t.Fatalf("alive = %v, onAlive called %v; want the excluded loopback left alone", alive, called)
	}
}

// countProbeTokens slows the global probe limit so the port goroutines of an
// address queue for tokens, and counts the tokens the TCP probes take.
func countProbeTokens(t *testing.T) *atomic.Int64 {
	t.Helper()
	netutil.SetProbeRate(10)
	t.Cleanup(func() { netutil.SetProbeRate(0) })
	var n atomic.Int64
	orig := probeAcquire
	probeAcquire = func(ctx context.Context) error {
		err := orig(ctx)
		if err == nil {
			n.Add(1)
		}
		return err
	}
	t.Cleanup(func() { probeAcquire = orig })
	return &n
}

// Once one port of an address answers, the port goroutines still waiting for
// a token give up without one. They used to take a token each and only then
// see the address was done, so a live address cost all fifteen.
func TestL3ProbeLiveAddressTakesNoTokensAfterAnswer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	open := ln.Addr().(*net.TCPAddr).Port
	origPorts := l3ProbePorts
	l3ProbePorts = append([]int{open}, origPorts[1:]...)
	t.Cleanup(func() { l3ProbePorts = origPorts })
	tokens := countProbeTokens(t)

	lo := net.IPv4(127, 0, 0, 1)
	alive := l3Probe(context.Background(), []net.IP{lo}, 10*time.Millisecond, nil)
	if !alive[lo.String()] {
		t.Fatalf("alive = %v, want the loopback", alive)
	}
	got := tokens.Load()
	t.Logf("a live address took %d probe tokens", got)
	if got < 1 || got > 2 {
		t.Fatalf("a live address took %d probe tokens, want 1 or 2", got)
	}
}

// An address that answers nothing still gets every probe port, one token each.
// The limited broadcast address fails each connect at once without a packet
// leaving the host; as root the ICMP sweep would ping it, so that run skips.
func TestL3ProbeQuietAddressTakesATokenPerPort(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the ICMP sweep would send a broadcast ping")
	}
	tokens := countProbeTokens(t)
	quiet := net.IPv4(255, 255, 255, 255)
	alive := l3Probe(context.Background(), []net.IP{quiet}, 10*time.Millisecond, nil)
	if alive[quiet.String()] {
		t.Fatalf("alive = %v, want nothing", alive)
	}
	if got, want := tokens.Load(), int64(len(l3ProbePorts)); got != want {
		t.Fatalf("a quiet address took %d probe tokens, want %d", got, want)
	}
}
