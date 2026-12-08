package protocol

import (
	"net"
	"sync"
	"testing"
	"time"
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
