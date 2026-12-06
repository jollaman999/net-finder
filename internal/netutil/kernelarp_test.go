package netutil

import (
	"net"
	"testing"
	"time"
)

func TestPaceKernelARP(t *testing.T) {
	SetARPRate(2)
	defer SetARPRate(10)

	// Neither of these makes the kernel ARP, so neither waits.
	start := time.Now()
	for i := 0; i < 5; i++ {
		PaceKernelARP(net.ParseIP("::1"), "lo")
		PaceKernelARP(net.ParseIP("192.0.2.7"), "lo") // not on lo
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("off-link and IPv6 addresses waited %v", d)
	}

	// 127.0.0.0/8 is on lo and has no ARP table entry: each one takes a
	// token at 2/s.
	if !onLink(net.ParseIP("127.0.0.9"), "lo") {
		t.Fatal("127.0.0.9 should be on lo")
	}
	start = time.Now()
	for i := 0; i < 5; i++ {
		PaceKernelARP(net.ParseIP("127.0.0.9"), "lo")
	}
	if d := time.Since(start); d < 1500*time.Millisecond {
		t.Fatalf("5 first contacts at 2/s took only %v", d)
	}
}
