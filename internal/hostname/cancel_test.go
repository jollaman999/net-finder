package hostname

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"net-finder/internal/netutil"
)

// Once ctx is done, no other address and no other method is asked.
func TestResolveHostnamesStopsWithContext(t *testing.T) {
	old := nameMethods
	t.Cleanup(func() { nameMethods = old })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var first, second atomic.Int32
	nameMethods = []func(context.Context, string) string{
		func(context.Context, string) string { first.Add(1); cancel(); return "" },
		func(context.Context, string) string { second.Add(1); return "late" },
	}
	ips := make([]string, 200)
	for i := range ips {
		ips[i] = "192.0.2.1"
	}
	if got := ResolveHostnames(ctx, ips); len(got) != 0 {
		t.Errorf("names found after the stop: %v", got)
	}
	if n := first.Load(); n > 20 { // one for each worker at most
		t.Errorf("%d addresses asked", n)
	}
	if n := second.Load(); n != 0 {
		t.Errorf("the next method was asked %d times after the stop", n)
	}
}

// Before the first packet to a host its lookup waits until the kernel's
// neighbour table has room for it: a full table drops the packet, and the host
// was left without a name for ten minutes. A worker keeps what it has learned
// of the room for its next host, apart for IPv4 and IPv6. After a stop during
// the wait nothing is sent.
func TestNameLookupWaitsForNeighborRoom(t *testing.T) {
	methods, wait := nameMethods, nameWait
	t.Cleanup(func() { nameMethods, nameWait = methods, wait })
	var mu sync.Mutex
	waited, waits := map[string]bool{}, map[*netutil.NeighborWait]string{}
	nameWait = func(w *netutil.NeighborWait, ctx context.Context, next []net.IP, _ func() []net.IP) {
		mu.Lock()
		defer mu.Unlock()
		family := "IPv4"
		if next[0].To4() == nil {
			family = "IPv6"
		}
		if f, ok := waits[w]; ok && f != family {
			t.Errorf("one wait for %s and %s", f, family)
		}
		waits[w] = family
		for _, ip := range next {
			waited[ip.String()] = true
		}
	}
	nameMethods = []func(context.Context, string) string{
		func(ctx context.Context, ip string) string {
			if !firstContact(ctx, ip) {
				return ""
			}
			mu.Lock()
			defer mu.Unlock()
			if !waited[ip] {
				t.Errorf("%s asked without a wait", ip)
			}
			return "name of " + ip
		},
	}
	var ips []string
	for i := range 100 {
		ips = append(ips, fmt.Sprintf("192.0.2.%d", 1+i), fmt.Sprintf("2001:db8::%d", 1+i))
	}
	if got := ResolveHostnames(context.Background(), ips); len(got) != len(ips) {
		t.Errorf("%d names, want %d", len(got), len(ips))
	}
	if len(waited) != len(ips) {
		t.Errorf("waited for %d hosts, want %d", len(waited), len(ips))
	}
	if n := len(waits); n > 40 {
		t.Errorf("%d waits for 20 workers, want one a worker and IP version", n)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	nameWait = func(_ *netutil.NeighborWait, ctx context.Context, _ []net.IP, _ func() []net.IP) {
		cancel()
		<-ctx.Done()
	}
	if got := ResolveHostnames(ctx, ips); len(got) != 0 {
		t.Errorf("hosts asked after a stop during the wait: %v", got)
	}
}
