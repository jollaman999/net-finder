package protocol

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"net-finder/internal/netutil"
)

// SYNs wait while the interface is changing, and none goes out from an
// address it has lost: a scan under way kept sending from it.
func TestSYNsWaitForTheInterface(t *testing.T) {
	t.Cleanup(func() { netutil.HoldSends(false); netutil.SetGoneSources(nil, nil) })
	var sent atomic.Int32
	old := sendtoFn
	sendtoFn = func(int, []byte, int, syscall.Sockaddr) error { sent.Add(1); return nil }
	t.Cleanup(func() { sendtoFn = old })
	hosts4 := []net.IP{net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)}
	src4, src6 := net.IPv4(192, 0, 2, 5).To4(), net.ParseIP("2001:db8::5")
	send4 := func(stop <-chan struct{}) { sendSYNv4(-1, src4, hosts4, []int{22, 80}, stop) }
	send6 := func(stop <-chan struct{}) {
		(&v6Senders{hosts: []net.IP{net.ParseIP("2001:db8::1")}, addrs: make([]syscall.SockaddrInet6, 1), fds: []int{-1}, srcs: []net.IP{src6}}).send([]int{22, 80}, stop)
	}
	for _, c := range []struct {
		what string
		send func(<-chan struct{})
		n    int32
	}{{"IPv4", send4, 4}, {"IPv6", send6, 2}} {
		sent.Store(0)
		netutil.HoldSends(true)
		done := make(chan struct{})
		go func() { c.send(nil); close(done) }()
		time.Sleep(50 * time.Millisecond)
		if n := sent.Load(); n != 0 {
			t.Errorf("%s: %d SYNs went out while sends are held", c.what, n)
		}
		netutil.HoldSends(false)
		<-done
		if n := sent.Load(); n != c.n {
			t.Errorf("%s: %d SYNs in all, want %d", c.what, n, c.n)
		}

		sent.Store(0)
		netutil.HoldSends(true)
		stop, done := make(chan struct{}), make(chan struct{})
		go func() { c.send(stop); close(done) }()
		time.Sleep(20 * time.Millisecond)
		close(stop)
		<-done
		netutil.HoldSends(false)
		netutil.SetGoneSources([]net.IP{src4, src6}, nil)
		c.send(nil)
		netutil.SetGoneSources(nil, nil)
		if n := sent.Load(); n != 0 {
			t.Errorf("%s: %d SYNs from a stopped scan or a lost address", c.what, n)
		}
	}
}

// The ARP scan waits as well, and leaves no target out for it.
func TestARPWaitsForTheInterface(t *testing.T) {
	t.Cleanup(func() { netutil.HoldSends(false) })
	netutil.HoldSends(true)
	var sent atomic.Int32
	done := make(chan bool, 1)
	go func() {
		done <- sendEach(context.Background(), []net.IP{net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)}, func(net.IP) { sent.Add(1) })
	}()
	time.Sleep(50 * time.Millisecond)
	if n := sent.Load(); n != 0 {
		t.Errorf("%d requests went out while sends are held", n)
	}
	netutil.HoldSends(false)
	if !<-done || sent.Load() != 2 {
		t.Errorf("%d requests after the hold, want 2", sent.Load())
	}
}
