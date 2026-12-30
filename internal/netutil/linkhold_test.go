package netutil

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// While sends are held a send waits, and goes on or gives up afterwards.
func TestHoldSends(t *testing.T) {
	t.Cleanup(func() { HoldSends(false) })
	for name, acquire := range map[string]func(context.Context) error{"ARP": ARPAcquireContext, "probe": ProbeAcquireContext} {
		if err := acquire(t.Context()); err != nil {
			t.Fatalf("%s with no hold: %v", name, err)
		}
		HoldSends(true)
		HoldSends(true)
		got := make(chan error, 1)
		go func() { got <- acquire(t.Context()) }()
		select {
		case err := <-got:
			t.Fatalf("%s goes on while sends are held: %v", name, err)
		case <-time.After(50 * time.Millisecond):
		}
		HoldSends(false)
		if err := <-got; err != nil {
			t.Errorf("%s after the hold: %v", name, err)
		}

		HoldSends(true)
		ctx, cancel := context.WithCancel(t.Context())
		go func() { got <- acquire(ctx) }()
		time.Sleep(20 * time.Millisecond)
		cancel()
		if err := <-got; !errors.Is(err, context.Canceled) {
			t.Errorf("%s given up while held: %v", name, err)
		}
		HoldSends(false)
	}

	// A job stopped as the hold ends sends nothing more.
	HoldSends(true)
	stop := make(chan struct{})
	got := make(chan bool, 1)
	go func() { got <- WaitSends(stop) }()
	time.Sleep(20 * time.Millisecond)
	close(stop)
	HoldSends(false)
	if <-got {
		t.Error("a stopped job goes on after the hold")
	}
}

func TestMaySend(t *testing.T) {
	t.Cleanup(func() { HoldSends(false); SetGoneSources(nil, nil) })
	old, now := net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}
	frame := func(src net.HardwareAddr) []byte { return append(append(make([]byte, 6), src...), 8, 6) }
	check := func(when string, oldErr, nowErr error) {
		t.Helper()
		if got := maySend(frame(old)); got != oldErr {
			t.Errorf("%s, from the old MAC: %v, want %v", when, got, oldErr)
		}
		if got := maySend(frame(now)); got != nowErr {
			t.Errorf("%s, from the new MAC: %v, want %v", when, got, nowErr)
		}
	}
	check("before", nil, nil)
	SetGoneSources([]net.IP{net.IPv4(192, 0, 2, 5).To4()}, []net.HardwareAddr{old})
	check("after the change", errMACGone, nil)
	HoldSends(true)
	check("held", errSendsHeld, errSendsHeld)
	if !SourceGone(net.IPv4(192, 0, 2, 5)) || SourceGone(net.IPv4(192, 0, 2, 6)) || SourceGone(nil) {
		t.Error("the address gone is not told from others")
	}
	HoldSends(false)
	SetGoneSources(nil, nil)
	check("cleared", nil, nil)
	if SourceGone(net.IPv4(192, 0, 2, 5)) {
		t.Error("an address that is back is still gone")
	}
}
