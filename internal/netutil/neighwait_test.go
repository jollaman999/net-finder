package netutil

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeTable stands in for the kernel's neighbour table: spare says whether
// there is room and a batch of the service scan to spare, any whether there is
// room at all. 203.0.113.x is behind a gateway, the rest on this link.
type fakeTable struct {
	spare, any bool
	asked      []string
	left       int
	polls      int
	onPoll     func(polls int)
}

func (f *fakeTable) use(t *testing.T, spareMax, roomMax time.Duration) {
	t.Helper()
	hops, fit, room, poll, sm, rm := waitNextHops, waitNeighborsFit, waitNeighborRoom, neighborWaitPoll, neighborSpareMax, neighborRoomMax
	t.Cleanup(func() {
		waitNextHops, waitNeighborsFit, waitNeighborRoom, neighborWaitPoll, neighborSpareMax, neighborRoomMax = hops, fit, room, poll, sm, rm
	})
	neighborWaitPoll, neighborSpareMax, neighborRoomMax = time.Millisecond, spareMax, roomMax
	waitNextHops = func(ips []net.IP, _ net.IP, _ int) (out []string) {
		for _, ip := range ips {
			hop := ip.String()
			if strings.HasPrefix(hop, "203.") {
				hop = "192.0.2.1"
			}
			out = append(out, hop)
		}
		return out
	}
	waitNeighborsFit = func(ips []net.IP, spare int) bool {
		f.polls++
		if f.onPoll != nil {
			f.onPoll(f.polls)
		}
		f.asked, f.left = ipStrings(ips), spare
		return f.spare
	}
	waitNeighborRoom = func(ips []net.IP) int {
		if f.any {
			return len(ips)
		}
		return len(ips) - 1
	}
}

func noOthers() []net.IP { return nil }

var (
	onLinkIP  = net.IPv4(198, 51, 100, 7)
	routedIP  = net.IPv4(203, 0, 113, 7)
	anotherIP = net.IPv4(198, 51, 100, 8)
)

// Room is asked for the addresses the kernel resolves itself, together with
// those let through before, and a batch of the service scan is left. One
// behind a gateway takes no room of its own.
func TestNeighborWaitAsksForDirectAddresses(t *testing.T) {
	f := &fakeTable{}
	f.use(t, time.Hour, time.Hour)
	var w NeighborWait
	w.Wait(context.Background(), []net.IP{routedIP}, noOthers)
	if f.polls != 0 {
		t.Errorf("room asked %d times for an address behind a gateway, want none", f.polls)
	}
	f.onPoll = func(polls int) { f.spare = polls == 5 }
	w.Wait(context.Background(), []net.IP{routedIP, onLinkIP}, func() []net.IP { return []net.IP{anotherIP} })
	if got, want := strings.Join(f.asked, " "), "198.51.100.8 198.51.100.7"; got != want {
		t.Errorf("room asked for %s, want %s", got, want)
	}
	if f.polls != 5 || f.left != 128 {
		t.Errorf("%d polls leaving %d, want to wait for the 5th, leaving 128", f.polls, f.left)
	}
}

// When the room to spare does not come for neighborSpareMax the wait takes any
// room, at once for the next addresses too, until there is room to spare
// again. With no room at all it goes on after neighborRoomMax more, and does
// not wait again until there has been room.
func TestNeighborWaitGivesWayStepByStep(t *testing.T) {
	const step = 40 * time.Millisecond
	next := []net.IP{onLinkIP}
	f := &fakeTable{}
	f.use(t, step, step)
	var w NeighborWait
	took := func() time.Duration {
		begin := time.Now()
		w.Wait(context.Background(), next, noOthers)
		return time.Since(begin)
	}
	check := func(what string, got, least, most time.Duration) {
		t.Helper()
		if got < least || got > most {
			t.Errorf("%s: waited %v, want %v to %v", what, got, least, most)
		}
	}
	f.any = true
	check("room without the spare", took(), step, 2*step+step/2)
	check("the next one", took(), 0, step/2)
	f.any = false
	check("the table filled up", took(), step, 2*step+step/2)
	if !w.gaveUp {
		t.Error("not given up with the table full")
	}
	check("given up", took(), 0, step/2)
	f.any = true
	check("room again", took(), 0, step/2)
	if w.gaveUp || !w.filling {
		t.Errorf("gave up %v, filling %v after there was room, want only filling", w.gaveUp, w.filling)
	}
	f.spare = true
	check("room to spare again", took(), 0, step/2)
	f.spare, f.any = false, false
	check("full anew", took(), 2*step, 5*step)
	if w.Waited < 4*step {
		t.Errorf("waited %v in all, want at least %v", w.Waited, 4*step)
	}
}

// Entries the scan no longer uses are dropped before anything is waited for.
func TestNeighborWaitDropsIdleEntries(t *testing.T) {
	f := &fakeTable{}
	f.use(t, time.Hour, time.Hour)
	old := waitDropIdle
	t.Cleanup(func() { waitDropIdle = old })
	var kept []string
	waitDropIdle = func(keep []net.IP) int {
		kept = ipStrings(keep)
		f.spare = true
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var w NeighborWait
	w.Wait(ctx, []net.IP{onLinkIP}, func() []net.IP { return []net.IP{anotherIP} })
	if ctx.Err() != nil || f.polls != 2 {
		t.Errorf("asked %d times, want 2", f.polls)
	}
	if want := []string{anotherIP.String(), onLinkIP.String()}; strings.Join(kept, " ") != strings.Join(want, " ") {
		t.Errorf("kept %v, want %v", kept, want)
	}
}

func TestNeighborWaitStopsWithItsContext(t *testing.T) {
	f := &fakeTable{}
	f.use(t, time.Hour, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	begin := time.Now()
	var w NeighborWait
	w.Wait(ctx, []net.IP{onLinkIP}, noOthers)
	if took := time.Since(begin); took > time.Second {
		t.Errorf("waited %v, want until the context ended after 30ms", took)
	}
}
