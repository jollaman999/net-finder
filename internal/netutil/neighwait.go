package netutil

import (
	"context"
	"net"
	"time"

	"net-finder/internal/logx"
)

// neighborSpare is the room a NeighborWait leaves in the kernel's neighbour
// table for the next hosts of the service scan, which SYN-scans 128 at a time.
const neighborSpare = 128

// Replaced in tests.
var (
	waitNextHops     = NextHops
	waitNeighborsFit = NeighborsFit
	waitNeighborRoom = NeighborRoom
	waitDropIdle     = DropIdleNeighbors
	neighborWaitPoll = 250 * time.Millisecond
	// neighborSpareMax is how long a NeighborWait waits to leave
	// neighborSpare, and neighborRoomMax how long, after that, for any room.
	neighborSpareMax = time.Minute
	neighborRoomMax  = 2 * time.Minute
)

// NeighborWait holds a sender back while the kernel's neighbour table has no
// room for the next addresses it goes on to. The kernel keeps an entry for
// every address on this link it is asked to send to: about three seconds for
// one nobody has, and up to 45 for a host that answered. A full table drops
// the packets to any further address without a word to the sender.
type NeighborWait struct {
	What   string        // the sender, for the log
	Waited time.Duration // in all

	// filling is set once neighborSpare was not to be had for
	// neighborSpareMax: the table is then filled up to what is left to the
	// machine. gaveUp is set once that took longer than neighborRoomMax: the
	// sender goes on without room, and hosts may be missed. Both end when
	// there is room again.
	filling, gaveUp bool
}

// Wait returns once there is room for those of next, addresses of one family,
// the kernel resolves itself, or ctx is done. others returns the addresses let
// through before that may not have their entry yet.
func (w *NeighborWait) Wait(ctx context.Context, next []net.IP, others func() []net.IP) {
	var direct []net.IP
	for i, hop := range waitNextHops(next, nil, 0) {
		if hop == next[i].String() {
			direct = append(direct, next[i])
		}
	}
	if len(direct) == 0 {
		return
	}
	begin := time.Now()
	since := begin
	defer func() { w.Waited += time.Since(begin) }()
	for {
		ips := append(others(), direct...)
		if waitNeighborsFit(ips, neighborSpare) || waitDropIdle(ips) > 0 && waitNeighborsFit(ips, neighborSpare) {
			w.filling, w.gaveUp = false, false
			return
		}
		if w.filling && waitNeighborRoom(ips) == len(ips) {
			w.gaveUp = false
			return
		}
		switch {
		case w.gaveUp:
			return
		case !w.filling && time.Since(since) >= neighborSpareMax:
			w.filling, since = true, time.Now()
			continue
		case w.filling && time.Since(since) >= neighborRoomMax:
			w.gaveUp = true
			logx.Warnf("%s: the kernel's neighbour table is still full after %v, going on; hosts may be missed (net.ipv4/ipv6.neigh.default.gc_thresh3)", w.What, neighborRoomMax)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(neighborWaitPoll):
		}
	}
}
