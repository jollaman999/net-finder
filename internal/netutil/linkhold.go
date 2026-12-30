package netutil

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
)

// Holding back what the scan sends.
//
// The scan writes its own source address and MAC into most of what it sends,
// so nothing stops it from sending as an address the interface has lost, or
// into a link that is down, where every host looks silent. While the scanner
// is finding out what became of the interface, sends wait here and go on
// where they were.

var (
	holdMu sync.Mutex
	hold   atomic.Pointer[chan struct{}] // closed as the hold ends, nil for none
	// goneIPs and goneMACs are by the bytes of the address.
	goneIPs, goneMACs atomic.Pointer[map[string]bool]
)

// Why RawSocket.WritePacket sends nothing.
var (
	errSendsHeld = errors.New("the interface is down or changing")
	errMACGone   = errors.New("the interface has another MAC by now")
)

// HoldSends has the scan's sends wait from now on, or lets them go on.
func HoldSends(on bool) {
	holdMu.Lock()
	defer holdMu.Unlock()
	if p := hold.Load(); !on && p != nil {
		hold.Store(nil)
		close(*p)
	} else if on && p == nil {
		forgetHeard()
		forgetOwnNeighbors()
		ch := make(chan struct{})
		hold.Store(&ch)
	}
}

// WaitSends waits while sends are held. It reports false when stop closed.
func WaitSends(stop <-chan struct{}) bool {
	for {
		p := hold.Load()
		if p == nil {
			return true
		}
		select {
		case <-stop:
			return false
		case <-*p:
		}
		// The hold ends as the old jobs are stopped, so look at that first.
		select {
		case <-stop:
			return false
		default:
		}
	}
}

// SetGoneSources names the addresses and MACs the scan has sent from that are
// not the interface's any more: a job that began with one sends nothing from
// it.
func SetGoneSources(ips []net.IP, macs []net.HardwareAddr) {
	byIP, byMAC := make(map[string]bool), make(map[string]bool)
	for _, ip := range ips {
		byIP[string(ip.To16())] = true
	}
	for _, mac := range macs {
		byMAC[string(mac)] = true
	}
	forgetHeard()
	forgetOwnNeighbors()
	goneIPs.Store(&byIP)
	goneMACs.Store(&byMAC)
}

// SourceGone reports whether nothing may be sent from ip (SetGoneSources).
func SourceGone(ip net.IP) bool {
	p := goneIPs.Load()
	return p != nil && len(*p) > 0 && (*p)[string(ip.To16())]
}

// maySend says why frame may not be written to the link now, or nil.
func maySend(frame []byte) error {
	if hold.Load() != nil {
		return errSendsHeld
	}
	if p := goneMACs.Load(); p != nil && len(frame) >= 12 && (*p)[string(frame[6:12])] {
		return errMACGone
	}
	return nil
}
