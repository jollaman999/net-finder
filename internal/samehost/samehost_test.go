package samehost_test

import (
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"net-finder/internal/samehost"
	"net-finder/internal/samehost/samehosttest"
)

const macA, macB, macC = "0a:00:00:00:00:01", "0a:00:00:00:00:02", "0a:00:00:00:00:03"

func hw(macs ...string) []net.HardwareAddr {
	var out []net.HardwareAddr
	for _, m := range macs {
		h, _ := net.ParseMAC(m)
		out = append(out, h)
	}
	return out
}

func prober(w *samehosttest.Wire) *samehost.Prober {
	return &samehost.Prober{
		Open:   func(net.IP) (samehost.Socket, error) { return w, nil },
		SrcIP:  net.ParseIP("203.0.113.1"),
		SrcMAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01},
	}
}

var dst = net.ParseIP("203.0.113.50")

// Two NICs of one host share a clock, two hosts do not; every SYN waits for
// Acquire.
func TestProberVerdicts(t *testing.T) {
	one := &samehosttest.Target{Offset: 5000, Open: map[uint16]bool{22: true}}
	w := samehosttest.New(map[string]*samehosttest.Target{macA: one, macB: one, macC: {Offset: 90000000, Open: map[uint16]bool{22: true}}})
	p := prober(w)
	var acquired atomic.Int32
	p.Acquire = func() bool { acquired.Add(1); return true }
	if r := p.Check(dst, hw(macA, macB), nil, nil); r.Verdict != samehost.Same || r.Port != 22 {
		t.Fatalf("one host: %q (%s)", r.Verdict, r.Note)
	}
	if int(acquired.Load()) != w.SYNs() || w.SYNs() != 4 {
		t.Fatalf("%d acquired for %d SYNs", acquired.Load(), w.SYNs())
	}
	if r := p.Check(dst, hw(macA, macC), nil, nil); r.Verdict != samehost.Different {
		t.Fatalf("two hosts: %q (%s)", r.Verdict, r.Note)
	}
}

// Acquire returning false sends no further SYN; a MAC Excluded names is
// sent nothing.
func TestProberAcquireAndExcluded(t *testing.T) {
	one := &samehosttest.Target{Offset: 5000, Open: map[uint16]bool{22: true}}
	w := samehosttest.New(map[string]*samehosttest.Target{macA: one, macB: one, macC: one})
	p := prober(w)
	p.Acquire = func() bool { return false }
	if r := p.Check(dst, hw(macA, macB), nil, nil); r.Verdict != samehost.Unknown || w.SYNs() != 0 {
		t.Fatalf("Acquire false: %q, %d SYNs", r.Verdict, w.SYNs())
	}

	p.Acquire = nil
	p.Excluded = func(_ net.IP, mac net.HardwareAddr) bool { return mac.String() == macC }
	r := p.Check(dst, hw(macA, macB, macC), nil, nil)
	if r.Verdict != samehost.Unknown || !strings.Contains(r.Note, "not probed: "+macC+" "+samehost.SkipExcluded) {
		t.Fatalf("one excluded: %q (%s)", r.Verdict, r.Note)
	}
	if frames, _ := w.SentTo(macC); frames != 0 {
		t.Fatalf("%d frames to the excluded MAC", frames)
	}
	if _, syns := w.SentTo(macA); syns != 2 {
		t.Fatalf("%d SYNs to %s", syns, macA)
	}
}
