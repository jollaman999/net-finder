package netutil

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Only the entries the scan added, that nothing holds, are not to be kept and
// are as they were added are dropped.
func TestDropIdleNeighbors(t *testing.T) {
	table := map[string]neighborEntry{}
	now := fakeNeighbors(t, table)
	old := dropNeighbor
	forgetOwnNeighbors()
	t.Cleanup(func() { dropNeighbor = old; forgetOwnNeighbors() })
	dropNeighbor = func(ip net.IP, _ int) error { delete(table, ip.String()); return nil }

	ip := func(n byte) net.IP { return net.IPv4(198, 51, 100, n) }
	var ips []net.IP
	for n := byte(1); n <= 8; n++ {
		ips = append(ips, ip(n))
		HeardMAC(ip(n), macA)
	}
	theirs := neighborEntry{unix.NUD_REACHABLE, macA}
	table[ip(1).String()] = theirs
	FillNeighbors(ips, "lo")
	if len(table) != len(ips) {
		t.Fatalf("table has %d entries, want %d", len(table), len(ips))
	}
	table[ip(2).String()] = neighborEntry{unix.NUD_PERMANENT, macA} // made permanent since
	table[ip(3).String()] = neighborEntry{unix.NUD_REACHABLE, macB} // moved since
	table[ip(4).String()] = neighborEntry{unix.NUD_STALE, macA}     // lapsed since
	release5 := HoldNeighbors(ip(5), ip(6))
	release6 := HoldNeighbors(ip(6))

	check := func(when string, dropped int, want ...byte) {
		t.Helper()
		if n := DropIdleNeighbors([]net.IP{ip(7)}); n != dropped {
			t.Errorf("%s: dropped %d, want %d", when, n, dropped)
		}
		var names []string
		for _, n := range want {
			names = append(names, ip(n).String())
		}
		if got := slices.Sorted(maps.Keys(table)); !slices.Equal(got, names) {
			t.Errorf("%s: the table has %v, want %v", when, got, names)
		}
	}
	check("just added", 0, 1, 2, 3, 4, 5, 6, 7, 8)
	*now = now.Add(neighborIdle)
	check("idle", 2, 1, 2, 3, 5, 6, 7) // 4 and 8
	release5()
	release5() // counts once
	check("just let go of", 0, 1, 2, 3, 5, 6, 7)
	*now = now.Add(neighborIdle)
	check("6 held by another", 1, 1, 2, 3, 6, 7)
	release6()
	*now = now.Add(neighborIdle)
	check("6 let go of", 1, 1, 2, 3, 7)
	if table[ip(1).String()].state != theirs.state {
		t.Error("the entry that was there has changed")
	}
	if len(neighborHolds) != 0 {
		t.Errorf("holds left: %v", neighborHolds)
	}
}

// Entries added on one link are not dropped on the next.
func TestOwnNeighborsEndWithTheLink(t *testing.T) {
	now := fakeNeighbors(t, map[string]neighborEntry{})
	old := dropNeighbor
	t.Cleanup(func() { dropNeighbor = old; forgetOwnNeighbors() })
	dropNeighbor = func(ip net.IP, _ int) error { t.Errorf("dropped %v", ip); return nil }
	ip := net.ParseIP("198.51.100.7")
	HeardMAC(ip, macA)
	FillNeighbors([]net.IP{ip}, "lo")
	*now = now.Add(neighborIdle)
	SetGoneSources(nil, nil)
	DropIdleNeighbors(nil)
}

func TestDropNeighborRequest(t *testing.T) {
	b := neighborRequest(unix.RTM_DELNEIGH, 0, net.ParseIP("198.51.100.7"), nil, 3)
	if typ, flags := binary.NativeEndian.Uint16(b[4:]), binary.NativeEndian.Uint16(b[6:]); typ != unix.RTM_DELNEIGH || flags != unix.NLM_F_REQUEST|unix.NLM_F_ACK {
		t.Errorf("type %d flags %#x", typ, flags)
	}
	nd := b[unix.NLMSG_HDRLEN:]
	if attrs := parseAttrs(nd[unix.SizeofNdMsg:]); len(attrs) != 1 || attrs[0].typ != unix.NDA_DST || binary.NativeEndian.Uint32(nd[4:]) != 3 {
		t.Errorf("attributes %v on interface %d", attrs, binary.NativeEndian.Uint32(nd[4:]))
	}
}

// An entry lasts when the kernel had an answer long after it last looked the
// entry up to send: only the re-check, or steady traffic, does that.
func TestLastingNeighbors(t *testing.T) {
	var msgs []syscall.NetlinkMessage
	held := map[string]bool{}
	want := map[string]bool{}
	for i, c := range []struct {
		state           uint16
		confirmed, used uint32
		held, lasts     bool
	}{
		{unix.NUD_REACHABLE, 100, 2000, true, true},
		{unix.NUD_REACHABLE, 100, 1100, true, false}, // an answer to the kernel
		{unix.NUD_REACHABLE, 2000, 100, true, false}, // sent to since
		{unix.NUD_STALE, 100, 2000, true, false},
		{unix.NUD_REACHABLE, 100, 2000, false, false},
	} {
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		m := neighMsg(ip, c.state, 0, 0, 1)
		ci := m.Data[len(m.Data)-16:]
		binary.NativeEndian.PutUint32(ci, c.confirmed)
		binary.NativeEndian.PutUint32(ci[4:], c.used)
		msgs = append(msgs, m)
		if c.held {
			held[ip] = true
		}
		if c.lasts {
			want[ip] = true
		}
	}
	if got := lastingNeighbors(msgs, held); !maps.Equal(got, want) {
		t.Errorf("lasting %v, want %v", got, want)
	}
}

// A connection to a host whose entry is gone takes a token where the kernel
// has to ask; one with a lapsed entry checks it itself.
func TestRefillNeighbor(t *testing.T) {
	table := map[string]neighborEntry{"198.51.100.8": {unix.NUD_STALE, macA}}
	fakeNeighbors(t, table)
	t.Cleanup(forgetOwnNeighbors)
	SetARPRate(2)
	defer SetARPRate(10)
	HeardMAC(net.ParseIP("198.51.100.7"), macA)
	start := time.Now()
	for range 5 {
		RefillNeighbor(net.ParseIP("198.51.100.7"), "lo")
		RefillNeighbor(net.ParseIP("198.51.100.8"), "lo")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("hosts the kernel does not have to ask for waited %v", d)
	}
	if e := table["198.51.100.7"]; e.state != unix.NUD_REACHABLE {
		t.Errorf("entry %+v, want one", e)
	}
	start = time.Now()
	for range 5 {
		RefillNeighbor(net.ParseIP("198.51.100.9"), "lo")
	}
	if d := time.Since(start); d < 1500*time.Millisecond {
		t.Errorf("5 requests of the kernel took only %v at 2/s", d)
	}
}
