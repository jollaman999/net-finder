package scanner

import (
	"fmt"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"net-finder/internal/hostname"
	"net-finder/internal/models"
)

// neighTable stands in for the kernel's neighbour table and for a network
// whose hosts all have port 80 open. A SYN scan enters its hosts in the
// table, one the full table cannot take in is not reached, and the entries
// go once the table was asked for room release times after the last scan.
type neighTable struct {
	mu       sync.Mutex
	size     int
	release  int
	entries  map[string]bool
	asked    int   // since the last scan
	waits    int   // times there was no room for all
	common   []int // hosts of each scan of the common ports
	sentTo   map[string]int
	notFound int
}

func newNeighTable(t *testing.T, size, release int) *neighTable {
	nt := &neighTable{size: size, release: release, entries: map[string]bool{}, sentTo: map[string]int{}}
	oldRoom, oldSYN, oldPoll, oldProbe := neighborRoomFn, synScanIPv4Fn, neighWaitPoll, probeServicesFn
	neighborRoomFn, synScanIPv4Fn, neighWaitPoll = nt.room, nt.scan, time.Millisecond
	probeServicesFn = func(string, []int, <-chan struct{}) (string, string) { return "", "" }
	t.Cleanup(func() {
		neighborRoomFn, synScanIPv4Fn, neighWaitPoll, probeServicesFn = oldRoom, oldSYN, oldPoll, oldProbe
	})
	return nt
}

func (nt *neighTable) room(ips []net.IP) int {
	nt.mu.Lock()
	defer nt.mu.Unlock()
	if nt.asked++; nt.asked > nt.release {
		clear(nt.entries)
	}
	room := nt.size - len(nt.entries)
	for i, ip := range ips {
		if nt.entries[ip.String()] {
			continue
		}
		if room == 0 {
			nt.waits++
			return i
		}
		room--
	}
	return len(ips)
}

func (nt *neighTable) scan(_ *net.Interface, _ net.IP, targets []net.IP, ports []int, _ time.Duration, _ <-chan struct{}) (map[string][]int, error) {
	nt.mu.Lock()
	defer nt.mu.Unlock()
	nt.asked = 0
	common := slices.Contains(ports, 80)
	if common {
		nt.common = append(nt.common, len(targets))
	}
	open := map[string][]int{}
	for _, ip := range targets {
		key := ip.String()
		nt.sentTo[key] += len(ports)
		if !nt.entries[key] && len(nt.entries) >= nt.size {
			nt.notFound++
			continue
		}
		nt.entries[key] = true
		if common {
			open[key] = []int{80}
		}
	}
	return open, nil
}

func roomTestHosts(t *testing.T, n int) (*Scanner, []string) {
	fakeLookups(t)
	s := NewScanner(nil, net.ParseIP("192.0.2.1"), nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	ips := make([]string, n)
	for i := range ips {
		ips[i] = net.IPv4(127, 1, byte(i>>8), byte(i)).String()
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ips[i], IPVersion: 4})
	}
	return s, ips
}

// A pass over more hosts than the kernel's neighbour table holds reaches
// every one of them, on every port once, and one over fewer scans the common
// ports of all in one go without a wait.
func TestCommonPortsWaitForNeighborRoom(t *testing.T) {
	for _, c := range []struct {
		hosts, size int
		first       int // hosts of the first step
	}{
		{400, 768, 400},
		{1200, 768, 768},
		{2000, 768, 768},
	} {
		t.Run(fmt.Sprint(c.hosts), func(t *testing.T) {
			nt := newNeighTable(t, c.size, 5)
			s, ips := roomTestHosts(t, c.hosts)
			if retry := s.resolveNotes(s.noteScanGen, make(chan struct{}), ips, nil); len(retry) != 0 {
				t.Fatalf("left for a later pass: %v, want none", retry)
			}
			if nt.notFound != 0 {
				t.Errorf("%d hosts not reached for want of room, want 0", nt.notFound)
			}
			// A step leaves room for the hosts of the last one still to be
			// probed, but is a batch at least.
			sum := 0
			for i, n := range nt.common {
				sum += n
				if n > c.size || n < noteBatchSize && i < len(nt.common)-1 {
					t.Errorf("step %d of the common ports has %d hosts", i+1, n)
				}
			}
			if nt.common[0] != c.first || sum != c.hosts {
				t.Errorf("common ports scanned in steps of %v hosts, want %d first and %d in all", nt.common, c.first, c.hosts)
			}
			if c.hosts <= c.size && nt.waits != 0 {
				t.Errorf("waited %d times, want none", nt.waits)
			}
			want := len(hostname.TopPorts()) + len(hostname.RemainingPorts())
			for _, ip := range ips {
				if nt.sentTo[ip] != want {
					t.Fatalf("%s got %d SYNs, want %d", ip, nt.sentTo[ip], want)
				}
			}
			if _, done, _ := noteCounts(s); done != c.hosts {
				t.Errorf("%d hosts done, want %d", done, c.hosts)
			}
		})
	}
}

// A table that never has room holds a pass up once, not at every step.
func TestNeighborRoomWaitIsBounded(t *testing.T) {
	nt := newNeighTable(t, 0, 0)
	oldMax := neighWaitMax
	neighWaitMax = 50 * time.Millisecond
	t.Cleanup(func() { neighWaitMax = oldMax })
	var w neighWaiter
	ips := make([]string, 300)
	for i := range ips {
		ips[i] = net.IPv4(127, 1, byte(i>>8), byte(i)).String()
	}
	if n := w.room(ips, nil); n != noteBatchSize || nt.waits < 2 {
		t.Errorf("room for %d after asking %d times, want a batch of %d after more than one", n, nt.waits, noteBatchSize)
	}
	nt.waits = 0
	if n := w.room(ips[:5], nil); n != 5 || nt.waits != 1 {
		t.Errorf("room for %d after asking %d times, want 5 after 1", n, nt.waits)
	}
	// Once there was room, a full table is waited for again.
	nt.size = noteBatchSize
	w.room(ips, nil)
	nt.size, nt.waits = 0, 0
	if w.room(ips, nil); nt.waits < 2 {
		t.Errorf("asked %d times after there had been room, want a new wait", nt.waits)
	}
}

// Stop ends a wait for room, and nothing is scanned after it.
func TestStopEndsNeighborRoomWait(t *testing.T) {
	nt := newNeighTable(t, 0, 0)
	s, ips := roomTestHosts(t, 200)
	bg := make(chan struct{})
	oldPoll := neighWaitPoll
	neighWaitPoll = time.Hour
	t.Cleanup(func() { neighWaitPoll = oldPoll })
	time.AfterFunc(20*time.Millisecond, func() { close(bg) })
	s.resolveNotes(s.noteScanGen, bg, ips, nil)
	if len(nt.sentTo) != 0 {
		t.Errorf("SYNs went to %d hosts, want none", len(nt.sentTo))
	}
}
