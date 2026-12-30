package protocol

import (
	"context"
	"net"
	"syscall"
	"testing"

	"net-finder/internal/netutil"
)

// recordSYNs has the kernel's neighbour table answer with state, by host, and
// returns the hosts of the SYNs sent, in order, with their sendto flags, and
// how many ARP tokens had been taken by each.
type sentSYN struct {
	host          string
	flags, tokens int
}

func recordSYNs(t *testing.T, state map[string]netutil.LinkNeighbor) *[]sentSYN {
	t.Helper()
	netutil.SetScanInterface("lan0")
	netutil.SetSYNScanRate(0)
	oldFill, oldSend, oldAcquire := fillNeighbors, sendtoFn, arpAcquire
	oldHops, oldUnresolved := nextHopsFn, unresolvedFn
	t.Cleanup(func() {
		netutil.SetScanInterface("")
		fillNeighbors, sendtoFn, arpAcquire = oldFill, oldSend, oldAcquire
		nextHopsFn, unresolvedFn = oldHops, oldUnresolved
	})
	nextHopsFn = func(ips []net.IP, _ net.IP, _ int) []string { return ipStrings(ips) }
	unresolvedFn = func(byte) map[string]bool { return nil }
	fillNeighbors = func(ips []net.IP, dev string) []netutil.LinkNeighbor {
		if dev != "lan0" {
			t.Errorf("asked about %q", dev)
		}
		out := make([]netutil.LinkNeighbor, len(ips))
		for i, ip := range ips {
			out[i] = state[ip.String()]
		}
		return out
	}
	tokens := 0
	arpAcquire = func(ctx context.Context) error { tokens++; return ctx.Err() }
	var sent []sentSYN
	sendtoFn = func(_ int, _ []byte, flags int, to syscall.Sockaddr) error {
		a := to.(*syscall.SockaddrInet4)
		sent = append(sent, sentSYN{net.IP(a.Addr[:]).String(), flags, tokens})
		return nil
	}
	return &sent
}

// The first SYN to a host the kernel has to ask for over ARP takes a token of
// the ARP limit. A host whose MAC is known takes none, and its SYNs tell the
// kernel that it need not ask again. Every port of every host gets one SYN.
func TestSYNsKeepKernelARPWithinLimit(t *testing.T) {
	known, asks, routed, stale := "192.0.2.10", "192.0.2.11", "203.0.113.7", "192.0.2.12"
	hosts := ipList(known, asks, routed, stale)
	for _, nPorts := range []int{3, 300} {
		sent := recordSYNs(t, map[string]netutil.LinkNeighbor{
			known: {Confirmed: true},
			asks:  {Asks: true},
			stale: {Asks: true, Confirmed: true},
		})
		ports := make([]int, nPorts)
		for i := range ports {
			ports[i] = i + 1
		}
		sendSYNv4(-1, net.ParseIP("192.0.2.254").To4(), hosts, ports, nil)

		count := map[string]int{}
		for i, s := range *sent {
			count[s.host]++
			want := 0
			if s.host == known || s.host == stale {
				want = syscall.MSG_CONFIRM
			}
			if s.flags != want {
				t.Fatalf("%d ports: SYN %d to %s has flags %#x, want %#x", nPorts, i, s.host, s.flags, want)
			}
		}
		for _, ip := range hosts {
			if count[ip.String()] != nPorts {
				t.Errorf("%d ports: %s got %d SYNs", nPorts, ip, count[ip.String()])
			}
		}
		if first := (*sent)[0]; first != (sentSYN{asks, 0, 1}) {
			t.Errorf("%d ports: first SYN %+v, want one to %s after a token", nPorts, first, asks)
		}
		if last := (*sent)[len(*sent)-1]; last.tokens != 1 {
			t.Errorf("%d ports: took %d ARP tokens, want 1", nPorts, last.tokens)
		}
	}
}

func TestSYNsStopWhileWaitingForARP(t *testing.T) {
	sent := recordSYNs(t, map[string]netutil.LinkNeighbor{"192.0.2.10": {Asks: true}, "192.0.2.11": {Asks: true}})
	stop := make(chan struct{})
	arpAcquire = func(ctx context.Context) error {
		close(stop)
		<-ctx.Done()
		return ctx.Err()
	}
	sendSYNv4(-1, net.ParseIP("192.0.2.254").To4(), ipList("192.0.2.10", "192.0.2.11"), []int{22, 80}, stop)
	if len(*sent) != 0 {
		t.Errorf("sent %v", *sent)
	}
}
