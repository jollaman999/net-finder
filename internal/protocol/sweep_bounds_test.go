package protocol

import (
	"net"
	"testing"

	"net-finder/internal/netutil"
)

func cidrs(t *testing.T, ss ...string) []*net.IPNet {
	t.Helper()
	var out []*net.IPNet
	for _, s := range ss {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

func forgedMAC(i int) net.HardwareAddr {
	return net.HardwareAddr{2, 0, byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)}
}

// A sweep records only senders in the subnets it covers, and only so many
// MACs for one address: a flood of forged ARP listed every sender as a host.
func TestARPSweepRecordsOnlyItsSubnets(t *testing.T) {
	r := NewARPResult()
	r.within = cidrs(t, "192.0.2.0/24")
	r.Add(net.IPv4(192, 0, 2, 7), forgedMAC(1))
	for i := 0; i < 1000; i++ {
		r.Add(net.IPv4(203, 0, 113, byte(i)), forgedMAC(i))
		r.Add(net.IPv4(192, 0, 2, 9), forgedMAC(i))
	}
	if len(r.Entries) != 2 {
		t.Fatalf("%d addresses recorded, want the 2 in the subnet", len(r.Entries))
	}
	if n := len(r.Entries["192.0.2.9"]); n != maxMACsPerAddr {
		t.Fatalf("%d MACs recorded for one address, want %d", n, maxMACsPerAddr)
	}
}

// Even in a subnet wide enough, a sweep stops at maxARPAddrs, and an address
// it already has still gets its second MAC, which is what a conflict shows by.
func TestARPSweepStopsAtTheBound(t *testing.T) {
	r := NewARPResult()
	r.within = cidrs(t, "0.0.0.0/0")
	for i := 0; i < maxARPAddrs+500; i++ {
		r.Add(net.IPv4(127, byte(i>>16), byte(i>>8), byte(i)), forgedMAC(i))
	}
	if len(r.Entries) != maxARPAddrs {
		t.Fatalf("%d addresses recorded, want %d", len(r.Entries), maxARPAddrs)
	}
	r.Add(net.IPv4(127, 0, 0, 1), forgedMAC(1<<20))
	if n := len(r.Entries["127.0.0.1"]); n != 2 {
		t.Fatalf("%d MACs for a known address, want 2", n)
	}
}

func TestNDPSweepRecordsItsPrefixesAndLinkLocal(t *testing.T) {
	r := NewNDPResult()
	r.within = cidrs(t, "2001:db8:1::/64")
	r.Add(net.ParseIP("2001:db8:1::7"), forgedMAC(1))
	r.Add(net.ParseIP("fe80::7"), forgedMAC(1))
	r.Add(net.ParseIP("2001:db8:2::7"), forgedMAC(2))
	if len(r.Entries) != 2 {
		t.Fatalf("recorded %v, want the address in the prefix and the link-local one", r.Entries)
	}
	for i := 0; i < maxNDPAddrs+500; i++ {
		ip := net.ParseIP("2001:db8:1::1:0:0")
		ip[14], ip[15] = byte(i>>8), byte(i)
		r.Add(ip, forgedMAC(i))
	}
	if len(r.Entries) != maxNDPAddrs {
		t.Fatalf("%d addresses recorded, want %d", len(r.Entries), maxNDPAddrs)
	}
}

// The MAC rules of the exclusion list still learn from a sweep.
func TestSweepNotesMACsForTheExclusionList(t *testing.T) {
	rules, err := netutil.ParseExcludeRules([]string{"02:00:00:00:77:01"})
	if err != nil {
		t.Fatal(err)
	}
	netutil.SetExcludeRules(rules)
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })
	r := NewARPResult()
	r.within = cidrs(t, "192.0.2.0/24")
	ip := net.IPv4(192, 0, 2, 77)
	r.Add(ip, net.HardwareAddr{2, 0, 0, 0, 0x77, 1})
	if !netutil.Excluded(ip) {
		t.Fatal("the address is not excluded by the MAC it answered from")
	}
}

// Forged ARP during the start made a subnet to scan of every sender.
func TestStartSubnetsBounded(t *testing.T) {
	var h subnetsHeard
	h.add([]byte{192, 0, 2, 9})
	h.add([]byte{192, 0, 2, 10})
	h.add([]byte{127, 0, 0, 1})
	if len(h.list) != 1 || h.list[0].String() != "192.0.2.0/24" || h.over {
		t.Fatalf("got %v, over %v; want 192.0.2.0/24 only", h.list, h.over)
	}
	// A /24 of a subnet that is scanned anyway does not take up the bound.
	h.known = cidrs(t, "203.0.113.0/24")
	h.add([]byte{203, 0, 113, 1})
	if len(h.list) != 1 || h.over {
		t.Fatalf("got %v, over %v; want no /24 of a known subnet", h.list, h.over)
	}
	for i := range 5000 {
		h.add([]byte{100, byte(i >> 8), byte(i), 1})
	}
	if len(h.list) != maxStartSubnets || !h.over || h.list[0].String() != "192.0.2.0/24" {
		t.Fatalf("%d subnets, over %v; want %d with the first heard kept", len(h.list), h.over, maxStartSubnets)
	}
}
