package protocol

import (
	"context"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"net-finder/internal/netutil"
	"net-finder/internal/oui"
)

func isGlobalUnicast(mac net.HardwareAddr) bool { return mac[0]&0x03 == 0 }
func isLocallyAdmin(mac net.HardwareAddr) bool  { return mac[0]&0x02 != 0 }

// Synthetic MACs must carry the supplied real vendor OUI (first 3 octets) and be
// global-unicast, so they look like genuine devices.
func TestRandomMAC_UsesOUIPrefix(t *testing.T) {
	pool := [][3]byte{{0x00, 0x1A, 0x2B}, {0xB4, 0x2E, 0x99}}
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		mac := randomMAC(pool)
		if len(mac) != 6 {
			t.Fatalf("bad length: %v", mac)
		}
		p := [3]byte{mac[0], mac[1], mac[2]}
		if p != pool[0] && p != pool[1] {
			t.Fatalf("MAC %v does not use a pool OUI", mac)
		}
		if !isGlobalUnicast(mac) {
			t.Fatalf("MAC %v is not global-unicast", mac)
		}
		seen[mac.String()] = true
	}
	if len(seen) < 100 {
		t.Fatalf("suffix not random enough: %d uniques", len(seen))
	}
}

// With no pool it falls back to a locally-administered address.
func TestRandomMAC_FallbackLAA(t *testing.T) {
	mac := randomMAC(nil)
	if !isLocallyAdmin(mac) {
		t.Fatalf("fallback MAC %v is not locally-administered", mac)
	}
}

// OUIPrefixes keeps only canonical 24-bit global-unicast prefixes.
func TestOUIPrefixesFilter(t *testing.T) {
	db := &oui.OUIDatabase{Vendors: map[string]string{
		"00:1A:2B":     "Vendor A",      // valid 24-bit
		"B4:2E:99":     "Vendor B",      // valid 24-bit
		"8C:1F:64:3":   "Vendor C (MA)", // 28-bit, must be skipped
		"02:11:22":     "Local",         // locally-administered, must be skipped
		"01:00:5E":     "Multicast",     // multicast, must be skipped
		"not-a-prefix": "junk",
	}}
	got := db.OUIPrefixes()
	if len(got) != 2 {
		t.Fatalf("expected 2 prefixes, got %d: %v", len(got), got)
	}
	for _, p := range got {
		if p[0]&0x03 != 0 {
			t.Fatalf("kept a non-global-unicast prefix: %v", p)
		}
	}
}

func ipList(ss ...string) []net.IP {
	out := make([]net.IP, len(ss))
	for i, s := range ss {
		out[i] = net.ParseIP(s).To4()
	}
	return out
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}

// The retry sweep is sent only when at least one target of the subnet, other
// than our own synthetic source, answered the first sweep. Answers from other
// subnets and our own synthetic self-records do not count.
func TestHarvestRetryTargets(t *testing.T) {
	targets := ipList("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6")
	srcIP := net.ParseIP("192.0.2.6").To4()
	synth := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	otherSynth := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x02}
	peer := net.HardwareAddr{0x00, 0x1a, 0x2b, 0, 0, 0x03}

	noise := func(r *ARPResult) {
		r.Add(net.ParseIP("198.51.100.2"), peer)       // another subnet's host
		r.Add(net.ParseIP("198.51.100.6"), otherSynth) // another subnet's self-record
	}

	cases := []struct {
		name string
		fill func(r *ARPResult)
		want []string
	}{
		{"empty result", func(r *ARPResult) {}, nil},
		{"only other subnets answered", noise, nil},
		{"only our own self-record", func(r *ARPResult) {
			noise(r)
			r.Add(srcIP, synth)
		}, nil},
		{"one target answered", func(r *ARPResult) {
			noise(r)
			r.Add(srcIP, synth)
			r.Add(net.ParseIP("192.0.2.3"), peer)
		}, []string{"192.0.2.1", "192.0.2.2", "192.0.2.4", "192.0.2.5"}},
		{"every target answered", func(r *ARPResult) {
			for _, ip := range targets {
				r.Add(ip, peer)
			}
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := NewARPResult()
			c.fill(r)
			got := ipStrings(harvestRetryTargets(r, targets, srcIP))
			if len(got) != len(c.want) {
				t.Fatalf("retry targets = %v, want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("retry targets = %v, want %v", got, c.want)
				}
			}
		})
	}
}

// The reader goroutine keeps adding entries while the decision is taken, so
// the decision must hold result.Mu (checked under -race).
func TestHarvestRetryTargetsConcurrent(t *testing.T) {
	targets := ipList("192.0.2.1", "192.0.2.2")
	r := NewARPResult()
	r.Add(net.ParseIP("192.0.2.1"), net.HardwareAddr{0x00, 0x1a, 0x2b, 0, 0, 0x01})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			r.Add(net.IPv4(198, 51, 100, byte(i)), net.HardwareAddr{0x00, 0x1a, 0x2b, 0, 1, byte(i)})
		}
	}()
	for i := 0; i < 200; i++ {
		got := ipStrings(harvestRetryTargets(r, targets, nil))
		if len(got) != 1 || got[0] != "192.0.2.2" {
			t.Fatalf("retry targets = %v, want [192.0.2.2]", got)
		}
	}
	<-done
}

// The source a re-check sends from is no address that answered, nor that of a
// listed host, also one that is not asked over ARP: it may only be asleep.
func TestFreeSourceLeavesListedHostsAlone(t *testing.T) {
	cands := ipList("192.0.2.253", "192.0.2.252", "192.0.2.251", "192.0.2.250")
	answered := func(ip net.IP) bool { return ip.String() == "192.0.2.253" }
	if got := freeSource(cands, ipList("192.0.2.252", "192.0.2.9"), answered); got.String() != "192.0.2.251" {
		t.Errorf("source = %v, want 192.0.2.251", got)
	}
	if got := freeSource(cands, cands, answered); got != nil {
		t.Errorf("source = %v with every candidate listed, want none", got)
	}
}

func subnetsOf(n int) (out []*net.IPNet) {
	for i := range n {
		out = append(out, &net.IPNet{IP: net.IPv4(198, 51, 100, byte(i*4)).To4(), Mask: net.CIDRMask(30, 32)})
	}
	return out
}

// Several subnets are harvested at once, four at most, and each once. A second
// harvest beside the first works on one subnet of its own whatever the first
// takes, and the two on no more than five in all.
func TestHarvestEachOverlapsWithinItsLimit(t *testing.T) {
	var mu sync.Mutex
	running, most := 0, 0
	done := map[string]int{}
	start := func(n int, prefix string, hold <-chan struct{}) (began chan struct{}, ended chan struct{}) {
		began, ended = make(chan struct{}, n), make(chan struct{})
		go func() {
			defer close(ended)
			harvestEach(context.Background(), subnetsOf(n), func(sn *net.IPNet) {
				mu.Lock()
				running++
				most = max(most, running)
				done[prefix+sn.String()]++
				mu.Unlock()
				began <- struct{}{}
				<-hold
				mu.Lock()
				running--
				mu.Unlock()
			})
		}()
		return began, ended
	}
	count := func(began <-chan struct{}, want int) (n int) {
		for n < want {
			select {
			case <-began:
				n++
			case <-time.After(3 * time.Second):
				return n
			}
		}
		select {
		case <-began:
			return n + 1
		case <-time.After(100 * time.Millisecond):
			return n
		}
	}
	hold := make(chan struct{})
	began, ended := start(10, "a ", hold)
	if n := count(began, 4); n != 4 {
		t.Errorf("%d subnets harvested at once, want 4", n)
	}
	began2, ended2 := start(10, "b ", hold)
	if n := count(began2, 1); n != 1 {
		t.Errorf("a second harvest works on %d subnets beside the first, want 1", n)
	}
	close(hold)
	for _, ch := range []chan struct{}{ended, ended2} {
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatal("a harvest did not end")
		}
	}
	if most != 5 {
		t.Errorf("%d subnets at once in all, want 5", most)
	}
	if len(done) != 20 {
		t.Errorf("%d subnets harvested, want 20", len(done))
	}
	for sn, n := range done {
		if n != 1 {
			t.Errorf("%s harvested %d times", sn, n)
		}
	}
	if n := len(harvestExtra); n != 0 {
		t.Errorf("%d tokens not given back", n)
	}
}

// Once its context is done a harvest starts on no further subnet.
func TestHarvestEachStopsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var mu sync.Mutex
	started := 0
	harvestEach(ctx, subnetsOf(20), func(*net.IPNet) {
		mu.Lock()
		if started++; started == 4 {
			cancel()
		}
		mu.Unlock()
		<-ctx.Done()
	})
	if started != 4 {
		t.Errorf("%d subnets started, want the 4 before the stop", started)
	}
	if n := len(harvestExtra); n != 0 {
		t.Errorf("%d tokens not given back", n)
	}
}

// Two subnets of which one holds the other never settle on one source
// address, also when they pick at the same time.
func TestSourceAddressBelongsToOneSubnet(t *testing.T) {
	s := NewSubnetIdentityStore()
	a, b := net.IPv4(198, 51, 100, 253), net.IPv4(198, 51, 100, 252)
	for _, when := range []string{"free", "its own already"} {
		if !s.claimSrcIP("198.51.100.0/24", a) {
			t.Errorf("an address that is %s was not given to the subnet that asked", when)
		}
	}
	if s.claimSrcIP("198.51.100.128/25", a) {
		t.Error("an address was given to two subnets")
	}
	if got := s.SrcIP("198.51.100.128/25"); got != nil {
		t.Errorf("source %v kept for the refused subnet", got)
	}
	if !s.claimSrcIP("198.51.100.128/25", b) || !s.SrcIP("198.51.100.128/25").Equal(b) {
		t.Error("the next address was not given")
	}
}

// Subnets wait out their answers together, not one after another. Nothing
// answers on the loopback, so each waits twice: for the source address and
// for the sweep.
func TestHarvestRemoteMACsWaitsTogether(t *testing.T) {
	lo := loopbackForRawSocket(t)
	netutil.SetARPRate(100000)
	t.Cleanup(func() { netutil.SetARPRate(0) })
	const timeout = 400 * time.Millisecond
	begin := time.Now()
	res := HarvestRemoteMACs(context.Background(), lo, subnetsOf(4), net.IPv4(127, 0, 0, 1), NewSubnetIdentityStore(), timeout)
	took := time.Since(begin)
	if took < 2*timeout || took > 5*timeout {
		t.Errorf("four subnets took %v, want about the %v of one", took, 2*timeout)
	}
	if len(res.Entries) != 0 {
		t.Errorf("our own identities came in as hosts: %v", res.Entries)
	}
}

// The identity of a subnet that left the scan goes, but what was sent from
// its MAC is still known as ours for a while.
func TestForgottenIdentityIsStillOurs(t *testing.T) {
	s := NewSubnetIdentityStore()
	const sn = "192.0.2.0/24"
	mac, src := s.MAC(sn), net.IPv4(192, 0, 2, 250)
	s.SetSrcIP(sn, src)
	s.Forget(sn)
	if !s.IsSyntheticMAC(mac.String()) {
		t.Error("the MAC is taken for another device's")
	}
	if s.IsSyntheticIP(src.String()) {
		t.Error("the source address is still held")
	}
	if s.MAC(sn).String() == mac.String() {
		t.Error("the identity is still there")
	}
	s.retired[mac.String()] = time.Now().Add(-retiredKept - time.Second)
	s.Forget(sn)
	if s.IsSyntheticMAC(mac.String()) || len(s.retired) != 1 {
		t.Errorf("an old MAC is kept: %v", s.retired)
	}
}

// Two devices share an address, and one of them is heard before the re-check
// asks: the address is asked all the same, or the other is missed and the
// conflict looks resolved.
func TestReprobeAsksEveryAddressOnce(t *testing.T) {
	ips := ipList("198.51.100.5", "198.51.100.6", "198.51.100.254")
	src := net.ParseIP("198.51.100.254")
	heard := func(ip net.IP) bool { return ip.String() == "198.51.100.5" }
	for round, want := range [][]string{{"198.51.100.5", "198.51.100.6"}, {"198.51.100.6"}} {
		if got := ipStrings(reprobeTargets(round, ips, src, heard)); !slices.Equal(got, want) {
			t.Errorf("round %d asks %v, want %v", round, got, want)
		}
	}
}
