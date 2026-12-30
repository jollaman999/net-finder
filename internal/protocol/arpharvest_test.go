package protocol

import (
	"net"
	"testing"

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
