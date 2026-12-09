package protocol

import (
	"encoding/binary"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"net-finder/internal/netutil"
)

func TestJudgeSameHost(t *testing.T) {
	t0 := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	const a, b, c = "02:00:00:00:00:0a", "02:00:00:00:00:0b", "02:00:00:00:00:0c"
	cases := []struct {
		name    string
		macs    []string
		samples map[string][]TSSample
		want    string
		noteHas string
	}{
		{
			name: "one clock",
			macs: []string{a, b},
			samples: map[string][]TSSample{
				a: {{1000, at(0)}, {1200, at(200)}},
				b: {{1006, at(5)}, {1207, at(206)}},
			},
			want:    SameHostSame,
			noteHas: "one clock",
		},
		{
			name: "two clocks at the same rate",
			macs: []string{a, b},
			samples: map[string][]TSSample{
				a: {{1000, at(0)}, {1200, at(200)}},
				b: {{987654, at(5)}, {987855, at(206)}},
			},
			want:    SameHostDifferent,
			noteHas: "ms apart",
		},
		{
			name: "clocks a little more than the tolerance apart",
			macs: []string{a, b},
			samples: map[string][]TSSample{
				a: {{1000, at(0)}, {1200, at(200)}},
				b: {{1300, at(5)}, {1500, at(205)}},
			},
			want: SameHostDifferent,
		},
		{
			name: "rates differ",
			macs: []string{a, b},
			samples: map[string][]TSSample{
				a: {{1000, at(0)}, {1200, at(200)}},
				b: {{1005, at(5)}, {1025, at(205)}},
			},
			want:    SameHostDifferent,
			noteHas: "rates differ",
		},
		{
			name: "one MAC answered once",
			macs: []string{a, b},
			samples: map[string][]TSSample{
				a: {{1000, at(0)}, {1200, at(200)}},
				b: {{1005, at(5)}},
			},
			want: SameHostUnknown,
		},
		{
			name: "one MAC did not answer",
			macs: []string{a, b},
			samples: map[string][]TSSample{
				a: {{1000, at(0)}, {1200, at(200)}},
			},
			want: SameHostUnknown,
		},
		{
			name: "a per-connection offset is not a clock",
			macs: []string{a, b},
			samples: map[string][]TSSample{
				a: {{1000, at(0)}, {1200, at(200)}},
				b: {{3000000000, at(5)}, {12345, at(205)}},
			},
			want:    SameHostUnknown,
			noteHas: "is not a clock",
		},
		{
			name: "two of three on one clock, the third unmeasured",
			macs: []string{a, b, c},
			samples: map[string][]TSSample{
				a: {{1000, at(0)}, {1200, at(200)}},
				b: {{1006, at(5)}, {1207, at(206)}},
			},
			want: SameHostUnknown,
		},
		{
			name: "two of three on different clocks",
			macs: []string{a, b, c},
			samples: map[string][]TSSample{
				a: {{1000, at(0)}, {1200, at(200)}},
				b: {{500000, at(5)}, {500201, at(206)}},
			},
			want: SameHostDifferent,
		},
		{
			name: "a 100 Hz clock",
			macs: []string{a, b},
			samples: map[string][]TSSample{
				a: {{70000, at(0)}, {70020, at(200)}},
				b: {{70001, at(8)}, {70021, at(209)}},
			},
			want: SameHostSame,
		},
		{
			name: "the TSval wraps",
			macs: []string{a, b},
			samples: map[string][]TSSample{
				a: {{4294967200, at(0)}, {104, at(200)}},
				b: {{4294967205, at(5)}, {105, at(201)}},
			},
			want: SameHostSame,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, note := JudgeSameHost(tc.macs, tc.samples)
			if got != tc.want {
				t.Fatalf("verdict %q, want %q (note %q)", got, tc.want, note)
			}
			if !strings.Contains(note, tc.noteHas) {
				t.Fatalf("note %q lacks %q", note, tc.noteHas)
			}
		})
	}
}

// synAckFrame builds the frame a target sends back: a SYN-ACK from
// 198.51.100.10:22 to 198.51.100.1:port, with a timestamp option when ts.
func synAckFrame(port uint16, ack uint32, ts bool, tsval uint32) []byte {
	src, dst := net.ParseIP("198.51.100.10"), net.ParseIP("198.51.100.1")
	var tcp []byte
	if ts {
		var buf [40]byte
		tcp = buildSYNTS(src, dst, 22, port, 0x1234, tsval, buf[:])
	} else {
		var buf [20]byte
		tcp = synHeader(22, port, 0x1234, buf[:])
	}
	tcp[13] = 0x12
	binary.BigEndian.PutUint32(tcp[8:], ack)
	from := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0a}
	to := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	return ipv4Frame(from, to, src, dst, tcp)
}

func TestParseTCPReply(t *testing.T) {
	r, ok := parseTCPReply(synAckFrame(50001, 0xdeadbeef, true, 123456789))
	if !ok {
		t.Fatal("not parsed")
	}
	if !r.hasTS || r.tsval != 123456789 {
		t.Fatalf("timestamp %v %d, want 123456789", r.hasTS, r.tsval)
	}
	if r.flags&0x12 != 0x12 || r.ack != 0xdeadbeef || r.srcPort != 22 || r.dstPort != 50001 {
		t.Fatalf("got %+v", r)
	}
	if r.src.String() != "198.51.100.10" || r.srcMAC.String() != "02:00:00:00:00:0a" {
		t.Fatalf("from %s %s", r.src, r.srcMAC)
	}

	r, ok = parseTCPReply(synAckFrame(50002, 7, false, 0))
	if !ok {
		t.Fatal("not parsed without options")
	}
	if r.hasTS || r.dstPort != 50002 || r.ack != 7 {
		t.Fatalf("got %+v", r)
	}

	// An option whose length runs past the header ends the options: the
	// segment is kept, its timestamp is not believed.
	f := synAckFrame(50003, 9, true, 42)
	f[34+20+7] = 40
	if r, ok := parseTCPReply(f); !ok || r.hasTS {
		t.Fatalf("broken option: ok=%v hasTS=%v", ok, r.hasTS)
	}

	if _, ok := parseTCPReply(f[:40]); ok {
		t.Fatal("a cut frame was parsed")
	}
	arp := synAckFrame(50004, 1, false, 0)
	arp[12], arp[13] = 0x08, 0x06
	if _, ok := parseTCPReply(arp); ok {
		t.Fatal("an ARP frame was parsed")
	}
}

// The SYN offers timestamps and its checksums verify; the frame is
// addressed to the MAC asked for.
func TestBuildSYNTSFrame(t *testing.T) {
	src, dst := net.ParseIP("198.51.100.1"), net.ParseIP("198.51.100.10")
	var buf [40]byte
	seg := buildSYNTS(src, dst, 50001, 22, 99, 777, buf[:])
	if tcpChecksum(src.To4(), dst.To4(), seg) != 0 {
		t.Fatal("TCP checksum does not verify")
	}
	to := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x0b}
	f := ipv4Frame(net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}, to, src, dst, seg)
	if net.HardwareAddr(f[0:6]).String() != to.String() {
		t.Fatalf("sent to %s", net.HardwareAddr(f[0:6]))
	}
	var sum uint32
	for i := 14; i < 34; i += 2 {
		sum += uint32(f[i])<<8 | uint32(f[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if uint16(sum) != 0xffff {
		t.Fatalf("IPv4 header checksum does not verify: %#x", sum)
	}
	r, ok := parseTCPReply(f)
	if !ok || !r.hasTS || r.tsval != 777 || r.flags != 0x02 {
		t.Fatalf("parsed %+v ok=%v", r, ok)
	}

	rst := buildRST(src, dst, 50001, 22, 100, buf[:20])
	if rst[13] != 0x04 || tcpChecksum(src.To4(), dst.To4(), rst) != 0 {
		t.Fatalf("RST flags %#x or checksum wrong", rst[13])
	}
}

func TestSameHostCandidates(t *testing.T) {
	got := sameHostCandidates([]int{8080, 3306, 0, 22})
	want := []int{8080, 3306, 22, 80, 443, 445, 3389, 135, 139}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

// fakeTarget is a host behind the fake wire: a 1000 Hz timestamp clock
// started at offset, its open ports, and the MAC its replies leave from
// (empty: the MAC the probe went to, as for a NIC of its own).
type fakeTarget struct {
	offset    uint32
	open      map[uint16]bool
	replyFrom net.HardwareAddr
}

// fakeSynAck is a SYN-ACK the wire sent back: the MAC the SYN went to and
// the acknowledgement it carried.
type fakeSynAck struct {
	probed string
	ack    uint32
}

// fakeWire stands in for the AF_PACKET socket of a check. It keeps every
// frame written to it and answers each SYN as the target behind the MAC the
// frame is addressed to would.
type fakeWire struct {
	mu      sync.Mutex
	targets map[string]*fakeTarget
	start   time.Time
	written [][]byte
	synacks []fakeSynAck
	syns    int
	onSYN   func(n int)
	replies chan []byte
}

func newFakeWire(t *testing.T, targets map[string]*fakeTarget) *fakeWire {
	w := &fakeWire{targets: targets, start: time.Now(), replies: make(chan []byte, 64)}
	old := openSameHostSocket
	openSameHostSocket = func(string, net.IP) (sameHostSocket, error) { return w, nil }
	t.Cleanup(func() { openSameHostSocket = old })
	return w
}

func (w *fakeWire) WritePacket(f []byte) error {
	w.mu.Lock()
	w.written = append(w.written, slices.Clone(f))
	tcp := f[34:]
	if tcp[13] != 0x02 {
		w.mu.Unlock()
		return nil
	}
	w.syns++
	n, hook := w.syns, w.onSYN
	to := net.HardwareAddr(slices.Clone(f[0:6]))
	ours := net.HardwareAddr(slices.Clone(f[6:12]))
	src, dst := net.IP(slices.Clone(f[26:30])), net.IP(slices.Clone(f[30:34]))
	sport, dport := binary.BigEndian.Uint16(tcp[0:]), binary.BigEndian.Uint16(tcp[2:])
	ack := binary.BigEndian.Uint32(tcp[4:]) + 1
	if tg := w.targets[to.String()]; tg != nil {
		from := to
		if tg.replyFrom != nil {
			from = tg.replyFrom
		}
		var reply []byte
		if tg.open[dport] {
			var buf [40]byte
			seg := buildSYNTS(dst, src, dport, sport, 777, tg.offset+uint32(time.Since(w.start).Milliseconds()), buf[:])
			seg[13] = 0x12
			binary.BigEndian.PutUint32(seg[8:], ack)
			binary.BigEndian.PutUint16(seg[16:], 0)
			binary.BigEndian.PutUint16(seg[16:], tcpChecksum(dst, src, seg))
			reply = ipv4Frame(from, ours, dst, src, seg)
			w.synacks = append(w.synacks, fakeSynAck{probed: to.String(), ack: ack})
		} else {
			var buf [20]byte
			seg := synHeader(dport, sport, 0, buf[:])
			seg[13] = 0x14
			binary.BigEndian.PutUint32(seg[8:], ack)
			reply = ipv4Frame(from, ours, dst, src, seg)
		}
		w.replies <- reply
	}
	w.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	return nil
}

func (w *fakeWire) ReadPacket() ([]byte, error) {
	select {
	case f := <-w.replies:
		return f, nil
	case <-time.After(20 * time.Millisecond):
		return nil, nil
	}
}

func (w *fakeWire) Close() {}

// sentTo counts the frames written to mac, and the SYNs among them.
func (w *fakeWire) sentTo(mac string) (frames, syns int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, f := range w.written {
		if net.HardwareAddr(f[0:6]).String() == mac {
			frames++
			if f[34+13] == 0x02 {
				syns++
			}
		}
	}
	return frames, syns
}

func excludeForTest(t *testing.T, lines ...string) {
	t.Helper()
	r, err := netutil.ParseExcludeRules(lines)
	if err != nil {
		t.Fatal(err)
	}
	netutil.SetExcludeRules(r)
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })
}

func runCheck(macs ...string) SameHostResult {
	var hw []net.HardwareAddr
	for _, m := range macs {
		h, _ := net.ParseMAC(m)
		hw = append(hw, h)
	}
	ours := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	return CheckSameHost(&net.Interface{Name: "fake"}, net.ParseIP("198.51.100.1"), ours, net.ParseIP("198.51.100.10"), hw, nil, nil)
}

var open22 = map[uint16]bool{22: true}

// Two NICs of one host give one clock, even when the host answers through
// one of them only; two hosts give two. Every SYN-ACK is ended with a RST to
// the MAC the probe went to, carrying the acknowledgement as its sequence.
func TestCheckSameHostOverFakeWire(t *testing.T) {
	const a, b, c = "0a:00:00:00:00:01", "0a:00:00:00:00:02", "0a:00:00:00:00:03"
	host := &fakeTarget{offset: 5000, open: open22, replyFrom: net.HardwareAddr{0x0a, 0, 0, 0, 0, 0x01}}
	w := newFakeWire(t, map[string]*fakeTarget{a: host, b: host, c: {offset: 90000000, open: open22}})

	r := runCheck(a, b)
	if r.Verdict != SameHostSame || r.Port != 22 {
		t.Fatalf("one host: %q on %d (%s)", r.Verdict, r.Port, r.Note)
	}
	if !strings.Contains(r.Note, b+" answered from "+a) {
		t.Errorf("note %q does not say %s answered from %s", r.Note, b, a)
	}
	w.mu.Lock()
	synacks := slices.Clone(w.synacks)
	written := slices.Clone(w.written)
	w.mu.Unlock()
	if len(synacks) != 4 {
		t.Fatalf("%d SYN-ACKs, want 2 per MAC", len(synacks))
	}
	for _, sa := range synacks {
		found := slices.ContainsFunc(written, func(f []byte) bool {
			return f[34+13] == 0x04 && net.HardwareAddr(f[0:6]).String() == sa.probed && binary.BigEndian.Uint32(f[34+4:]) == sa.ack
		})
		if !found {
			t.Errorf("no RST to %s with seq %d", sa.probed, sa.ack)
		}
	}

	if r := runCheck(a, c); r.Verdict != SameHostDifferent {
		t.Fatalf("two hosts: %q (%s)", r.Verdict, r.Note)
	}
}

// A MAC on the exclusion list is sent nothing. With one MAC left the check
// sends nothing at all; with two left, the excluded one is not measured and
// the verdict cannot be "same".
func TestCheckSameHostSkipsExcludedMAC(t *testing.T) {
	const a, b, ex = "0a:00:00:00:00:01", "0a:00:00:00:00:02", "0e:00:00:00:00:03"
	host := &fakeTarget{offset: 5000, open: open22}
	w := newFakeWire(t, map[string]*fakeTarget{a: host, b: host, ex: host})
	excludeForTest(t, "0e:00:00")

	r := runCheck(a, ex)
	if r.Verdict != SameHostUnknown || !strings.HasPrefix(r.Note, "on the scan exclusion list") {
		t.Fatalf("two MACs, one excluded: %q (%s)", r.Verdict, r.Note)
	}
	w.mu.Lock()
	n := len(w.written)
	w.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d frames sent with one MAC left", n)
	}

	r = runCheck(a, b, ex)
	if r.Verdict != SameHostUnknown || !strings.Contains(r.Note, "not probed: "+ex) {
		t.Fatalf("three MACs, one excluded: %q (%s)", r.Verdict, r.Note)
	}
	if frames, _ := w.sentTo(ex); frames != 0 {
		t.Fatalf("%d frames sent to the excluded MAC", frames)
	}
	if _, syns := w.sentTo(a); syns != 2 {
		t.Fatalf("%d SYNs to %s, want 2", syns, a)
	}
}

// Nothing is sent to a group (multicast, broadcast) or all-zero MAC.
func TestCheckSameHostSkipsNonUnicastMAC(t *testing.T) {
	const a, b = "0a:00:00:00:00:01", "0a:00:00:00:00:02"
	group, bcast, zero := "01:00:5e:00:00:01", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"
	host := &fakeTarget{offset: 5000, open: open22}
	w := newFakeWire(t, map[string]*fakeTarget{a: host, b: host, group: host, bcast: host, zero: host})

	if r := runCheck(a, group); r.Verdict != SameHostUnknown || !strings.HasPrefix(r.Note, "fewer than two unicast MACs") {
		t.Fatalf("one unicast MAC: %q (%s)", r.Verdict, r.Note)
	}
	if r := runCheck(a, b, group, bcast, zero); r.Verdict != SameHostUnknown {
		t.Fatalf("with non-unicast MACs: %q (%s)", r.Verdict, r.Note)
	}
	for _, m := range []string{group, bcast, zero} {
		if frames, _ := w.sentTo(m); frames != 0 {
			t.Errorf("%d frames sent to %s", frames, m)
		}
	}
	if _, syns := w.sentTo(b); syns != 2 {
		t.Fatalf("%d SYNs to %s, want 2", syns, b)
	}
	for _, m := range []string{group, bcast, zero, a} {
		hw, _ := net.ParseMAC(m)
		want := m == a
		if got := SameHostSkip(net.ParseIP("198.51.100.10"), hw) == ""; got != want {
			t.Errorf("SameHostSkip(%s) sendable=%v, want %v", m, got, want)
		}
	}
}

// An address put on the exclusion list while a check runs gets no further
// SYN.
func TestCheckSameHostStopsWhenAddressExcluded(t *testing.T) {
	const a, b = "0a:00:00:00:00:01", "0a:00:00:00:00:02"
	host := &fakeTarget{offset: 5000, open: open22}
	w := newFakeWire(t, map[string]*fakeTarget{a: host, b: host})
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })
	w.onSYN = func(n int) {
		if n == 1 {
			r, _ := netutil.ParseExcludeRules([]string{"198.51.100.10"})
			netutil.SetExcludeRules(r)
		}
	}
	r := runCheck(a, b)
	w.mu.Lock()
	syns := w.syns
	w.mu.Unlock()
	if syns != 1 || r.Verdict != SameHostUnknown {
		t.Fatalf("%d SYNs after the address was excluded, verdict %q", syns, r.Verdict)
	}
}
