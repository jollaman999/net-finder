// Package samehost tells, when several MACs answer ARP for one IPv4
// address, whether they are NICs of one machine (a bond, two NICs on one
// LAN) or different machines (a genuine collision) by asking each MAC
// directly. net-finder runs it on its own link (internal/protocol), and
// nf-agent on the links of an SSH target; it holds nothing else, so that
// nf-agent stays small.
//
// A TCP SYN is sent to an open port of the address with each MAC as the
// Ethernet destination, and the TCP timestamp (TSval) of each SYN-ACK is kept
// with the time it arrived. One machine has one timestamp clock, so the
// SYN-ACKs that come through all of its NICs fit one clock: the same tick
// rate, and the same value once moved to a common moment. Two machines have
// clocks of their own, started at different moments.
//
// Linux adds a secret offset to TSval. Older kernels key it on the address
// pair; current ones on the addresses and both ports, as the initial
// sequence number is (secure_tcp_seq_and_ts_off), so two connections with
// different ports carry unrelated offsets. Every probe of one check therefore
// goes from one source port to one destination port, from our address to the
// same address, whichever MAC it is sent to: every SYN-ACK carries the same
// offset and the values compare. Probes are told apart by their sequence
// numbers, and are sent one at a time: a SYN of the same connection arriving
// while the last one is still half-open would not be answered afresh. A stack
// that varies the offset some other way fails the per-MAC check (two probes
// of one MAC do not tick like a clock) and gives no verdict.
//
// Frames go out an AF_PACKET socket, as the destination MAC has to be chosen.
// Each check picks a random source port that no socket of ours holds, so our
// kernel answers a SYN-ACK with a RST of its own, routed by its ARP cache to
// whichever MAC that holds. That changes nothing here: the SYN-ACK is read
// off the AF_PACKET socket before the kernel sees it, and a RST is sent to
// the probed MAC as well to end the half-open connection on that machine
// before the next probe reuses the ports.
package samehost

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/bpf"
)

// Verdicts of the check.
const (
	Same      = "same"
	Different = "different"
	Unknown   = "unknown"
)

// Ports are the ports tried, in order, after the known open ports.
var Ports = []int{22, 80, 443, 445, 3389, 135, 139, 8080}

const (
	// gap is the time between the two probes of each MAC; the tick rate of
	// its clock is measured over it.
	gap = 200 * time.Millisecond
	// tolerance is how far apart in time two TSvals may be, once moved to a
	// common moment, and still be read as one clock. It covers the delay
	// between a SYN-ACK leaving the target and being read here.
	tolerance = 200 * time.Millisecond
	// wait is how long a probe waits for its answer.
	wait = time.Second
	// maxTSHz is the fastest timestamp clock believed. Common stacks tick at
	// 1000 Hz or slower; a per-connection offset shows as an absurd rate.
	maxTSHz = 10000.0
)

// Reason texts of Skip.
const (
	SkipNotUnicast = "not a unicast MAC"
	SkipExcluded   = "on the scan exclusion list"
)

// Sample is one SYN-ACK's TCP timestamp and when it was read.
type Sample struct {
	TSval uint32
	At    time.Time
}

// Result is the outcome of a check.
type Result struct {
	Verdict string // Same, Different or Unknown
	Port    int    // the TCP port probed, 0 when none answered
	Note    string // what the verdict rests on, one line
	// Samples holds the timestamps each MAC (lower case) answered with.
	Samples map[string][]Sample
}

// Judge decides from the timestamps each MAC answered with whether the MACs
// in macs are one machine. Every MAC that answered at least twice with a
// sane clock is compared with every other: two that do not fit one clock
// make the verdict Different; all of macs fitting one clock make it Same;
// anything less is Unknown. note says what it rests on.
func Judge(macs []string, samples map[string][]Sample) (verdict, note string) {
	type clock struct {
		mac     string
		hz      float64
		span    time.Duration
		samples []Sample
	}
	var clocks []clock
	var parts []string
	unmeasured := 0
	for _, m := range macs {
		ss := slices.Clone(samples[m])
		slices.SortFunc(ss, func(a, b Sample) int { return a.At.Compare(b.At) })
		if len(ss) < 2 {
			unmeasured++
			parts = append(parts, fmt.Sprintf("%s %d timestamp(s)", m, len(ss)))
			continue
		}
		first, last := ss[0], ss[len(ss)-1]
		span := last.At.Sub(first.At)
		ticks := int32(last.TSval - first.TSval)
		hz := 0.0
		if span > 0 {
			hz = float64(ticks) / span.Seconds()
		}
		if span <= 0 || ticks <= 0 || hz > maxTSHz {
			unmeasured++
			parts = append(parts, fmt.Sprintf("%s TSval %d then %d is not a clock", m, first.TSval, last.TSval))
			continue
		}
		clocks = append(clocks, clock{mac: m, hz: hz, span: span, samples: ss})
		parts = append(parts, fmt.Sprintf("%s TSval %d at %.0f Hz", m, first.TSval, hz))
	}
	detail := strings.Join(parts, ", ")
	if len(clocks) < 2 {
		return Unknown, "fewer than two MACs gave a timestamp clock: " + detail
	}

	worst := 0.0 // largest offset between two clocks, in seconds
	for i := 0; i < len(clocks); i++ {
		for j := i + 1; j < len(clocks); j++ {
			a, b := clocks[i], clocks[j]
			hi, lo := max(a.hz, b.hz), min(a.hz, b.hz)
			// A tick lost at either end of each span, and some read delay.
			slack := 0.2*hi + 1/a.span.Seconds() + 1/b.span.Seconds()
			if hi-lo > slack {
				return Different, fmt.Sprintf("clock rates differ (%s %.0f Hz, %s %.0f Hz): %s", a.mac, a.hz, b.mac, b.hz, detail)
			}
			hz := (a.hz + b.hz) / 2
			limit := hz*tolerance.Seconds() + 2
			for _, sa := range a.samples {
				for _, sb := range b.samples {
					off := float64(int32(sb.TSval-sa.TSval)) - hz*sb.At.Sub(sa.At).Seconds()
					if math.Abs(off) > limit {
						return Different, fmt.Sprintf("clocks %.0f ms apart (%s, %s): %s", math.Abs(off)/hz*1000, a.mac, b.mac, detail)
					}
					worst = max(worst, math.Abs(off)/hz)
				}
			}
		}
	}
	if unmeasured > 0 {
		return Unknown, "the MACs that answered share one clock, the others could not be measured: " + detail
	}
	return Same, fmt.Sprintf("one clock, within %.0f ms: %s", worst*1000, detail)
}

// Candidates returns the ports to try: the known open ones first, then
// Ports, without repeats.
func Candidates(known []int) []int {
	var out []int
	for _, p := range append(slices.Clone(known), Ports...) {
		if p > 0 && p < 65536 && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// Reply is a TCP segment read off the wire.
type Reply struct {
	SrcMAC  net.HardwareAddr
	Src     net.IP
	SrcPort uint16
	DstPort uint16
	Ack     uint32
	Flags   byte
	TSval   uint32
	HasTS   bool
}

// ParseReply reads an Ethernet frame holding an IPv4 TCP segment, including
// the TSval of a timestamp option when it carries one.
func ParseReply(data []byte) (Reply, bool) {
	var r Reply
	if len(data) < 34 || data[12] != 0x08 || data[13] != 0x00 {
		return r, false
	}
	if data[14]>>4 != 4 || data[23] != 6 {
		return r, false
	}
	ihl := int(data[14]&0x0f) * 4
	off := 14 + ihl
	if ihl < 20 || len(data) < off+20 {
		return r, false
	}
	tcp := data[off:]
	doff := int(tcp[12]>>4) * 4
	if doff < 20 || len(tcp) < doff {
		return r, false
	}
	r.SrcMAC = net.HardwareAddr(slices.Clone(data[6:12]))
	r.Src = net.IPv4(data[26], data[27], data[28], data[29]).To4()
	r.SrcPort = binary.BigEndian.Uint16(tcp[0:])
	r.DstPort = binary.BigEndian.Uint16(tcp[2:])
	r.Ack = binary.BigEndian.Uint32(tcp[8:])
	r.Flags = tcp[13]
	opts := tcp[20:doff]
	for i := 0; i < len(opts); {
		switch kind := opts[i]; kind {
		case 0: // end of options
			i = len(opts)
		case 1: // no-op
			i++
		default:
			if i+1 >= len(opts) || opts[i+1] < 2 || i+int(opts[i+1]) > len(opts) {
				return r, true
			}
			if kind == 8 && opts[i+1] == 10 {
				r.TSval = binary.BigEndian.Uint32(opts[i+2:])
				r.HasTS = true
			}
			i += int(opts[i+1])
		}
	}
	return r, true
}

// header fills buf with a 20-byte TCP SYN segment, checksum left zero.
func header(srcPort, dstPort uint16, seq uint32, buf []byte) []byte {
	b := buf[:20]
	for i := range b {
		b[i] = 0
	}
	binary.BigEndian.PutUint16(b[0:], srcPort)
	binary.BigEndian.PutUint16(b[2:], dstPort)
	binary.BigEndian.PutUint32(b[4:], seq)
	b[12] = 5 << 4                           // data offset: 5 32-bit words
	b[13] = 0x02                             // SYN
	binary.BigEndian.PutUint16(b[14:], 1024) // window
	return b
}

// checksum is the TCP checksum over the IPv4 pseudo-header and the segment.
func checksum(src, dst net.IP, tcp []byte) uint16 {
	var sum uint32
	sum += uint32(src[0])<<8 | uint32(src[1])
	sum += uint32(src[2])<<8 | uint32(src[3])
	sum += uint32(dst[0])<<8 | uint32(dst[1])
	sum += uint32(dst[2])<<8 | uint32(dst[3])
	sum += uint32(6) // protocol: TCP
	sum += uint32(len(tcp))
	for i := 0; i+1 < len(tcp); i += 2 {
		sum += uint32(tcp[i])<<8 | uint32(tcp[i+1])
	}
	if len(tcp)%2 == 1 {
		sum += uint32(tcp[len(tcp)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// BuildSYNTS writes a TCP SYN with the options a Linux client sends (MSS,
// SACK permitted, timestamps, window scale) into buf. A SYN-ACK carries a
// timestamp only when the SYN offered one. buf must hold 40 bytes.
func BuildSYNTS(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, tsval uint32, buf []byte) []byte {
	b := buf[:40]
	header(srcPort, dstPort, seq, b)
	b[12] = 10 << 4 // data offset: 10 32-bit words
	binary.BigEndian.PutUint16(b[14:], 64240)
	opts := b[20:40]
	copy(opts, []byte{2, 4, 0x05, 0xb4, 4, 2, 8, 10})
	binary.BigEndian.PutUint32(opts[8:], tsval)
	binary.BigEndian.PutUint32(opts[12:], 0)
	copy(opts[16:], []byte{1, 3, 3, 7})
	binary.BigEndian.PutUint16(b[16:], checksum(srcIP.To4(), dstIP.To4(), b))
	return b
}

// BuildRST writes a 20-byte TCP RST into buf. buf must hold 20 bytes.
func BuildRST(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32, buf []byte) []byte {
	b := header(srcPort, dstPort, seq, buf)
	b[13] = 0x04 // RST
	binary.BigEndian.PutUint16(b[14:], 0)
	binary.BigEndian.PutUint16(b[16:], checksum(srcIP.To4(), dstIP.To4(), b))
	return b
}

// Frame wraps a TCP segment in an IPv4 header and an Ethernet header
// addressed to dstMAC.
func Frame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, tcp []byte) []byte {
	f := make([]byte, 14+20+len(tcp))
	copy(f[0:6], dstMAC)
	copy(f[6:12], srcMAC)
	f[12], f[13] = 0x08, 0x00
	ip := f[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+len(tcp)))
	binary.BigEndian.PutUint16(ip[4:], uint16(rand.IntN(65536)))
	binary.BigEndian.PutUint16(ip[6:], 0x4000) // don't fragment
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(ip[i])<<8 | uint32(ip[i+1])
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	copy(f[34:], tcp)
	return f
}

// FilterFrom is a packet filter that passes only IPv4 TCP segments sent
// from ip.
func FilterFrom(ip net.IP) []bpf.RawInstruction {
	instrs, _ := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0800, SkipTrue: 0, SkipFalse: 5},
		bpf.LoadAbsolute{Off: 23, Size: 1},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: 0, SkipFalse: 3},
		bpf.LoadAbsolute{Off: 26, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: binary.BigEndian.Uint32(ip.To4()), SkipTrue: 0, SkipFalse: 1},
		bpf.RetConstant{Val: 65536},
		bpf.RetConstant{Val: 0},
	})
	return instrs
}

// Socket is what a check sends its frames on and reads the replies from.
// ReadPacket returns nil, nil when nothing came within a short while.
type Socket interface {
	ReadPacket() ([]byte, error)
	WritePacket([]byte) error
	Close()
}

// Skip says why no probe may be sent to mac for ip, or returns "" when one
// may: mac is not a unicast address (the group bit is set, or it is all
// zeros), or excluded says the address or the MAC is on the scan exclusion
// list. excluded may be nil.
func Skip(ip net.IP, mac net.HardwareAddr, excluded func(net.IP, net.HardwareAddr) bool) string {
	if len(mac) != 6 || mac[0]&1 != 0 || slices.Equal(mac, net.HardwareAddr{0, 0, 0, 0, 0, 0}) {
		return SkipNotUnicast
	}
	if excluded != nil && excluded(ip, mac) {
		return SkipExcluded
	}
	return ""
}

// Sendable returns the indexes of the MACs in macs a probe may be sent to
// (Skip), and why the check cannot be made when fewer than two are left, or
// "".
func Sendable(ip net.IP, macs []net.HardwareAddr, excluded func(net.IP, net.HardwareAddr) bool) (send []int, why string) {
	isExcluded, notUnicast := false, false
	for i, m := range macs {
		switch Skip(ip, m, excluded) {
		case "":
			send = append(send, i)
		case SkipExcluded:
			isExcluded = true
		default:
			notUnicast = true
		}
	}
	switch {
	case len(send) >= 2:
		return send, ""
	case isExcluded:
		return send, SkipExcluded
	case notUnicast:
		return send, "fewer than two unicast MACs"
	default:
		return send, "fewer than two MACs"
	}
}

// Prober runs checks from one interface.
type Prober struct {
	// Open opens a socket on the interface that reads the frames from dst.
	Open func(dst net.IP) (Socket, error)
	// SrcIP and SrcMAC are the interface's own.
	SrcIP  net.IP
	SrcMAC net.HardwareAddr
	// Excluded says whether ip or mac is on the scan exclusion list. It is
	// asked again before every SYN. nil excludes nothing.
	Excluded func(ip net.IP, mac net.HardwareAddr) bool
	// Acquire waits for the rate limit before every SYN, and returns false
	// to stop the check. nil does not wait.
	Acquire func() bool
	// AvoidPort is a source port a check must not use, 0 for none.
	AvoidPort uint16
}

// probe is one SYN in flight.
type probe struct {
	mac     int // index into the MAC list
	port    uint16
	seq     uint32
	replied bool
	synack  bool
	from    net.HardwareAddr
	sample  Sample
	hasTS   bool
}

// session sends the probes of one check and matches the replies.
type session struct {
	p     *Prober
	sock  Socket
	src   net.IP
	dst   net.IP
	sport uint16 // our source port, one for the whole check
	macs  []net.HardwareAddr

	mu     sync.Mutex
	probes map[uint32]*probe // by the acknowledgement a reply carries
	answer chan struct{}
}

// take matches a frame to the probe it answers. A SYN-ACK is answered with a
// RST to the MAC the probe went to.
func (ss *session) take(data []byte, at time.Time) {
	r, ok := ParseReply(data)
	if !ok || !r.Src.Equal(ss.dst) || r.DstPort != ss.sport {
		return
	}
	ss.mu.Lock()
	p := ss.probes[r.Ack]
	if p == nil || p.replied || r.SrcPort != p.port {
		ss.mu.Unlock()
		return
	}
	p.replied = true
	p.from = r.SrcMAC
	if r.Flags&0x12 == 0x12 {
		p.synack = true
		p.hasTS = r.HasTS
		p.sample = Sample{TSval: r.TSval, At: at}
	}
	mac, synack := ss.macs[p.mac], p.synack
	ss.mu.Unlock()
	if synack {
		var buf [20]byte
		_ = ss.sock.WritePacket(Frame(ss.p.SrcMAC, mac, ss.src, ss.dst, BuildRST(ss.src, ss.dst, ss.sport, p.port, r.Ack, buf[:])))
	}
	select {
	case ss.answer <- struct{}{}:
	default:
	}
}

// round sends one SYN to port through each MAC in which, one after another:
// each waits for its answer, or wait, before the next goes out. A MAC that
// Skip rules out by now (the exclusion list changed) is sent nothing. It
// returns the probes sent.
func (ss *session) round(port int, which []int, stop <-chan struct{}) []*probe {
	var sent []*probe
	var buf [40]byte
	for _, i := range which {
		if closed(stop) {
			break
		}
		if Skip(ss.dst, ss.macs[i], ss.p.Excluded) != "" {
			continue
		}
		p := &probe{mac: i, port: uint16(port)}
		ss.mu.Lock()
		for p.seq == 0 || ss.probes[p.seq+1] != nil {
			p.seq = rand.Uint32()
		}
		ss.probes[p.seq+1] = p
		ss.mu.Unlock()
		if ss.p.Acquire != nil && !ss.p.Acquire() {
			break
		}
		// The list may have changed while waiting.
		if Skip(ss.dst, ss.macs[i], ss.p.Excluded) != "" {
			continue
		}
		seg := BuildSYNTS(ss.src, ss.dst, ss.sport, p.port, p.seq, uint32(time.Now().UnixMilli()), buf[:])
		if err := ss.sock.WritePacket(Frame(ss.p.SrcMAC, ss.macs[i], ss.src, ss.dst, seg)); err != nil {
			continue
		}
		sent = append(sent, p)
		if !ss.await(p, stop) {
			break
		}
	}
	return sent
}

// await waits until p is answered or wait has passed, then lets the RST
// that ends an answered probe reach the target before the ports are used
// again. It reports false when stop closed.
func (ss *session) await(p *probe, stop <-chan struct{}) bool {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	for {
		ss.mu.Lock()
		replied, synack := p.replied, p.synack
		ss.mu.Unlock()
		if replied {
			if synack {
				time.Sleep(20 * time.Millisecond)
			}
			return true
		}
		select {
		case <-ss.answer:
		case <-deadline.C:
			return true
		case <-stop:
			return false
		}
	}
}

func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// Check asks each MAC in macs, all of which answered ARP for dst on the
// link of the Prober, for a SYN-ACK on an open port and judges from their
// TCP timestamps whether they are one machine (Judge). knownPorts are tried
// before Ports. Nothing is sent to a MAC Skip rules out; such a MAC counts
// as not measured, so the verdict cannot be Same, and with fewer than two
// MACs left nothing is sent at all.
func (pr *Prober) Check(dst net.IP, macs []net.HardwareAddr, knownPorts []int, stop <-chan struct{}) Result {
	res := Result{Verdict: Unknown}
	names := make([]string, len(macs))
	for i, m := range macs {
		names[i] = strings.ToLower(m.String())
	}
	if pr.Open == nil || pr.SrcIP.To4() == nil || len(pr.SrcMAC) != 6 || dst.To4() == nil {
		res.Note = "no IPv4 address of ours on this link"
		return res
	}
	all, why := Sendable(dst, macs, pr.Excluded)
	var skipped []string
	for i, m := range macs {
		if !slices.Contains(all, i) {
			skipped = append(skipped, names[i]+" "+Skip(dst, m, pr.Excluded))
		}
	}
	if why != "" {
		res.Note = why
		if len(skipped) > 0 {
			res.Note += " (" + strings.Join(skipped, ", ") + ")"
		}
		return res
	}

	sock, err := pr.Open(dst)
	if err != nil {
		res.Note = err.Error()
		return res
	}
	defer sock.Close()
	ss := &session{
		p: pr, sock: sock, src: pr.SrcIP.To4(), dst: dst.To4(), macs: macs,
		probes: make(map[uint32]*probe),
		answer: make(chan struct{}, 1),
	}
	for ss.sport == 0 || ss.sport == pr.AvoidPort {
		ss.sport = uint16(49152 + rand.IntN(16384))
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !closed(done) {
			data, err := sock.ReadPacket()
			if err != nil || data == nil {
				continue
			}
			ss.take(data, time.Now())
		}
	}()
	defer func() {
		close(done)
		wg.Wait()
	}()

	var first []*probe
	answered := func(probes []*probe) []int {
		ss.mu.Lock()
		defer ss.mu.Unlock()
		var out []int
		for _, p := range probes {
			if p.synack {
				out = append(out, p.mac)
			}
		}
		return out
	}
	var start time.Time
	for _, port := range Candidates(knownPorts) {
		if closed(stop) {
			res.Note = "stopped"
			return res
		}
		sent := time.Now()
		probes := ss.round(port, all, stop)
		if n := len(answered(probes)); n >= 2 || (n == 1 && res.Port == 0) {
			res.Port, first, start = port, probes, sent
		}
		if len(answered(first)) >= 2 {
			break
		}
	}
	if res.Port == 0 {
		res.Note = fmt.Sprintf("no SYN-ACK on any of ports %v", Candidates(knownPorts))
		return res
	}
	which := answered(first)
	if len(which) < 2 {
		res.Note = fmt.Sprintf("tcp/%d: only %s answered with a SYN-ACK", res.Port, names[which[0]])
		return res
	}
	if w := gap - time.Since(start); w > 0 {
		select {
		case <-time.After(w):
		case <-stop:
			res.Note = "stopped"
			return res
		}
	}
	second := ss.round(res.Port, which, stop)

	res.Samples = make(map[string][]Sample)
	noTS := 0
	var via []string
	ss.mu.Lock()
	for _, p := range append(first, second...) {
		if !p.synack {
			continue
		}
		if !p.hasTS {
			noTS++
			continue
		}
		name := names[p.mac]
		res.Samples[name] = append(res.Samples[name], p.sample)
		if from := strings.ToLower(p.from.String()); from != name {
			if v := name + " answered from " + from; !slices.Contains(via, v) {
				via = append(via, v)
			}
		}
	}
	ss.mu.Unlock()
	if noTS > 0 && len(res.Samples) < 2 {
		res.Note = fmt.Sprintf("tcp/%d: SYN-ACKs carry no TCP timestamp", res.Port)
		return res
	}
	var note string
	res.Verdict, note = Judge(names, res.Samples)
	res.Note = fmt.Sprintf("tcp/%d: %s", res.Port, note)
	if len(via) > 0 {
		res.Note += " (" + strings.Join(via, ", ") + ")"
	}
	if len(skipped) > 0 {
		res.Note += " (not probed: " + strings.Join(skipped, ", ") + ")"
	}
	return res
}
