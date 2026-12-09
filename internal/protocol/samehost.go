package protocol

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

	"net-finder/internal/netutil"
)

// Same-host check: when several MACs answer ARP for one IPv4 address, tell
// whether they are NICs of one machine (a bond, two NICs on one LAN) or
// different machines (a genuine collision) by asking each MAC directly.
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

// Verdicts of the same-host check.
const (
	SameHostSame      = "same"
	SameHostDifferent = "different"
	SameHostUnknown   = "unknown"
)

// SameHostPorts are the ports tried, in order, after the known open ports.
var SameHostPorts = []int{22, 80, 443, 445, 3389, 135, 139, 8080}

const (
	// sameHostGap is the time between the two probes of each MAC; the tick
	// rate of its clock is measured over it.
	sameHostGap = 200 * time.Millisecond
	// sameHostTolerance is how far apart in time two TSvals may be, once moved
	// to a common moment, and still be read as one clock. It covers the delay
	// between a SYN-ACK leaving the target and being read here.
	sameHostTolerance = 200 * time.Millisecond
	// sameHostWait is how long a round waits for its answers.
	sameHostWait = time.Second
	// maxTSHz is the fastest timestamp clock believed. Common stacks tick at
	// 1000 Hz or slower; a per-connection offset shows as an absurd rate.
	maxTSHz = 10000.0
)

// TSSample is one SYN-ACK's TCP timestamp and when it was read.
type TSSample struct {
	TSval uint32
	At    time.Time
}

// SameHostResult is the outcome of CheckSameHost.
type SameHostResult struct {
	Verdict string // SameHostSame, SameHostDifferent or SameHostUnknown
	Port    int    // the TCP port probed, 0 when none answered
	Note    string // what the verdict rests on, one line
	// Samples holds the timestamps each MAC (lower case) answered with.
	Samples map[string][]TSSample
}

// JudgeSameHost decides from the timestamps each MAC answered with whether
// the MACs in macs are one machine. Every MAC that answered at least twice
// with a sane clock is compared with every other: two that do not fit one
// clock make the verdict "different"; all of macs fitting one clock make it
// "same"; anything less is "unknown". note says what it rests on.
func JudgeSameHost(macs []string, samples map[string][]TSSample) (verdict, note string) {
	type clock struct {
		mac     string
		hz      float64
		span    time.Duration
		samples []TSSample
	}
	var clocks []clock
	var parts []string
	unmeasured := 0
	for _, m := range macs {
		ss := slices.Clone(samples[m])
		slices.SortFunc(ss, func(a, b TSSample) int { return a.At.Compare(b.At) })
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
		return SameHostUnknown, "fewer than two MACs gave a timestamp clock: " + detail
	}

	worst := 0.0 // largest offset between two clocks, in seconds
	for i := 0; i < len(clocks); i++ {
		for j := i + 1; j < len(clocks); j++ {
			a, b := clocks[i], clocks[j]
			hi, lo := max(a.hz, b.hz), min(a.hz, b.hz)
			// A tick lost at either end of each span, and some read delay.
			slack := 0.2*hi + 1/a.span.Seconds() + 1/b.span.Seconds()
			if hi-lo > slack {
				return SameHostDifferent, fmt.Sprintf("clock rates differ (%s %.0f Hz, %s %.0f Hz): %s", a.mac, a.hz, b.mac, b.hz, detail)
			}
			hz := (a.hz + b.hz) / 2
			limit := hz*sameHostTolerance.Seconds() + 2
			for _, sa := range a.samples {
				for _, sb := range b.samples {
					off := float64(int32(sb.TSval-sa.TSval)) - hz*sb.At.Sub(sa.At).Seconds()
					if math.Abs(off) > limit {
						return SameHostDifferent, fmt.Sprintf("clocks %.0f ms apart (%s, %s): %s", math.Abs(off)/hz*1000, a.mac, b.mac, detail)
					}
					worst = max(worst, math.Abs(off)/hz)
				}
			}
		}
	}
	if unmeasured > 0 {
		return SameHostUnknown, "the MACs that answered share one clock, the others could not be measured: " + detail
	}
	return SameHostSame, fmt.Sprintf("one clock, within %.0f ms: %s", worst*1000, detail)
}

// sameHostCandidates returns the ports to try: the known open ones first,
// then SameHostPorts, without repeats.
func sameHostCandidates(known []int) []int {
	var out []int
	for _, p := range append(slices.Clone(known), SameHostPorts...) {
		if p > 0 && p < 65536 && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// tcpReply is a TCP segment read off the wire.
type tcpReply struct {
	srcMAC  net.HardwareAddr
	src     net.IP
	srcPort uint16
	dstPort uint16
	ack     uint32
	flags   byte
	tsval   uint32
	hasTS   bool
}

// parseTCPReply reads an Ethernet frame holding an IPv4 TCP segment,
// including the TSval of a timestamp option when it carries one.
func parseTCPReply(data []byte) (tcpReply, bool) {
	var r tcpReply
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
	r.srcMAC = net.HardwareAddr(slices.Clone(data[6:12]))
	r.src = net.IPv4(data[26], data[27], data[28], data[29]).To4()
	r.srcPort = binary.BigEndian.Uint16(tcp[0:])
	r.dstPort = binary.BigEndian.Uint16(tcp[2:])
	r.ack = binary.BigEndian.Uint32(tcp[8:])
	r.flags = tcp[13]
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
				r.tsval = binary.BigEndian.Uint32(opts[i+2:])
				r.hasTS = true
			}
			i += int(opts[i+1])
		}
	}
	return r, true
}

// buildSYNTS writes a TCP SYN with the options a Linux client sends (MSS,
// SACK permitted, timestamps, window scale) into buf. A SYN-ACK carries a
// timestamp only when the SYN offered one. buf must hold 40 bytes.
func buildSYNTS(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, tsval uint32, buf []byte) []byte {
	b := buf[:40]
	synHeader(srcPort, dstPort, seq, b)
	b[12] = 10 << 4 // data offset: 10 32-bit words
	binary.BigEndian.PutUint16(b[14:], 64240)
	opts := b[20:40]
	copy(opts, []byte{2, 4, 0x05, 0xb4, 4, 2, 8, 10})
	binary.BigEndian.PutUint32(opts[8:], tsval)
	binary.BigEndian.PutUint32(opts[12:], 0)
	copy(opts[16:], []byte{1, 3, 3, 7})
	binary.BigEndian.PutUint16(b[16:], tcpChecksum(srcIP.To4(), dstIP.To4(), b))
	return b
}

// buildRST writes a 20-byte TCP RST into buf. buf must hold 20 bytes.
func buildRST(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32, buf []byte) []byte {
	b := synHeader(srcPort, dstPort, seq, buf)
	b[13] = 0x04 // RST
	binary.BigEndian.PutUint16(b[14:], 0)
	binary.BigEndian.PutUint16(b[16:], tcpChecksum(srcIP.To4(), dstIP.To4(), b))
	return b
}

// ipv4Frame wraps a TCP segment in an IPv4 header and an Ethernet header
// addressed to dstMAC.
func ipv4Frame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, tcp []byte) []byte {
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

// bpfTCPFrom matches IPv4 TCP segments sent from ip.
func bpfTCPFrom(ip net.IP) []bpf.RawInstruction {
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

// sameHostProbe is one SYN in flight.
type sameHostProbe struct {
	mac     int // index into the MAC list
	port    uint16
	seq     uint32
	replied bool
	synack  bool
	from    net.HardwareAddr
	sample  TSSample
	hasTS   bool
}

// sameHostSocket is the socket a check sends its frames on and reads the
// replies from.
type sameHostSocket interface {
	ReadPacket() ([]byte, error)
	WritePacket([]byte) error
	Close()
}

// openSameHostSocket opens an AF_PACKET socket on the interface that reads
// only TCP segments from dst. Tests replace it.
var openSameHostSocket = func(ifname string, dst net.IP) (sameHostSocket, error) {
	sock, err := netutil.NewRawSocket(ifname)
	if err != nil {
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	if err := sock.SetBPFFilter(bpfTCPFrom(dst)); err != nil {
		sock.Close()
		return nil, fmt.Errorf("packet filter: %w", err)
	}
	return sock, nil
}

// SameHostSkip says why no probe may be sent to mac for ip, or returns ""
// when one may: mac is not a unicast address (the group bit is set, or it is
// all zeros), or the address or the MAC is on the scan exclusion list.
func SameHostSkip(ip net.IP, mac net.HardwareAddr) string {
	if len(mac) != 6 || mac[0]&1 != 0 || slices.Equal(mac, net.HardwareAddr{0, 0, 0, 0, 0, 0}) {
		return "not a unicast MAC"
	}
	if netutil.ExcludedHost(ip.String(), mac.String()) {
		return "on the scan exclusion list"
	}
	return ""
}

// SameHostSendable returns the indexes of the MACs in macs a probe may be
// sent to (SameHostSkip), and why the check cannot be made when fewer than
// two are left, or "".
func SameHostSendable(ip net.IP, macs []net.HardwareAddr) (send []int, why string) {
	excluded, notUnicast := false, false
	for i, m := range macs {
		switch SameHostSkip(ip, m) {
		case "":
			send = append(send, i)
		case "on the scan exclusion list":
			excluded = true
		default:
			notUnicast = true
		}
	}
	switch {
	case len(send) >= 2:
		return send, ""
	case excluded:
		return send, "on the scan exclusion list"
	case notUnicast:
		return send, "fewer than two unicast MACs"
	default:
		return send, "fewer than two MACs"
	}
}

// sameHostSession sends the probes of one check and matches the replies.
type sameHostSession struct {
	sock   sameHostSocket
	srcMAC net.HardwareAddr
	src    net.IP
	dst    net.IP
	sport  uint16 // our source port, one for the whole check
	macs   []net.HardwareAddr

	mu     sync.Mutex
	probes map[uint32]*sameHostProbe // by the acknowledgement a reply carries
	answer chan struct{}
}

// take matches a frame to the probe it answers. A SYN-ACK is answered with a
// RST to the MAC the probe went to.
func (ss *sameHostSession) take(data []byte, at time.Time) {
	r, ok := parseTCPReply(data)
	if !ok || !r.src.Equal(ss.dst) || r.dstPort != ss.sport {
		return
	}
	ss.mu.Lock()
	p := ss.probes[r.ack]
	if p == nil || p.replied || r.srcPort != p.port {
		ss.mu.Unlock()
		return
	}
	p.replied = true
	p.from = r.srcMAC
	if r.flags&0x12 == 0x12 {
		p.synack = true
		p.hasTS = r.hasTS
		p.sample = TSSample{TSval: r.tsval, At: at}
	}
	mac, synack := ss.macs[p.mac], p.synack
	ss.mu.Unlock()
	if synack {
		var buf [20]byte
		_ = ss.sock.WritePacket(ipv4Frame(ss.srcMAC, mac, ss.src, ss.dst, buildRST(ss.src, ss.dst, ss.sport, p.port, r.ack, buf[:])))
	}
	select {
	case ss.answer <- struct{}{}:
	default:
	}
}

// round sends one SYN to port through each MAC in which, one after another:
// each waits for its answer, or sameHostWait, before the next goes out. A
// MAC that SameHostSkip rules out by now (the exclusion list changed) is
// sent nothing. It returns the probes sent.
func (ss *sameHostSession) round(port int, which []int, stop <-chan struct{}) []*sameHostProbe {
	var sent []*sameHostProbe
	var buf [40]byte
	for _, i := range which {
		if closed(stop) {
			break
		}
		if SameHostSkip(ss.dst, ss.macs[i]) != "" {
			continue
		}
		p := &sameHostProbe{mac: i, port: uint16(port)}
		ss.mu.Lock()
		for p.seq == 0 || ss.probes[p.seq+1] != nil {
			p.seq = rand.Uint32()
		}
		ss.probes[p.seq+1] = p
		ss.mu.Unlock()
		netutil.SYNScanAcquire()
		seg := buildSYNTS(ss.src, ss.dst, ss.sport, p.port, p.seq, uint32(time.Now().UnixMilli()), buf[:])
		if err := ss.sock.WritePacket(ipv4Frame(ss.srcMAC, ss.macs[i], ss.src, ss.dst, seg)); err != nil {
			continue
		}
		sent = append(sent, p)
		if !ss.await(p, stop) {
			break
		}
	}
	return sent
}

// await waits until p is answered or sameHostWait has passed, then lets the
// RST that ends an answered probe reach the target before the ports are used
// again. It reports false when stop closed.
func (ss *sameHostSession) await(p *sameHostProbe, stop <-chan struct{}) bool {
	deadline := time.NewTimer(sameHostWait)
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

// CheckSameHost asks each MAC in macs, all of which answered ARP for dst on
// the link of iface, for a SYN-ACK on an open port and judges from their TCP
// timestamps whether they are one machine (JudgeSameHost). knownPorts are
// tried before SameHostPorts. srcIP and srcMAC are the interface's own.
// Nothing is sent to a MAC SameHostSkip rules out; such a MAC counts as not
// measured, so the verdict cannot be "same", and with fewer than two MACs
// left nothing is sent at all.
func CheckSameHost(iface *net.Interface, srcIP net.IP, srcMAC net.HardwareAddr, dst net.IP, macs []net.HardwareAddr, knownPorts []int, stop <-chan struct{}) SameHostResult {
	res := SameHostResult{Verdict: SameHostUnknown}
	names := make([]string, len(macs))
	for i, m := range macs {
		names[i] = strings.ToLower(m.String())
	}
	if iface == nil || srcIP.To4() == nil || len(srcMAC) != 6 || dst.To4() == nil {
		res.Note = "no IPv4 address of ours on this link"
		return res
	}
	all, why := SameHostSendable(dst, macs)
	var skipped []string
	for i, m := range macs {
		if !slices.Contains(all, i) {
			skipped = append(skipped, names[i]+" "+SameHostSkip(dst, m))
		}
	}
	if why != "" {
		res.Note = why
		if len(skipped) > 0 {
			res.Note += " (" + strings.Join(skipped, ", ") + ")"
		}
		return res
	}

	sock, err := openSameHostSocket(iface.Name, dst)
	if err != nil {
		res.Note = err.Error()
		return res
	}
	defer sock.Close()
	ss := &sameHostSession{
		sock: sock, srcMAC: srcMAC, src: srcIP.To4(), dst: dst.To4(), macs: macs,
		probes: make(map[uint32]*sameHostProbe),
		answer: make(chan struct{}, 1),
	}
	for ss.sport == 0 || ss.sport == SYNScanSrcPort() {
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

	var first []*sameHostProbe
	answered := func(probes []*sameHostProbe) []int {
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
	for _, port := range sameHostCandidates(knownPorts) {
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
		res.Note = fmt.Sprintf("no SYN-ACK on any of ports %v", sameHostCandidates(knownPorts))
		return res
	}
	which := answered(first)
	if len(which) < 2 {
		res.Note = fmt.Sprintf("tcp/%d: only %s answered with a SYN-ACK", res.Port, names[which[0]])
		return res
	}
	if wait := sameHostGap - time.Since(start); wait > 0 {
		select {
		case <-time.After(wait):
		case <-stop:
			res.Note = "stopped"
			return res
		}
	}
	second := ss.round(res.Port, which, stop)

	res.Samples = make(map[string][]TSSample)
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
	res.Verdict, note = JudgeSameHost(names, res.Samples)
	res.Note = fmt.Sprintf("tcp/%d: %s", res.Port, note)
	if len(via) > 0 {
		res.Note += " (" + strings.Join(via, ", ") + ")"
	}
	if len(skipped) > 0 {
		res.Note += " (not probed: " + strings.Join(skipped, ", ") + ")"
	}
	return res
}
