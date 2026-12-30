package protocol

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"net-finder/internal/logx"
	"net-finder/internal/netutil"
)

// SYN scanning: send a TCP SYN to every (host, port) and collect the SYN-ACK
// responses asynchronously, never blocking per port on a connect timeout. This
// is dramatically faster than connect() scanning for a full 1-65535 sweep across
// many hosts - send rate is the only limit, not per-port round-trips.
//
// Sends go out a SOCK_RAW socket (AF_INET or AF_INET6) so the kernel handles
// routing and L2 framing (no destination-MAC bookkeeping). Responses are captured
// on an AF_PACKET socket with a BPF filter matching only TCP segments addressed to
// our scan source port. The kernel replies to each SYN-ACK with a RST, since no
// connection of its own matches it - harmless here (we already recorded the open
// port, and the RST politely tears down the half-open connection on the target).
const (
	defaultSYNScanSrcPort uint16 = 61234      // source port used until one is picked
	synSeq                uint32 = 0x5C0FFEE5 // fixed initial sequence number
)

// synScanSrcPort is the source port scan SYNs go out from. The conntrack
// exemption installed for the scan is keyed on this port alone, so it is picked
// at startup (netutil.PickScanSrcPort) rather than fixed, to keep it off a port
// something else on the host is using.
var synScanSrcPort = defaultSYNScanSrcPort

// SetSYNScanSrcPort sets the port scan SYNs go out from. Call it before any scan
// starts; it is read without locking from then on.
func SetSYNScanSrcPort(port uint16) {
	synScanSrcPort = port
}

// SYNScanSrcPort is the port scan SYNs go out from, exported so the conntrack
// exemption can be scoped to exactly the traffic this scan produces.
func SYNScanSrcPort() uint16 {
	return synScanSrcPort
}

// synHostState collects the open ports discovered for a single host.
type synHostState struct {
	mu   sync.Mutex
	open map[int]bool
}

func (s *synHostState) add(port int) {
	s.mu.Lock()
	s.open[port] = true
	s.mu.Unlock()
}

// SYNScanError is the error a SYN scan returns when it could not send to
// some or all of its targets: a raw socket could not be opened or bound
// (no CAP_NET_RAW, the source address gone). Hosts are those targets, keyed
// as in the result; the result holds what the scan found on the others.
type SYNScanError struct {
	Hosts []string
	Err   error
}

func (e *SYNScanError) Error() string {
	return fmt.Sprintf("SYN scan of %d hosts: %v", len(e.Hosts), e.Err)
}

func (e *SYNScanError) Unwrap() error { return e.Err }

// openRawSendFn opens the socket SYNs go out of; tests replace it so they
// need no raw socket.
var openRawSendFn = openRawSend

// openRawSend opens a raw TCP socket of family bound to src, so the kernel
// builds the IP header with src as its source and routes the segment.
//
// Without IP_RECVERR the kernel reports an IPv4 segment as sent though the
// interface's queue was full and it was dropped; with it the send fails with
// ENOBUFS, as it does for IPv6 anyway.
func openRawSend(family int, src syscall.Sockaddr) (int, error) {
	fd, err := syscall.Socket(family, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return -1, err
	}
	if err := syscall.Bind(fd, src); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	if family == syscall.AF_INET {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_RECVERR, 1); err != nil {
			syscall.Close(fd)
			return -1, err
		}
	}
	return fd, nil
}

// SYNScanIPv4 SYN-scans the given IPv4 hosts across the given ports and returns
// the open TCP ports per host (keyed by IP string). srcIP must be the scanning
// interface's own IPv4 address. It honours stopCh for cancellation. When the
// scan cannot run it returns a *SYNScanError naming every IPv4 host, so the
// caller can tell that from hosts with no open port.
func SYNScanIPv4(iface *net.Interface, srcIP net.IP, hosts []net.IP, ports []int, timeout time.Duration, stopCh <-chan struct{}) (map[string][]int, error) {
	result := make(map[string][]int)
	if srcIP == nil || srcIP.To4() == nil || len(hosts) == 0 || len(ports) == 0 {
		return result, nil
	}
	states := make(map[string]*synHostState, len(hosts))
	var v4hosts []net.IP
	var keys []string
	for _, ip := range hosts {
		if ip4 := ip.To4(); ip4 != nil {
			states[ip.String()] = &synHostState{open: make(map[int]bool)}
			v4hosts = append(v4hosts, ip4)
			keys = append(keys, ip.String())
		}
	}
	if len(v4hosts) == 0 {
		return result, nil
	}
	fail := func(what string, err error) (map[string][]int, error) {
		return result, &SYNScanError{Hosts: keys, Err: fmt.Errorf("%s: %w", what, err)}
	}

	defer netutil.HoldNeighbors(v4hosts...)()

	// Receive socket: capture TCP responses addressed to our scan source port.
	recv, err := netutil.NewRawSocket(iface.Name)
	if err != nil {
		return fail("receive socket on "+iface.Name, err)
	}
	defer recv.Close()
	if err := recv.SetBPFFilter(netutil.BPFFilterTCPToPort(synScanSrcPort)); err != nil {
		return fail("receive filter on "+iface.Name, err)
	}

	// Send socket: raw IPv4 TCP bound to srcIP, as the IPv6 ones are. The
	// checksum below is computed over srcIP; left unbound, the kernel picks
	// the source by route, and where that is another address (a secondary
	// IP's subnet, policy routing) every SYN carries a bad checksum, is
	// dropped, and the host shows no open port.
	src4 := srcIP.To4()
	var bind syscall.SockaddrInet4
	copy(bind.Addr[:], src4)
	sendFD, err := openRawSendFn(syscall.AF_INET, &bind)
	if err != nil {
		return fail("send socket from "+srcIP.String(), err)
	}
	defer syscall.Close(sendFD)

	// Reader: mark open ports until done is closed.
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			data, err := recv.ReadPacket()
			if err != nil || data == nil {
				continue
			}
			ip, port, synack := parseSYNACK(data)
			if !synack {
				continue
			}
			if st, ok := states[ip]; ok {
				st.add(port)
			}
		}
	}()

	// Give the reader a moment to attach before flooding.
	time.Sleep(50 * time.Millisecond)

	sendSYNv4(sendFD, src4, v4hosts, ports, stopCh)

	// Wait for the last responses to arrive, then stop the reader.
	time.Sleep(timeout)
	close(done)
	wg.Wait()

	collectOpen(states, result)
	return result, nil
}

// sendtoFn sends one SYN; tests replace it so they send nothing.
var sendtoFn = syscall.Sendto

// synSendTally counts the SYNs of a send pass and those the kernel refused
// (a firewall rule, no route, a full send buffer).
type synSendTally struct {
	sent, failed int
	first        error
	waited       time.Duration // spent waiting while no SYN went out
	flags        int           // of sendto, for the next SYN
}

// A SYN the kernel has no buffer for is sent again, synResends times at
// most, each time after a wait for the SYNs before it to go out. One pass
// waits maxSynResendWait in all while none goes out; past that a refused SYN
// is only counted, so an interface that sends nothing does not hold up the
// scan.
const (
	synResends       = 5
	synResendWait    = time.Millisecond
	synStallWait     = 8 * time.Millisecond
	maxSynResendWait = 30 * time.Second
)

// The kernel holds up to net.ipv4.neigh.<dev>.unres_qlen_bytes (212992) for
// a host that does not answer ARP and counts it against the send buffer, so
// the SYNs to a few such hosts take all of the default one and those to every
// other host are refused. The buffer then grows by synBufferStep at a time.
// It is not made large from the start: what it allows beyond the SYNs held
// lies in the interface's queue, and on a link slower than the scan a queue
// that is let grow drops SYNs without a word.
const (
	synBufferStep = 212992 // net.core.wmem_default
	maxSynBuffer  = 256 << 20
)

// Replaced in tests: the wait before a SYN is sent again, how many bytes a
// socket has sent that have not left the machine, and the growth of its send
// buffer.
var (
	synSleep    = time.Sleep
	synQueuedFn = func(fd int) (int, error) { return unix.IoctlGetInt(fd, unix.SIOCOUTQ) }
	synGrowFn   = growSendBuffer
)

// growSendBuffer adds synBufferStep to the send buffer of fd. Without
// CAP_NET_ADMIN it grows no further than net.core.wmem_max.
func growSendBuffer(fd int) {
	size, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF)
	if err != nil || size >= maxSynBuffer {
		return
	}
	// The kernel doubles the size it is given, and reports it doubled.
	_ = netutil.SetSendBuffer(fd, (size+synBufferStep)/2)
}

// send sends one SYN and counts it.
func (t *synSendTally) send(fd int, seg []byte, to syscall.Sockaddr) {
	err := sendtoFn(fd, seg, t.flags, to)
	for n := 0; n < synResends && err == syscall.ENOBUFS; n++ {
		idle := synResendWait << n
		if t.waited+idle > maxSynResendWait {
			break
		}
		t.waitBuffer(fd, idle)
		err = sendtoFn(fd, seg, t.flags, to)
	}
	t.note(err)
}

// waitBuffer waits until a good part of what fd has sent is gone. When that
// stops going out before, the rest is held for hosts that do not answer, and
// the send buffer grows. With nothing of its own in the way it waits idle.
func (t *synSendTally) waitBuffer(fd int, idle time.Duration) {
	first, err := synQueuedFn(fd)
	if err != nil || first == 0 {
		synSleep(idle)
		t.waited += idle
		return
	}
	last := first
	for wait := synResendWait; t.waited+wait <= maxSynResendWait; {
		synSleep(wait)
		queued, err := synQueuedFn(fd)
		if err != nil || queued == 0 || first-queued >= synBufferStep/2 {
			return
		}
		if queued < last {
			last, wait = queued, synResendWait
			continue
		}
		t.waited += wait
		if wait >= synStallWait {
			synGrowFn(fd)
			return
		}
		wait *= 2
	}
}

func (t *synSendTally) note(err error) {
	t.sent++
	if err != nil {
		if t.failed == 0 {
			t.first = err
		}
		t.failed++
	}
}

// warn logs one line when any SYN of the pass failed to go out.
func (t *synSendTally) warn(family string) {
	if t.failed > 0 {
		logx.Warnf("SYN scan (%s): %d of %d SYNs failed to send, first error: %v", family, t.failed, t.sent, t.first)
	}
}

// sendSYNv4 is the single send pass of an IPv4 scan: one SYN per (host,
// port) out of fd, globally rate-limited.
func sendSYNv4(fd int, src4 net.IP, hosts []net.IP, ports []int, stopCh <-chan struct{}) {
	var tcp [20]byte
	addrs := make([]syscall.SockaddrInet4, len(hosts))
	for i, ip4 := range hosts {
		copy(addrs[i].Addr[:], ip4.To4())
	}
	var tally synSendTally
	arp := synARP{hosts: hosts, dev: netutil.ScanInterface()}
	send := func(i, port int) {
		if netutil.SourceGone(src4) {
			return
		}
		tally.flags = 0
		if arp.confirmed(i) {
			tally.flags = syscall.MSG_CONFIRM
		}
		seg := buildSYN(src4, hosts[i], synScanSrcPort, uint16(port), synSeq, tcp[:])
		tally.send(fd, seg, &addrs[i])
	}
	hops := func() []string { return nextHopsFn(hosts, src4, 0) }
	send = arp.askFirst(ports, stopCh, send)
	sendSYNRounds(hosts, ports, stopCh, resolveFirst(syscall.AF_INET, hosts, hops, ports, stopCh, send))
	tally.warn("IPv4")
}

// synARP keeps the ARP requests the kernel sends for the hosts of an IPv4 SYN
// scan within -arp-rate. The SYNs go to a hundred hosts at once, and the
// kernel used to ask for all of them within milliseconds, and again whenever
// their entries lapsed. It is given the MACs the scan has heard, and told with
// the SYNs (MSG_CONFIRM) of those that are still heard: the re-check asks every
// host over ARP all through the scan, and one that no longer answers, or
// answers at another MAC, is left to the kernel again.
type synARP struct {
	hosts []net.IP
	dev   string
	at    time.Time
	state []netutil.LinkNeighbor
}

// synARPEvery is how often the neighbour table is gone through for the hosts.
const synARPEvery = 2 * time.Second

// Replaced in tests.
var fillNeighbors = netutil.FillNeighbors

// confirmed reports whether the kernel need not check its entry for host i.
func (a *synARP) confirmed(i int) bool {
	if a.dev == "" {
		return false
	}
	if now := time.Now(); a.state == nil || now.Sub(a.at) >= synARPEvery {
		a.at, a.state = now, fillNeighbors(a.hosts, a.dev)
	}
	return a.state[i].Confirmed
}

// askFirst sends the first SYN to each host the kernel has to ask for, a
// token of the ARP limit each, and returns the send that leaves those SYNs
// out.
func (a *synARP) askFirst(ports []int, stopCh <-chan struct{}, send func(host, port int)) func(host, port int) {
	if a.dev == "" {
		return send
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	sent := make(map[int]bool)
	for i, n := range fillNeighbors(a.hosts, a.dev) {
		if !n.Asks || n.Confirmed || netutil.Excluded(a.hosts[i]) {
			continue
		}
		if arpAcquire(ctx) != nil {
			break
		}
		netutil.SYNScanAcquire()
		send(i, ports[0])
		sent[i] = true
	}
	return func(i, port int) {
		if port == ports[0] && sent[i] {
			return
		}
		send(i, port)
	}
}

// synHeldMin is how many SYNs the kernel holds at least for a next hop it is
// still resolving (unres_qlen_bytes, 212992, at up to 1KiB of buffer each).
const synHeldMin = 200

// How long the SYNs to a next hop wait for it to be resolved. The kernel
// gives up on one after 3 seconds; one that hosts share is waited for that
// long, since without it none of them is reached. A single host that does
// not answer is not to hold the others up.
var (
	sharedHopWait = 3 * time.Second
	singleHopWait = 200 * time.Millisecond
	hopPoll       = 2 * time.Millisecond
)

// Replaced in tests.
var (
	nextHopsFn   = netutil.NextHops
	unresolvedFn = netutil.UnresolvedNeighbors
)

// resolveFirst gets the kernel to resolve the next hops that are to take
// more SYNs than it holds for one it is still resolving: it drops the ones
// past that without an error, and the first SYNs of a scan go out far faster
// than a next hop answers. It sends one SYN by each such next hop, waits for
// them to be resolved, and returns the send that leaves those SYNs out.
func resolveFirst(family byte, hosts []net.IP, nextHops func() []string, ports []int, stopCh <-chan struct{}, send func(host, port int)) func(host, port int) {
	if len(hosts)*len(ports) <= synHeldMin {
		return send
	}
	via := nextHops()
	users := make(map[string]int)
	for _, hop := range via {
		users[hop]++
	}
	sent := make(map[int]bool)
	shared := make(map[string]bool) // next hop: do several hosts use it
	for i, hop := range via {
		if _, ok := shared[hop]; ok || users[hop]*len(ports) <= synHeldMin || netutil.Excluded(hosts[i]) {
			continue
		}
		select {
		case <-stopCh:
			return send
		default:
		}
		netutil.SYNScanAcquire()
		if !netutil.WaitSends(stopCh) {
			return send
		}
		send(i, ports[0])
		sent[i] = true
		shared[hop] = users[hop] > 1
	}
	for begin := time.Now(); len(shared) > 0; {
		waiting := false
		unresolved := unresolvedFn(family)
		for hop, many := range shared {
			took := time.Since(begin)
			if unresolved[hop] && (took < singleHopWait || many && took < sharedHopWait) {
				waiting = true
			}
		}
		if !waiting {
			break
		}
		select {
		case <-stopCh:
			return send
		case <-time.After(hopPoll):
		}
	}
	return func(i, port int) {
		if port == ports[0] && sent[i] {
			return
		}
		send(i, port)
	}
}

// sendSYNRounds calls send once per (host, port), each call waiting on the
// global SYN-scan limiter. The hosts take turns, one port each (every host
// gets ports[0], then every host gets ports[1], ...), so each target sees the
// send rate split across the batch rather than all of it for the seconds its
// 65535 ports take. A host put on the exclusion list during the scan gets no
// more of them. It returns early when stopCh closes.
func sendSYNRounds(hosts []net.IP, ports []int, stopCh <-chan struct{}, send func(host, port int)) {
	dropped := make([]bool, len(hosts))
	left := len(hosts)
	for _, port := range ports {
		if left == 0 {
			return
		}
		for i, ip := range hosts {
			if dropped[i] {
				continue
			}
			select {
			case <-stopCh:
				return
			default:
			}
			if netutil.Excluded(ip) {
				dropped[i] = true
				left--
				continue
			}
			netutil.SYNScanAcquire()
			if !netutil.WaitSends(stopCh) {
				return
			}
			send(i, port)
		}
	}
}

// collectOpen moves the per-host open-port sets into the returned map, dropping
// hosts that answered on nothing.
func collectOpen(states map[string]*synHostState, result map[string][]int) {
	for ipStr, st := range states {
		st.mu.Lock()
		if len(st.open) > 0 {
			ports := make([]int, 0, len(st.open))
			for p := range st.open {
				ports = append(ports, p)
			}
			sort.Ints(ports)
			result[ipStr] = ports
		}
		st.mu.Unlock()
	}
}

// v6SendGroup is a set of targets that share one source address. A link-local
// destination has to be answered from our link-local address on this interface
// (with its zone id); anything else goes out the global address.
type v6SendGroup struct {
	src   net.IP
	zone  uint32
	hosts [][16]byte
}

// SYNScanIPv6 SYN-scans the given IPv6 hosts across the given ports and returns
// the open TCP ports per host (keyed by IP string). srcGlobal and srcLinkLocal are
// the scanning interface's own addresses; either may be nil, in which case
// destinations of that scope are skipped. It honours stopCh for cancellation.
// When the scan cannot send to some or all of the hosts it returns a
// *SYNScanError naming them, with what it found on the others.
func SYNScanIPv6(iface *net.Interface, srcGlobal, srcLinkLocal net.IP, hosts []net.IP, ports []int, timeout time.Duration, stopCh <-chan struct{}) (map[string][]int, error) {
	result := make(map[string][]int)
	if iface == nil || len(hosts) == 0 || len(ports) == 0 {
		return result, nil
	}

	linkLocal := &v6SendGroup{src: srcLinkLocal, zone: uint32(iface.Index)}
	global := &v6SendGroup{src: srcGlobal}
	states := make(map[string]*synHostState, len(hosts))
	var keys []string
	for _, ip := range hosts {
		ip16 := ip.To16()
		if ip16 == nil || ip.To4() != nil {
			continue
		}
		g := global
		if ip.IsLinkLocalUnicast() {
			g = linkLocal
		}
		if g.src == nil {
			continue
		}
		var addr [16]byte
		copy(addr[:], ip16)
		g.hosts = append(g.hosts, addr)
		states[ip.String()] = &synHostState{open: make(map[int]bool)}
		keys = append(keys, ip.String())
	}
	if len(states) == 0 {
		return result, nil
	}
	fail := func(what string, err error) (map[string][]int, error) {
		return result, &SYNScanError{Hosts: keys, Err: fmt.Errorf("%s: %w", what, err)}
	}

	// Receive socket: capture TCP responses addressed to our scan source port.
	recv, err := netutil.NewRawSocket(iface.Name)
	if err != nil {
		return fail("receive socket on "+iface.Name, err)
	}
	defer recv.Close()
	if err := recv.SetBPFFilter(netutil.BPFFilterTCP6ToPort(synScanSrcPort)); err != nil {
		return fail("receive filter on "+iface.Name, err)
	}

	// Send sockets, one per source address. A group whose socket fails
	// is left out; the others are still scanned.
	snd, sendErr := openSYNv6([]*v6SendGroup{linkLocal, global})
	defer snd.close()
	if len(snd.hosts) == 0 {
		return result, sendErr
	}
	if se, ok := sendErr.(*SYNScanError); ok {
		for _, ip := range se.Hosts {
			delete(states, ip)
		}
	}

	// Reader: mark open ports until done is closed.
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			data, err := recv.ReadPacket()
			if err != nil || data == nil {
				continue
			}
			ip, port, synack := parseSYNACK6(data)
			if !synack {
				continue
			}
			if st, ok := states[ip]; ok {
				st.add(port)
			}
		}
	}()

	// Give the reader a moment to attach before flooding.
	time.Sleep(50 * time.Millisecond)

	snd.send(ports, stopCh)

	// Wait for the last responses to arrive, then stop the reader.
	time.Sleep(timeout)
	close(done)
	wg.Wait()

	collectOpen(states, result)
	return result, sendErr
}

// v6Senders holds, per target, the socket and source address its SYNs go
// out with.
type v6Senders struct {
	hosts   []net.IP
	addrs   []syscall.SockaddrInet6
	fds     []int
	srcs    []net.IP
	sockets []int
}

// openSYNv6 opens one send socket per group, bound to the group's source
// address so the source is fixed and the checksum we compute is the one the
// target will verify. The targets of a group whose socket cannot be opened
// are left out and named in the *SYNScanError it returns.
func openSYNv6(groups []*v6SendGroup) (*v6Senders, error) {
	snd := &v6Senders{}
	var failed []string
	var first error
	for _, g := range groups {
		if len(g.hosts) == 0 {
			continue
		}
		bind := syscall.SockaddrInet6{ZoneId: g.zone}
		copy(bind.Addr[:], g.src.To16())
		fd, err := openRawSendFn(syscall.AF_INET6, &bind)
		if err != nil {
			if first == nil {
				first = fmt.Errorf("send socket from %s: %w", g.src, err)
			}
			for j := range g.hosts {
				failed = append(failed, net.IP(g.hosts[j][:]).String())
			}
			continue
		}
		snd.sockets = append(snd.sockets, fd)
		for j := range g.hosts {
			snd.hosts = append(snd.hosts, net.IP(g.hosts[j][:]))
			snd.addrs = append(snd.addrs, syscall.SockaddrInet6{Addr: g.hosts[j], ZoneId: g.zone})
			snd.fds = append(snd.fds, fd)
			snd.srcs = append(snd.srcs, g.src)
		}
	}
	if len(failed) > 0 {
		return snd, &SYNScanError{Hosts: failed, Err: first}
	}
	return snd, nil
}

func (snd *v6Senders) close() {
	for _, fd := range snd.sockets {
		syscall.Close(fd)
	}
}

// send sends one SYN per (host, port), globally rate-limited.
func (snd *v6Senders) send(ports []int, stopCh <-chan struct{}) {
	var tcp [20]byte
	var tally synSendTally
	send := func(i, port int) {
		if netutil.SourceGone(snd.srcs[i]) {
			return
		}
		seg := buildSYN6(snd.srcs[i], snd.hosts[i], synScanSrcPort, uint16(port), synSeq, tcp[:])
		tally.send(snd.fds[i], seg, &snd.addrs[i])
	}
	hops := func() []string {
		var via []string
		// The hosts of one source address follow each other (openSYNv6).
		for start, end := 0, 0; start < len(snd.hosts); start = end {
			for end = start; end < len(snd.hosts) && snd.fds[end] == snd.fds[start]; end++ {
			}
			via = append(via, nextHopsFn(snd.hosts[start:end], snd.srcs[start], int(snd.addrs[start].ZoneId))...)
		}
		return via
	}
	sendSYNRounds(snd.hosts, ports, stopCh, resolveFirst(syscall.AF_INET6, snd.hosts, hops, ports, stopCh, send))
	tally.warn("IPv6")
}

// parseSYNACK6 is parseSYNACK for IPv6. The IPv6 header is a fixed 40 bytes, so
// the TCP segment sits at a constant offset.
func parseSYNACK6(data []byte) (string, int, bool) {
	const off = 14 + 40 // Ethernet header + fixed IPv6 header
	if len(data) < off+20 {
		return "", 0, false
	}
	if data[12] != 0x86 || data[13] != 0xDD { // IPv6
		return "", 0, false
	}
	if data[20] != 6 { // Next Header: TCP
		return "", 0, false
	}
	if binary.BigEndian.Uint16(data[off+2:]) != synScanSrcPort {
		return "", 0, false
	}
	if data[off+13]&0x12 != 0x12 { // SYN+ACK
		return "", 0, false
	}
	srcPort := int(binary.BigEndian.Uint16(data[off:]))
	return net.IP(data[22:38]).String(), srcPort, true
}

// parseSYNACK extracts (srcIP, srcPort, isSYNACK) from a captured Ethernet frame,
// without allocating. isSYNACK is true only for a TCP SYN+ACK addressed to our
// scan source port (i.e. an open port reporting back).
func parseSYNACK(data []byte) (string, int, bool) {
	if len(data) < 34 { // 14 eth + 20 min IPv4
		return "", 0, false
	}
	if data[12] != 0x08 || data[13] != 0x00 { // IPv4
		return "", 0, false
	}
	if data[23] != 6 { // TCP
		return "", 0, false
	}
	ihl := int(data[14]&0x0f) * 4
	off := 14 + ihl
	if len(data) < off+14 {
		return "", 0, false
	}
	dstPort := uint16(data[off+2])<<8 | uint16(data[off+3])
	if dstPort != synScanSrcPort {
		return "", 0, false
	}
	flags := data[off+13]
	if flags&0x12 != 0x12 { // SYN+ACK
		return "", 0, false
	}
	srcPort := int(uint16(data[off])<<8 | uint16(data[off+1]))
	srcIP := net.IPv4(data[26], data[27], data[28], data[29]).String()
	return srcIP, srcPort, true
}

// buildSYN writes a 20-byte IPv4 TCP SYN header (with checksum) into buf and
// returns the filled slice. buf must be at least 20 bytes.
func buildSYN(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32, buf []byte) []byte {
	b := synHeader(srcPort, dstPort, seq, buf)
	binary.BigEndian.PutUint16(b[16:], tcpChecksum(srcIP.To4(), dstIP.To4(), b))
	return b
}

// buildSYN6 is buildSYN for IPv6: the same segment with an IPv6 pseudo-header
// checksum. srcIP must be the address the sending socket is bound to, or the
// checksum will not match the packet that leaves the box.
func buildSYN6(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32, buf []byte) []byte {
	b := synHeader(srcPort, dstPort, seq, buf)
	binary.BigEndian.PutUint16(b[16:], tcpChecksum6(srcIP, dstIP, b))
	return b
}

// synHeader fills buf with a 20-byte TCP SYN segment, checksum left zero.
func synHeader(srcPort, dstPort uint16, seq uint32, buf []byte) []byte {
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

// tcpChecksum computes the TCP checksum over the IPv4 pseudo-header plus segment.
func tcpChecksum(src, dst net.IP, tcp []byte) uint16 {
	var sum uint32
	sum += uint32(src[0])<<8 | uint32(src[1])
	sum += uint32(src[2])<<8 | uint32(src[3])
	sum += uint32(dst[0])<<8 | uint32(dst[1])
	sum += uint32(dst[2])<<8 | uint32(dst[3])
	sum += uint32(6) // protocol: TCP
	sum += uint32(len(tcp))
	return foldChecksum(sum, tcp)
}

// tcpChecksum6 computes the TCP checksum over the IPv6 pseudo-header plus segment.
// The IPv6 pseudo-header carries 128-bit addresses, a 32-bit upper-layer length and
// the next-header value, so it is not interchangeable with the IPv4 one.
func tcpChecksum6(src, dst net.IP, tcp []byte) uint16 {
	var sum uint32
	s16, d16 := src.To16(), dst.To16()
	for i := 0; i < 16; i += 2 {
		sum += uint32(s16[i])<<8 | uint32(s16[i+1])
	}
	for i := 0; i < 16; i += 2 {
		sum += uint32(d16[i])<<8 | uint32(d16[i+1])
	}
	sum += uint32(len(tcp)) // upper-layer packet length
	sum += uint32(6)        // next header: TCP
	return foldChecksum(sum, tcp)
}

// foldChecksum adds the segment to a pseudo-header sum and folds it to 16 bits.
func foldChecksum(sum uint32, tcp []byte) uint16 {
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
