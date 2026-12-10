package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"net-finder/internal/agentproto"
	"net-finder/internal/netutil"
	"net-finder/internal/samehost"
)

const (
	neighEvery       = 30 * time.Second // how often the neighbour tables are read and an alive event sent
	sweepEvery       = 10 * time.Minute // from the start of one sweep to the next
	askAgain         = 30 * time.Minute // before a host is asked for its name again
	sweepAnswer      = 5 * time.Second  // an ARP reply this soon after our request is its answer
	defaultQueryRate = 10               // name queries a second when ARPRate is 0
	maxListenFails   = 10               // receive errors in a row before listening stops
)

type nameTarget struct {
	ip  net.IP
	dev string
}

type agent struct {
	out  *emitter
	root bool

	cfg   atomic.Pointer[agentproto.Config]
	rules atomic.Pointer[netutil.ExcludeRules] // nil: no list that reads yet, so nothing is sent
	ifs   atomic.Pointer[ifaceSet]

	mu      sync.Mutex
	started bool
	ifKey   string
	asked   map[string]time.Time // address -> when its name was asked for
	errs    map[string]bool      // error texts already sent

	macs  sync.Map // address -> net.HardwareAddr, for MAC exclusion rules
	swept sync.Map // address -> time.Time the sweep asked for it

	names chan nameTarget
	wake  chan struct{}
	done  chan struct{}
	lim   limiter

	sendFD int // AF_PACKET socket the sweep sends on; -1 until opened

	// sameHost holds the same-host checks waiting; one runs at a time.
	sameHost chan agentproto.SameHostRequest
	// openSameHost opens the socket of a same-host check on the interface
	// with this index; tests replace it.
	openSameHost func(ifindex int, dst net.IP) (samehost.Socket, error)
}

func newAgent(out *emitter, root bool) *agent {
	a := &agent{
		out:    out,
		root:   root,
		asked:  map[string]time.Time{},
		errs:   map[string]bool{},
		names:  make(chan nameTarget, 4096),
		wake:   make(chan struct{}, 1),
		done:   make(chan struct{}),
		sendFD: -1,

		sameHost:     make(chan agentproto.SameHostRequest, maxSameHostQueued),
		openSameHost: openPacketSocket,
	}
	a.ifs.Store(newIfaceSet(nil))
	return a
}

// run reads Config and request lines until in closes. A line of a type it
// does not know is skipped.
func (a *agent) run(in io.Reader) {
	sc := agentproto.NewScanner(in)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		input, err := agentproto.ParseInput(line)
		if err != nil {
			a.out.errorf("reading an input line: %v", err)
			continue
		}
		switch input.Type {
		case "":
			a.apply(input.Config)
		case agentproto.TypeSameHost:
			a.takeSameHost(input.SameHost)
		}
	}
	if err := sc.Err(); err != nil {
		a.out.errorf("reading standard input: %v", err)
	}
	close(a.done)
}

// apply puts a Config in effect. The first one starts the work.
func (a *agent) apply(cfg agentproto.Config) {
	a.out.start()
	if cfg.Version != 0 && cfg.Version != agentproto.Version {
		a.out.errorf("config version %d: this program speaks version %d", cfg.Version, agentproto.Version)
		return
	}
	rules, err := netutil.ParseExcludeRules(cfg.Exclude)
	if err != nil {
		a.rules.Store(nil)
		a.out.errorf("exclusion list: %v; nothing is sent until a list that reads comes", err)
	} else {
		a.rules.Store(rules)
	}
	a.cfg.Store(&cfg)

	a.mu.Lock()
	first := !a.started
	a.started = true
	a.mu.Unlock()
	if first {
		a.refreshIfaces()
		go a.pollNeigh()
		if a.root {
			go a.listen()
			go a.sweep()
			go a.queryNames()
			go a.sameHostLoop()
		}
	}
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// errorOnce sends an error the first time its text comes up, so one that
// repeats every poll is told once.
func (a *agent) errorOnce(format string, args ...any) {
	ev := agentproto.Event{Type: agentproto.TypeError}
	ev.Message = fmt.Sprintf(format, args...)
	a.mu.Lock()
	seen := a.errs[ev.Message]
	a.errs[ev.Message] = true
	a.mu.Unlock()
	if !seen {
		a.out.send(ev)
	}
}

func (a *agent) refreshIfaces() {
	s, err := readIfaces()
	if err != nil {
		a.errorOnce("listing the interfaces: %v", err)
		return
	}
	a.ifs.Store(s)
	k := s.key()
	a.mu.Lock()
	changed := k != a.ifKey
	a.ifKey = k
	a.mu.Unlock()
	if changed {
		for _, e := range s.events() {
			a.out.send(e)
		}
	}
}

// report sends a host seen on the interface named dev.
func (a *agent) report(s sighting, dev string) {
	ifs := a.ifs.Load()
	ip := s.IP.String()
	if ifs.own[ip] || ifs.internal[dev] {
		return
	}
	h := agentproto.Host{IP: ip, Iface: dev, Via: s.Via, Name: s.Name, OnLink: ifs.onLink(s.IP, dev)}
	if s.MAC != nil {
		h.MAC = s.MAC.String()
		a.macs.Store(ip, s.MAC)
	}
	if s.Via == agentproto.ViaARP && s.Reply {
		if t, ok := a.swept.Load(ip); ok && time.Since(t.(time.Time)) < sweepAnswer {
			h.Via = agentproto.ViaSweep
		}
	}
	if a.out.host(h) && h.OnLink && h.Name == "" {
		a.askName(s.IP, dev)
	}
}

// excluded reports whether nothing may be sent to ip.
func (a *agent) excluded(ip net.IP) bool {
	r := a.rules.Load()
	if r == nil {
		return true
	}
	if r.MatchIP(ip) {
		return true
	}
	if v, ok := a.macs.Load(ip.String()); ok {
		return r.MatchMAC(v.(net.HardwareAddr))
	}
	return false
}

func (a *agent) pollNeigh() {
	t := time.NewTicker(neighEvery)
	defer t.Stop()
	for {
		a.readNeigh()
		a.out.alive()
		select {
		case <-a.done:
			return
		case <-t.C:
		}
		a.refreshIfaces()
		a.prune()
	}
}

func (a *agent) readNeigh() {
	if f, err := os.Open("/proc/net/arp"); err != nil {
		a.errorOnce("reading the ARP table: %v", err)
	} else {
		entries := parseProcARP(f)
		f.Close()
		for _, e := range entries {
			a.report(sighting{IP: e.IP, MAC: e.MAC, Via: agentproto.ViaNeigh}, e.Dev)
		}
	}
	entries, err := readNeigh6()
	if err != nil {
		a.errorOnce("reading the IPv6 neighbour table: %v", err)
		return
	}
	ifs := a.ifs.Load()
	for _, e := range entries {
		dev := ifs.name(e.Index)
		if dev == "" {
			if ifi, err := net.InterfaceByIndex(e.Index); err == nil {
				dev = ifi.Name
			}
		}
		a.report(sighting{IP: e.IP, MAC: e.MAC, Via: agentproto.ViaNeigh}, dev)
	}
}

func (a *agent) prune() {
	a.out.prune()
	now := time.Now()
	a.mu.Lock()
	for k, t := range a.asked {
		if now.Sub(t) >= askAgain {
			delete(a.asked, k)
		}
	}
	a.mu.Unlock()
	a.swept.Range(func(k, v any) bool {
		if now.Sub(v.(time.Time)) >= sweepAnswer {
			a.swept.Delete(k)
		}
		return true
	})
}

// listen reads ARP, neighbour discovery, DHCP, mDNS, NetBIOS and LLMNR off
// every interface. It joins the interfaces' multicast traffic (not
// promiscuous mode), so it hears what is broadcast or multicast on the
// link and what is sent to the target itself.
func (a *agent) listen() {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		a.out.errorf("listening: opening a packet socket: %v", err)
		return
	}
	defer unix.Close(fd)
	if err := attachFilter(fd); err != nil {
		a.out.errorf("listening: attaching the packet filter: %v", err)
		return
	}
	for _, f := range a.ifs.Load().list {
		if f.MAC == nil || f.Port {
			continue
		}
		mreq := unix.PacketMreq{Ifindex: int32(f.Index), Type: unix.PACKET_MR_ALLMULTI}
		if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
			a.out.errorf("listening: joining the multicast traffic of %s: %v", f.Name, err)
		}
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
	tv := unix.Timeval{Sec: 1}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		a.out.errorf("listening: setting the receive timeout: %v", err)
		return
	}
	buf := make([]byte, 65536)
	fails := 0
	for {
		select {
		case <-a.done:
			return
		default:
		}
		n, from, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			fails++
			a.out.errorf("listening: %v", err)
			if fails >= maxListenFails {
				a.out.errorf("listening stopped after %d errors in a row", fails)
				return
			}
			time.Sleep(time.Second)
			continue
		}
		fails = 0
		sa, ok := from.(*unix.SockaddrLinklayer)
		if !ok || sa.Pkttype == unix.PACKET_OUTGOING || sa.Hatype != unix.ARPHRD_ETHER {
			continue
		}
		// A frame is taken on a bridge or bond, not again on the ports
		// under it.
		f, ok := a.ifs.Load().byIndex[sa.Ifindex]
		if !ok || f.Port {
			continue
		}
		for _, s := range parseFrame(buf[:n]) {
			a.report(s, f.Name)
		}
	}
}

func attachFilter(fd int) error {
	raw, err := bpf.Assemble(listenFilter())
	if err != nil {
		return err
	}
	prog := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		prog[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]})
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func (a *agent) maxPrefix(cfg *agentproto.Config) int {
	if cfg.MaxSweepPrefix < 1 || cfg.MaxSweepPrefix > 32 {
		return agentproto.DefaultMaxSweepPrefix
	}
	return cfg.MaxSweepPrefix
}

func (a *agent) canSweep(cfg *agentproto.Config) bool {
	return a.root && cfg != nil && cfg.Sweep && cfg.ARPRate > 0 && a.rules.Load() != nil
}

// sweep sends an ARP request to every address of the target's own subnets
// every sweepEvery while the Config asks for it.
func (a *agent) sweep() {
	var last time.Time
	for {
		wait := time.Hour
		if a.canSweep(a.cfg.Load()) {
			if left := sweepEvery - time.Since(last); left > 0 {
				wait = left
			} else {
				switch a.sweepOnce() {
				case sweepDone:
					last = time.Now()
					continue
				case sweepEnded:
					return
				}
				wait = time.Second
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-a.done:
			t.Stop()
			return
		case <-a.wake:
		case <-t.C:
		}
		t.Stop()
	}
}

const (
	sweepDone    = iota // went through every address
	sweepStopped        // the Config no longer asks for it, or sending failed
	sweepEnded          // the program is ending
)

func (a *agent) sweepOnce() int {
	if a.sendFD < 0 {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			a.errorOnce("sweep: opening a packet socket: %v", err)
			return sweepStopped
		}
		a.sendFD = fd
	}
	ifs := a.ifs.Load()
	done := map[string]bool{}
	for _, f := range ifs.list {
		if f.MAC == nil {
			continue
		}
		for _, n := range f.Nets {
			src := n.IP.To4()
			cfg := a.cfg.Load()
			lo, hi, ok := sweepRange(n, a.maxPrefix(cfg))
			if src == nil || !ok {
				continue
			}
			subnet := (&net.IPNet{IP: src.Mask(n.Mask), Mask: n.Mask}).String()
			if done[subnet] {
				continue
			}
			done[subnet] = true
			to := unix.SockaddrLinklayer{Ifindex: f.Index, Protocol: htons(etherARP), Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
			for v := lo; ; v++ {
				cfg = a.cfg.Load()
				if !a.canSweep(cfg) {
					return sweepStopped
				}
				ip := uint32IP(v)
				if !ifs.own[ip.String()] && !a.excluded(ip) {
					if !a.lim.wait(a.done, cfg.ARPRate) {
						return sweepEnded
					}
					// The list may have changed while waiting.
					if !a.excluded(ip) {
						a.swept.Store(ip.String(), time.Now())
						if err := unix.Sendto(a.sendFD, buildARPRequest(f.MAC, src, ip), 0, &to); err != nil {
							a.errorOnce("sweep: sending on %s: %v", f.Name, err)
						}
					}
				}
				if v == hi {
					break
				}
			}
		}
	}
	return sweepDone
}

// askName queues ip for the name queries when the Config asks for them.
func (a *agent) askName(ip net.IP, dev string) {
	if !a.root {
		return
	}
	if cfg := a.cfg.Load(); cfg == nil || !cfg.NameQueries {
		return
	}
	key := ip.String()
	now := time.Now()
	a.mu.Lock()
	if t, ok := a.asked[key]; ok && now.Sub(t) < askAgain {
		a.mu.Unlock()
		return
	}
	a.asked[key] = now
	a.mu.Unlock()
	select {
	case a.names <- nameTarget{ip: ip, dev: dev}:
	default:
	}
}

// queryNames sends a NetBIOS node status query and an mDNS reverse lookup
// to each host queued. The answers come back to the listener, which reads
// the names out of them.
func (a *agent) queryNames() {
	var udp4, udp6 net.PacketConn
	defer func() {
		if udp4 != nil {
			udp4.Close()
		}
		if udp6 != nil {
			udp6.Close()
		}
	}()
	var id uint16
	for {
		var t nameTarget
		select {
		case <-a.done:
			return
		case t = <-a.names:
		}
		type packet struct {
			to   *net.UDPAddr
			data []byte
		}
		var pkts []packet
		var conn *net.PacketConn
		network := "udp6"
		if v4 := t.ip.To4(); v4 != nil {
			id++
			pkts = append(pkts, packet{&net.UDPAddr{IP: v4, Port: portNBNS}, buildNBStatQuery(id)})
			pkts = append(pkts, packet{&net.UDPAddr{IP: v4, Port: portMDNS}, buildMDNSReverseQuery(v4)})
			conn, network = &udp4, "udp4"
		} else {
			to := &net.UDPAddr{IP: t.ip, Port: portMDNS}
			if t.ip.IsLinkLocalUnicast() {
				to.Zone = t.dev
			}
			pkts = append(pkts, packet{to, buildMDNSReverseQuery(t.ip)})
			conn = &udp6
		}
		if *conn == nil {
			c, err := net.ListenPacket(network, ":0")
			if err != nil {
				a.errorOnce("name queries: opening a %s socket: %v", network, err)
				continue
			}
			*conn = c
		}
		for _, p := range pkts {
			cfg := a.cfg.Load()
			if cfg == nil || !cfg.NameQueries || a.excluded(t.ip) {
				break
			}
			rate := cfg.ARPRate
			if rate <= 0 {
				rate = defaultQueryRate
			}
			if !a.lim.wait(a.done, rate) {
				return
			}
			if a.excluded(t.ip) {
				break
			}
			if _, err := (*conn).WriteTo(p.data, p.to); err != nil {
				a.errorOnce("name queries: sending: %v", err)
			}
		}
	}
}
