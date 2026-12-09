package main

import (
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"

	"net-finder/internal/agentproto"
	"net-finder/internal/samehost"
)

// maxSameHostQueued is how many same-host requests wait at most; one more
// is answered "unknown" at once.
const maxSameHostQueued = 16

// takeSameHost queues a same-host request, or answers it at once when it
// cannot be run here.
func (a *agent) takeSameHost(req agentproto.SameHostRequest) {
	if !a.root {
		a.answerSameHost(req, samehost.Unknown, "the collector does not run as root on this target")
		return
	}
	select {
	case a.sameHost <- req:
	default:
		a.answerSameHost(req, samehost.Unknown, "too many same-host checks waiting on this target")
	}
}

func (a *agent) answerSameHost(req agentproto.SameHostRequest, verdict, note string) {
	a.out.send(agentproto.Event{Type: agentproto.TypeSameHost, SameHost: &agentproto.SameHostAnswer{
		ID: req.ID, IP: req.IP, Verdict: verdict, Note: note,
	}})
}

// sameHostLoop runs the queued same-host checks one at a time until the
// program ends.
func (a *agent) sameHostLoop() {
	for {
		select {
		case <-a.done:
			return
		case req := <-a.sameHost:
			verdict, note := a.checkSameHost(req)
			a.answerSameHost(req, verdict, note)
		}
	}
}

// checkSameHost runs the same-host check of req from the interface whose
// subnet holds the address, with the interface's own address and MAC.
// Every SYN waits for the rate limit the sweep and the name queries share,
// and nothing goes to an address or a MAC on the exclusion list.
func (a *agent) checkSameHost(req agentproto.SameHostRequest) (verdict, note string) {
	ip := net.ParseIP(req.IP).To4()
	switch {
	case ip == nil:
		return samehost.Unknown, "not an IPv4 address"
	case !a.root:
		return samehost.Unknown, "the collector does not run as root on this target"
	case a.rules.Load() == nil:
		return samehost.Unknown, "no exclusion list that reads yet"
	}
	ifs := a.ifs.Load()
	if ifs.own[ip.String()] {
		return samehost.Unknown, "an address of this target itself"
	}
	f, src := ifs.linkFor(ip)
	if f == nil {
		return samehost.Unknown, "not in a subnet of this target's interfaces"
	}
	var macs []net.HardwareAddr
	for _, m := range req.MACs {
		if hw, err := net.ParseMAC(m); err == nil {
			macs = append(macs, hw)
		}
	}
	index := f.Index
	p := samehost.Prober{
		Open:   func(dst net.IP) (samehost.Socket, error) { return a.openSameHost(index, dst) },
		SrcIP:  src,
		SrcMAC: f.MAC,
		Excluded: func(ip net.IP, mac net.HardwareAddr) bool {
			r := a.rules.Load()
			return r == nil || r.MatchIP(ip) || r.MatchMAC(mac)
		},
		Acquire: func() bool {
			rate := defaultQueryRate
			if cfg := a.cfg.Load(); cfg != nil && cfg.ARPRate > 0 {
				rate = cfg.ARPRate
			}
			return a.lim.wait(a.done, rate)
		},
	}
	r := p.Check(ip, macs, req.Ports, a.done)
	return r.Verdict, f.Name + ": " + r.Note
}

// linkFor returns the interface, and its own IPv4 address, whose subnet
// holds ip, or nil. A bridge port or bond link is passed over for the
// bridge or bond above it.
func (s *ifaceSet) linkFor(ip net.IP) (*ifaceInfo, net.IP) {
	for i := range s.list {
		f := &s.list[i]
		if f.MAC == nil || f.Port {
			continue
		}
		for _, n := range f.Nets {
			if src := n.IP.To4(); src != nil && n.Contains(ip) {
				return f, src
			}
		}
	}
	return nil, nil
}

// packetSocket is an AF_PACKET socket on one interface that reads only the
// TCP segments from one address. It does not put the interface in
// promiscuous mode: the replies are addressed to the interface.
type packetSocket struct {
	fd      int
	ifindex int
	buf     []byte
}

func openPacketSocket(ifindex int, dst net.IP) (samehost.Socket, error) {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IP)))
	if err != nil {
		return nil, fmt.Errorf("opening a packet socket: %w", err)
	}
	fail := func(what string, err error) (samehost.Socket, error) {
		unix.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	raw := samehost.FilterFrom(dst)
	prog := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		prog[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}); err != nil {
		return fail("attaching the packet filter", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: ifindex}); err != nil {
		return fail("binding the packet socket", err)
	}
	tv := unix.NsecToTimeval((200 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return fail("setting the receive timeout", err)
	}
	return &packetSocket{fd: fd, ifindex: ifindex, buf: make([]byte, 2048)}, nil
}

// ReadPacket returns the next frame that came in, or nil when none came
// within the receive timeout.
func (p *packetSocket) ReadPacket() ([]byte, error) {
	n, from, err := unix.Recvfrom(p.fd, p.buf, 0)
	if err != nil {
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			return nil, nil
		}
		return nil, err
	}
	if sa, ok := from.(*unix.SockaddrLinklayer); ok && sa.Pkttype == unix.PACKET_OUTGOING {
		return nil, nil
	}
	return append([]byte(nil), p.buf[:n]...), nil
}

func (p *packetSocket) WritePacket(frame []byte) error {
	if len(frame) < 14 {
		return errors.New("frame too short")
	}
	to := unix.SockaddrLinklayer{Ifindex: p.ifindex, Protocol: htons(unix.ETH_P_IP), Halen: 6}
	copy(to.Addr[:], frame[0:6])
	return unix.Sendto(p.fd, frame, 0, &to)
}

func (p *packetSocket) Close() { unix.Close(p.fd) }
