package netutil

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const ethPAll = 0x0003 // ETH_P_ALL

// recvBufferSize is the receive buffer asked for on every RawSocket.
const recvBufferSize = 4 * 1024 * 1024

// SetRecvBuffer sets the receive buffer of fd to size bytes. The plain
// option is silently cut to net.core.rmem_max; the forced one is not but
// needs CAP_NET_ADMIN, so the plain one is what a process without it gets.
func SetRecvBuffer(fd, size int) error {
	return setSocketBuffer(fd, syscall.SO_RCVBUFFORCE, syscall.SO_RCVBUF, size)
}

// SetSendBuffer is SetRecvBuffer for the send buffer (net.core.wmem_max).
func SetSendBuffer(fd, size int) error {
	return setSocketBuffer(fd, syscall.SO_SNDBUFFORCE, syscall.SO_SNDBUF, size)
}

func setSocketBuffer(fd, forced, plain, size int) error {
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, forced, size); err == nil {
		return nil
	}
	return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, plain, size)
}

// htons converts a uint16 from host to network byte order.
func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | (v >> 8)
}

// RawSocket wraps an AF_PACKET raw socket.
type RawSocket struct {
	fd      int
	ifIndex int
}

// NewRawSocket creates a new AF_PACKET raw socket bound to the named interface
// with promiscuous mode enabled and a 500ms receive timeout.
func NewRawSocket(ifaceName string) (*RawSocket, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPAll)))
	if err != nil {
		return nil, err
	}

	// Bind to the specific interface
	addr := syscall.SockaddrLinklayer{
		Protocol: htons(ethPAll),
		Ifindex:  iface.Index,
	}
	if err := syscall.Bind(fd, &addr); err != nil {
		syscall.Close(fd)
		return nil, err
	}

	// Enable promiscuous mode
	mreq := unix.PacketMreq{
		Ifindex: int32(iface.Index),
		Type:    unix.PACKET_MR_PROMISC,
	}
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
		syscall.Close(fd)
		return nil, err
	}

	// Increase receive buffer to 4MB to prevent packet drops during large scans
	_ = SetRecvBuffer(fd, recvBufferSize)

	// Set receive timeout (500ms, matching pcap behaviour)
	tv := syscall.Timeval{Sec: 0, Usec: 500000}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, err
	}

	return &RawSocket{fd: fd, ifIndex: iface.Index}, nil
}

// SetBPFFilter attaches a compiled BPF program to the socket via SO_ATTACH_FILTER.
func (r *RawSocket) SetBPFFilter(instrs []bpf.RawInstruction) error {
	if len(instrs) == 0 {
		return errors.New("empty BPF program")
	}

	prog := struct {
		Len    uint16
		_      [6]byte // padding
		Filter *bpf.RawInstruction
	}{
		Len:    uint16(len(instrs)),
		Filter: &instrs[0],
	}

	_, _, errno := syscall.Syscall6(
		syscall.SYS_SETSOCKOPT,
		uintptr(r.fd),
		uintptr(syscall.SOL_SOCKET),
		uintptr(syscall.SO_ATTACH_FILTER),
		uintptr(unsafe.Pointer(&prog)),
		unsafe.Sizeof(prog),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// recvBufs holds the 64KiB receive buffers. A frame is received into a pooled
// buffer and copied out at its real size, so reading no longer allocates (and
// pins) 64KiB per packet, which during a SYN sweep's flood of replies was
// most of the receive cost.
var recvBufs = sync.Pool{New: func() any { b := make([]byte, 65536); return &b }}

// ReadPacket reads a single raw Ethernet frame from the socket. The returned
// slice belongs to the caller. On timeout it returns nil, nil so callers can
// loop.
func (r *RawSocket) ReadPacket() ([]byte, error) {
	bp := recvBufs.Get().(*[]byte)
	defer recvBufs.Put(bp)
	n, _, err := syscall.Recvfrom(r.fd, *bp, 0)
	if err != nil {
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, nil // timeout
		}
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	return append([]byte(nil), (*bp)[:n]...), nil
}

// WritePacket sends a raw Ethernet frame on the bound interface.
func (r *RawSocket) WritePacket(data []byte) error {
	if err := maySend(data); err != nil {
		return err
	}
	addr := syscall.SockaddrLinklayer{
		Ifindex: r.ifIndex,
	}
	return syscall.Sendto(r.fd, data, 0, &addr)
}

// Close closes the underlying file descriptor.
func (r *RawSocket) Close() {
	syscall.Close(r.fd)
}

// neighborLimit is how many entries the kernel's neighbour table of family
// takes, or the kernel's default when that cannot be read.
func neighborLimit(family byte) int {
	const def = 1024
	version := "ipv4"
	if family == unix.AF_INET6 {
		version = "ipv6"
	}
	b, err := os.ReadFile("/proc/sys/net/" + version + "/neigh/default/gc_thresh3")
	if err != nil {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// neighborTTL is how long the kernel keeps an entry it has just updated even
// when the table is full (neigh_forced_gc), in the units of nda_cacheinfo
// (USER_HZ, 1/100s).
const neighborTTL = 5 * 100

// neighborRevived is how much later than its last use an entry must have been
// confirmed to count as one that does not lapse, in the same units. An answer
// to what the kernel sent itself comes within seconds.
const neighborRevived = 10 * 100

// NeighborRoom returns how many hosts of ips, from the front, the kernel's
// neighbour table can take in now. A full table (net.ipv4.neigh.default.
// gc_thresh3, 1024 unless set) takes no new host, and packets to one are
// dropped. A host that has an entry takes no room. Beside the entries that
// are there, an eighth of the table is left to the rest of the machine when
// all of ips fit in what remains, and a quarter when they do not and have to
// wait for each other anyway; no more than half of what the entries that do
// not lapse leave, though. When the table cannot be read there is room for
// all.
func NeighborRoom(ips []net.IP) int {
	now, _ := NeighborRooms(ips)
	return now
}

// NeighborRooms is NeighborRoom, and later how many of ips there is room for
// once all the entries that lapse have gone. Waiting gets no more than that.
func NeighborRooms(ips []net.IP) (now, later int) {
	if len(ips) == 0 {
		return 0, 0
	}
	family := neighborFamily(ips[0])
	msgs, err := neighborDump(family)
	if err != nil {
		return len(ips), len(ips)
	}
	held, limit := heldNeighbors(msgs), neighborLimit(family)
	lasting := lastingNeighbors(msgs, held)
	return neighborRoom(ips, held, len(lasting), limit), neighborRoom(ips, lasting, len(lasting), limit)
}

// NeighborsFit reports whether the kernel's neighbour table can take in all
// of ips, addresses of one family, now and still have room for spare more
// hosts beside what NeighborRoom leaves to the machine: a quarter of the table
// at most, and half of the room there is beside entries that do not lapse.
// Those that have an entry take no room. It is true when the table cannot be
// read.
func NeighborsFit(ips []net.IP, spare int) bool {
	if len(ips) == 0 {
		return true
	}
	family := neighborFamily(ips[0])
	msgs, err := neighborDump(family)
	if err != nil {
		return true
	}
	held := heldNeighbors(msgs)
	return neighborsFit(ips, spare, held, len(lastingNeighbors(msgs, held)), neighborLimit(family))
}

// neighborReserve is how many entries of a table of limit are left to the
// rest of the machine, with lasting of them taken by entries that do not
// lapse: a quarter, or half of what those leave.
func neighborReserve(lasting, limit int) int {
	return min(limit/4, max(limit-lasting, 0)/2)
}

func neighborsFit(ips []net.IP, spare int, held map[string]bool, lasting, limit int) bool {
	need := 0
	for _, ip := range ips {
		if !held[ip.String()] {
			need++
		}
	}
	reserve := neighborReserve(lasting, limit)
	spare = min(spare, limit/4, max(limit-reserve-lasting, 0)/2)
	return need == 0 || need+len(held)+spare <= limit-reserve
}

func neighborFamily(ip net.IP) byte {
	if ip.To4() == nil {
		return unix.AF_INET6
	}
	return unix.AF_INET
}

func neighborRoom(ips []net.IP, held map[string]bool, lasting, limit int) int {
	reserve := neighborReserve(lasting, limit)
	need := 0
	for _, ip := range ips {
		if !held[ip.String()] {
			need++
		}
	}
	if need <= limit-min(limit/8, reserve)-len(held) {
		return len(ips)
	}
	room := limit - reserve - len(held)
	for i, ip := range ips {
		if held[ip.String()] {
			continue
		}
		if room <= 0 {
			return i
		}
		room--
	}
	return len(ips)
}

// heldNeighbors returns the addresses of the entries in a neighbour dump
// that count against gc_thresh3 and that the kernel would not drop to make
// room for a new one.
func heldNeighbors(msgs []syscall.NetlinkMessage) map[string]bool {
	held := make(map[string]bool)
	for _, m := range msgs {
		// struct ndmsg: family, pad (3), ifindex (4), state (2), flags, type.
		if m.Header.Type != unix.RTM_NEWNEIGH || len(m.Data) < unix.SizeofNdMsg {
			continue
		}
		state := binary.NativeEndian.Uint16(m.Data[8:])
		if state&unix.NUD_PERMANENT != 0 || m.Data[10]&unix.NTF_EXT_LEARNED != 0 {
			continue
		}
		var ip string
		var updated, refs uint32
		for _, a := range parseAttrs(m.Data[unix.SizeofNdMsg:]) {
			switch {
			case a.typ == unix.NDA_DST:
				ip = gatewayIP(a.val)
			case a.typ == unix.NDA_CACHEINFO && len(a.val) >= 16:
				// struct nda_cacheinfo: confirmed, used, updated, refcnt.
				updated = binary.NativeEndian.Uint32(a.val[8:])
				refs = binary.NativeEndian.Uint32(a.val[12:])
			}
		}
		dead := state&(unix.NUD_FAILED|unix.NUD_NOARP) != 0
		if ip != "" && (refs > 0 || !dead && updated <= neighborTTL) {
			held[ip] = true
		}
	}
	return held
}

func neighborDump(family byte) ([]syscall.NetlinkMessage, error) {
	b, err := syscall.NetlinkRIB(unix.RTM_GETNEIGH, int(family))
	if err != nil {
		return nil, err
	}
	return syscall.ParseNetlinkMessage(b)
}

// UnresolvedNeighbors returns the addresses of family the kernel is asking
// for by ARP or neighbour discovery now, without an answer so far. It holds
// a few hundred small packets for such a host and drops the oldest past that
// without an error to the sender.
func UnresolvedNeighbors(family byte) map[string]bool {
	msgs, err := neighborDump(family)
	if err != nil {
		return nil
	}
	out := make(map[string]bool)
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWNEIGH || len(m.Data) < unix.SizeofNdMsg ||
			binary.NativeEndian.Uint16(m.Data[8:])&unix.NUD_INCOMPLETE == 0 {
			continue
		}
		for _, a := range parseAttrs(m.Data[unix.SizeofNdMsg:]) {
			if a.typ == unix.NDA_DST {
				out[gatewayIP(a.val)] = true
			}
		}
	}
	return out
}

// NextHops returns, for each of ips, the address the kernel resolves to send
// to it from src: the gateway of its route, or its own on the link. ifindex
// is the interface of the link-local ones. It is the address itself where
// the route cannot be told. All of ips are of one family.
func NextHops(ips []net.IP, src net.IP, ifindex int) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	eachRoute(ips, src, ifindex, func(i int, m syscall.NetlinkMessage) {
		if gw := routeGateway(m); gw != "" {
			out[i] = gw
		}
	})
	return out
}

// eachRoute asks the kernel for the route to each of ips, from src when it is
// set, and calls each with the answers. It ends at the first error.
func eachRoute(ips []net.IP, src net.IP, ifindex int, each func(i int, m syscall.NetlinkMessage)) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	tv := unix.Timeval{Sec: 1}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	buf := make([]byte, 1<<13)
	for i, ip := range ips {
		if err := unix.Sendto(fd, routeRequest(uint32(i+1), ip, src, ifindex), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return
		}
		for _, m := range msgs {
			if m.Header.Seq == uint32(i+1) {
				each(i, m)
			}
		}
	}
}

// routeRequest is the RTM_GETROUTE message that asks for the route to ip.
func routeRequest(seq uint32, ip, src net.IP, ifindex int) []byte {
	family, dst, from := byte(unix.AF_INET), ip.To4(), src.To4()
	if dst == nil {
		family, dst, from = unix.AF_INET6, ip.To16(), src.To16()
	}
	b := make([]byte, unix.NLMSG_HDRLEN+unix.SizeofRtMsg)
	attr := func(typ uint16, val []byte) {
		b = binary.NativeEndian.AppendUint16(b, uint16(unix.SizeofRtAttr+len(val)))
		b = binary.NativeEndian.AppendUint16(b, typ)
		b = append(b, val...)
	}
	rt := b[unix.NLMSG_HDRLEN:]
	rt[0], rt[1] = family, byte(8*len(dst))
	if from != nil {
		rt[2] = byte(8 * len(from))
	}
	attr(unix.RTA_DST, dst)
	if from != nil {
		attr(unix.RTA_SRC, from)
	}
	if ip.IsLinkLocalUnicast() {
		attr(unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, uint32(ifindex)))
	}
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	binary.NativeEndian.PutUint16(b[4:], unix.RTM_GETROUTE)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(b[8:], seq)
	return b
}

// routeGateway returns the gateway in an answer to routeRequest, or "".
func routeGateway(m syscall.NetlinkMessage) string {
	if m.Header.Type != unix.RTM_NEWROUTE || len(m.Data) < unix.SizeofRtMsg {
		return ""
	}
	for _, a := range parseAttrs(m.Data[unix.SizeofRtMsg:]) {
		switch {
		case a.typ == unix.RTA_GATEWAY:
			return gatewayIP(a.val)
		case a.typ == unix.RTA_VIA && len(a.val) > 2: // struct rtvia: family, address
			return gatewayIP(a.val[2:])
		}
	}
	return ""
}
