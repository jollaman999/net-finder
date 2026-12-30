package netutil

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// A buffer past net.core.rmem_max or wmem_max is set in full with
// CAP_NET_ADMIN, and cut to that maximum without. The kernel reports twice
// the size that was set.
func TestSocketBufferPastMax(t *testing.T) {
	for _, c := range []struct {
		name        string
		set         func(fd, size int) error
		opt, forced int
	}{
		{"rmem_max", SetRecvBuffer, syscall.SO_RCVBUF, syscall.SO_RCVBUFFORCE},
		{"wmem_max", SetSendBuffer, syscall.SO_SNDBUF, syscall.SO_SNDBUFFORCE},
	} {
		b, err := os.ReadFile("/proc/sys/net/core/" + c.name)
		if err != nil {
			t.Skip(err)
		}
		limit, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fd)
		want := 2 * limit
		if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, c.forced, 1<<16) == nil {
			want = 4 * limit
		}
		if err := c.set(fd, 2*limit); err != nil {
			t.Fatal(err)
		}
		if got, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, c.opt); err != nil || got != want {
			t.Errorf("%s %d: asked for %d, got %d (%v), want %d", c.name, limit, 2*limit, got, err, want)
		}
	}
}

func neighMsg(ip string, state uint16, flags byte, updated, refs uint32) syscall.NetlinkMessage {
	nd := make([]byte, unix.SizeofNdMsg)
	binary.NativeEndian.PutUint16(nd[8:], state)
	nd[10] = flags
	attr := func(typ uint16, val []byte) {
		h := make([]byte, 4)
		binary.NativeEndian.PutUint16(h, uint16(4+len(val)))
		binary.NativeEndian.PutUint16(h[2:], typ)
		nd = append(append(nd, h...), val...)
	}
	attr(unix.NDA_DST, net.ParseIP(ip).To4())
	ci := make([]byte, 16)
	binary.NativeEndian.PutUint32(ci[8:], updated)
	binary.NativeEndian.PutUint32(ci[12:], refs)
	attr(unix.NDA_CACHEINFO, ci)
	return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWNEIGH}, Data: nd}
}

// Only the entries the kernel keeps when the table is full take room.
func TestHeldNeighbors(t *testing.T) {
	for i, c := range []struct {
		state         uint16
		flags         byte
		updated, refs uint32
		held          bool
	}{
		{unix.NUD_REACHABLE, 0, 3000, 1, true},
		{unix.NUD_INCOMPLETE, 0, 100, 1, true},
		{unix.NUD_STALE, 0, 500, 0, true},
		{unix.NUD_STALE, 0, 501, 0, false},
		{unix.NUD_FAILED, 0, 0, 0, false},
		{unix.NUD_FAILED, 0, 0, 1, true},
		{unix.NUD_NOARP, 0, 0, 0, false},
		{unix.NUD_PERMANENT, 0, 0, 1, false},
		{unix.NUD_REACHABLE, unix.NTF_EXT_LEARNED, 0, 1, false},
	} {
		held := heldNeighbors([]syscall.NetlinkMessage{neighMsg("192.0.2.7", c.state, c.flags, c.updated, c.refs)})
		if held["192.0.2.7"] != c.held {
			t.Errorf("case %d: state %#x flags %#x updated %d refs %d: held %v, want %v", i, c.state, c.flags, c.updated, c.refs, !c.held, c.held)
		}
	}
}

func TestNeighborRoom(t *testing.T) {
	ips := make([]net.IP, 1000)
	for i := range ips {
		ips[i] = net.ParseIP(fmt.Sprintf("2001:db8::%x", i+1))
	}
	held := func(n int, others bool) map[string]bool {
		m := make(map[string]bool)
		for i := range n {
			if others {
				m[fmt.Sprint("other", i)] = true
			} else {
				m[ips[i].String()] = true
			}
		}
		return m
	}
	for _, c := range []struct {
		ips   int
		held  map[string]bool
		limit int
		want  int
	}{
		{400, held(0, true), 1024, 400},
		{400, held(400, true), 1024, 400}, // all fit beside the machine's own
		{400, held(496, true), 1024, 400},
		{400, held(497, true), 1024, 271},
		{896, held(0, true), 1024, 896},
		{897, held(0, true), 1024, 768},
		{1000, held(0, true), 1024, 768},
		{1000, held(100, true), 1024, 668},
		{1000, held(900, true), 1024, 0},
		{1000, held(768, false), 1024, 768}, // those there take no more room
		{700, held(700, false), 1024, 700},
		{1000, held(0, true), 8192, 1000},
	} {
		if got := neighborRoom(ips[:c.ips], c.held, c.limit); got != c.want {
			t.Errorf("%d hosts, %d entries, limit %d: room for %d, want %d", c.ips, len(c.held), c.limit, got, c.want)
		}
	}
}

// NeighborsFit leaves the machine a quarter of the table and the spare the
// caller asks for, itself a quarter at most, and counts no address twice that
// has an entry already.
func TestNeighborsFit(t *testing.T) {
	ip := func(i int) net.IP { return net.IPv4(198, 18, byte(i>>8), byte(i)) }
	held := func(n int) map[string]bool {
		m := map[string]bool{}
		for i := range n {
			m[ip(i).String()] = true
		}
		return m
	}
	ips := func(from, n int) (out []net.IP) {
		for i := range n {
			out = append(out, ip(from+i))
		}
		return out
	}
	for _, c := range []struct {
		name        string
		ips         []net.IP
		spare, held int
		limit       int
		want        bool
	}{
		{"the last that fits", ips(5000, 16), 128, 624, 1024, true},
		{"one too many", ips(5000, 17), 128, 624, 1024, false},
		{"held already", ips(0, 640), 128, 1000, 1024, true},
		{"part of them held", ips(624, 32), 128, 640, 1024, false},
		{"no spare", ips(5000, 16), 0, 752, 1024, true},
		{"small table", ips(5000, 16), 128, 48, 128, true},
		{"small table full", ips(5000, 17), 128, 48, 128, false},
	} {
		if got := neighborsFit(c.ips, c.spare, held(c.held), c.limit); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
