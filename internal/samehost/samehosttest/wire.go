// Package samehosttest is a fake wire for tests of the same-host check: it
// answers each SYN as the host behind the MAC the frame is addressed to
// would, and keeps every frame written to it.
package samehosttest

import (
	"encoding/binary"
	"net"
	"slices"
	"sync"
	"time"

	"net-finder/internal/samehost"
)

// Target is a host behind the wire: a 1000 Hz timestamp clock started at
// Offset, its open ports, and the MAC its replies leave from (nil: the MAC
// the probe went to, as for a NIC of its own).
type Target struct {
	Offset    uint32
	Open      map[uint16]bool
	ReplyFrom net.HardwareAddr
}

// Wire stands in for the socket of a check. It is a samehost.Socket.
type Wire struct {
	mu      sync.Mutex
	targets map[string]*Target
	start   time.Time
	written [][]byte
	syns    int
	replies chan []byte
}

// New returns a wire with the hosts in targets, by MAC in lower case.
func New(targets map[string]*Target) *Wire {
	return &Wire{targets: targets, start: time.Now(), replies: make(chan []byte, 64)}
}

func (w *Wire) WritePacket(f []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.written = append(w.written, slices.Clone(f))
	tcp := f[34:]
	if tcp[13] != 0x02 {
		return nil
	}
	w.syns++
	to := net.HardwareAddr(slices.Clone(f[0:6]))
	ours := net.HardwareAddr(slices.Clone(f[6:12]))
	src, dst := net.IP(slices.Clone(f[26:30])), net.IP(slices.Clone(f[30:34]))
	sport, dport := binary.BigEndian.Uint16(tcp[0:]), binary.BigEndian.Uint16(tcp[2:])
	ack := binary.BigEndian.Uint32(tcp[4:]) + 1
	tg := w.targets[to.String()]
	if tg == nil {
		return nil
	}
	from := to
	if tg.ReplyFrom != nil {
		from = tg.ReplyFrom
	}
	var buf [40]byte
	var seg []byte
	if tg.Open[dport] {
		seg = samehost.BuildSYNTS(dst, src, dport, sport, 777, tg.Offset+uint32(time.Since(w.start).Milliseconds()), buf[:])
		seg[13] = 0x12
	} else {
		seg = samehost.BuildRST(dst, src, dport, sport, 0, buf[:20])
		seg[13] = 0x14
	}
	binary.BigEndian.PutUint32(seg[8:], ack)
	w.replies <- samehost.Frame(from, ours, dst, src, seg)
	return nil
}

func (w *Wire) ReadPacket() ([]byte, error) {
	select {
	case f := <-w.replies:
		return f, nil
	case <-time.After(20 * time.Millisecond):
		return nil, nil
	}
}

func (w *Wire) Close() {}

// SYNs is how many SYNs were written.
func (w *Wire) SYNs() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.syns
}

// Frames is how many frames were written in all.
func (w *Wire) Frames() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.written)
}

// SentTo counts the frames written to mac, and the SYNs among them.
func (w *Wire) SentTo(mac string) (frames, syns int) {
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
