package main

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"time"
)

// buildARPRequest is a broadcast ARP request from srcMAC/srcIP asking who
// has dstIP, padded to the 60 bytes of a minimal Ethernet frame.
func buildARPRequest(srcMAC net.HardwareAddr, srcIP, dstIP net.IP) []byte {
	f := make([]byte, 60)
	copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:14], etherARP)
	a := f[14:]
	binary.BigEndian.PutUint16(a[0:2], 1) // Ethernet
	binary.BigEndian.PutUint16(a[2:4], etherIPv4)
	a[4], a[5] = 6, 4
	binary.BigEndian.PutUint16(a[6:8], 1) // request
	copy(a[8:14], srcMAC)
	copy(a[14:18], srcIP.To4())
	copy(a[24:28], dstIP.To4())
	return f
}

// buildNBStatQuery is a NetBIOS node status query for the wildcard name,
// which every NetBIOS host answers with the names it holds.
func buildNBStatQuery(id uint16) []byte {
	q := make([]byte, 50)
	binary.BigEndian.PutUint16(q[0:2], id)
	binary.BigEndian.PutUint16(q[4:6], 1) // one question
	q[12] = 32
	var name [16]byte
	name[0] = '*'
	for i, c := range name {
		q[13+2*i] = 'A' + c>>4
		q[14+2*i] = 'A' + c&0x0f
	}
	binary.BigEndian.PutUint16(q[46:48], nbTypeNBSTAT)
	binary.BigEndian.PutUint16(q[48:50], 1) // IN
	return q
}

// buildMDNSReverseQuery asks for the PTR record of ip, with the bit that
// asks for the answer to come back by unicast.
func buildMDNSReverseQuery(ip net.IP) []byte {
	name := reverseName(ip)
	if name == "" {
		return nil
	}
	q := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(q[4:6], 1) // one question
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, 12)     // PTR
	q = binary.BigEndian.AppendUint16(q, 0x8001) // IN, unicast answer
	return q
}

// sweepRange is the addresses of the IPv4 subnet n an ARP sweep goes to:
// all but the network and broadcast addresses (both of a /31). A subnet
// whose prefix is shorter than maxPrefix, an IPv6 one and a /32 are not
// swept.
func sweepRange(n *net.IPNet, maxPrefix int) (first, last uint32, ok bool) {
	ip4 := n.IP.To4()
	ones, bits := n.Mask.Size()
	if ip4 == nil || bits != 32 || ones < maxPrefix || ones >= 32 {
		return 0, 0, false
	}
	mask := uint32(0xffffffff) << (32 - ones)
	base := binary.BigEndian.Uint32(ip4) & mask
	top := base | ^mask
	if ones == 31 {
		return base, top, true
	}
	return base + 1, top - 1, true
}

func uint32IP(v uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, v)
	return ip
}

// limiter spaces sends out to a rate a second. The rate is given with each
// send so a new Config takes effect on the next one.
type limiter struct {
	mu   sync.Mutex
	next time.Time
}

// reserve takes the next send slot and says how long to wait for it. Time
// left idle is not saved up for a burst.
func (l *limiter) reserve(now time.Time, rate int) time.Duration {
	if rate < 1 {
		rate = 1
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.next.Before(now) {
		l.next = now
	}
	wait := l.next.Sub(now)
	l.next = l.next.Add(time.Second / time.Duration(rate))
	return wait
}

// wait blocks until the next send slot, or returns false when done closes.
func (l *limiter) wait(done <-chan struct{}, rate int) bool {
	d := l.reserve(time.Now(), rate)
	if d <= 0 {
		select {
		case <-done:
			return false
		default:
			return true
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
		return false
	case <-t.C:
		return true
	}
}
