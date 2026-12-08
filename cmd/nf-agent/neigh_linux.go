package main

import (
	"encoding/binary"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// readNeigh6 dumps the kernel's IPv6 neighbour table over netlink. It
// takes no privilege.
func readNeigh6() ([]neighEntry, error) {
	b, err := syscall.NetlinkRIB(unix.RTM_GETNEIGH, unix.AF_INET6)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, err
	}
	var out []neighEntry
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWNEIGH {
			continue
		}
		if e, ok := parseNeighMsg(m.Data); ok {
			out = append(out, e)
		}
	}
	return out, nil
}

// parseNeighMsg reads one RTM_NEWNEIGH message body: an ndmsg, then route
// attributes. Entries that failed, are still waiting for an answer, or
// need no link address are left out.
func parseNeighMsg(b []byte) (neighEntry, bool) {
	if len(b) < unix.SizeofNdMsg {
		return neighEntry{}, false
	}
	family := b[0]
	index := int(int32(binary.NativeEndian.Uint32(b[4:8])))
	state := binary.NativeEndian.Uint16(b[8:10])
	if family != unix.AF_INET && family != unix.AF_INET6 {
		return neighEntry{}, false
	}
	if state&(unix.NUD_INCOMPLETE|unix.NUD_FAILED|unix.NUD_NOARP) != 0 || state == 0 {
		return neighEntry{}, false
	}
	e := neighEntry{Index: index}
	for a := b[unix.SizeofNdMsg:]; len(a) >= unix.SizeofRtAttr; {
		l := int(binary.NativeEndian.Uint16(a[0:2]))
		typ := binary.NativeEndian.Uint16(a[2:4])
		if l < unix.SizeofRtAttr || l > len(a) {
			break
		}
		v := a[unix.SizeofRtAttr:l]
		switch typ {
		case unix.NDA_DST:
			if len(v) == 4 || len(v) == 16 {
				e.IP = cloneIP(net.IP(v))
			}
		case unix.NDA_LLADDR:
			e.MAC = cloneMAC(net.HardwareAddr(v))
		}
		next := (l + unix.NLMSG_ALIGNTO - 1) &^ (unix.NLMSG_ALIGNTO - 1)
		if next > len(a) {
			break
		}
		a = a[next:]
	}
	if e.IP == nil || !usableIP(e.IP) || !usableMAC(e.MAC) {
		return neighEntry{}, false
	}
	return e, true
}
