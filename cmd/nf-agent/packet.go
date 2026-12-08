package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"net-finder/internal/agentproto"
)

// sighting is one host a packet or the neighbour table tells of.
type sighting struct {
	IP   net.IP
	MAC  net.HardwareAddr
	Via  string
	Name string
	// Reply is set for an ARP reply, which the sweep's answers are.
	Reply bool
}

const (
	etherARP  = 0x0806
	etherIPv4 = 0x0800
	etherIPv6 = 0x86dd

	portDHCPServer = 67
	portDHCPClient = 68
	portNBNS       = 137
	portMDNS       = 5353
	portLLMNR      = 5355
)

// parseFrame reads the hosts an Ethernet frame tells of. Nothing it returns
// shares memory with frame.
func parseFrame(frame []byte) []sighting {
	if len(frame) < 14 {
		return nil
	}
	src := net.HardwareAddr(frame[6:12])
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case etherARP:
		return parseARP(frame[14:])
	case etherIPv4:
		return parseIPv4(src, frame[14:])
	case etherIPv6:
		return parseIPv6(src, frame[14:])
	}
	return nil
}

// parseARP reads the sender of an ARP request or reply. A probe, which has
// no sender address yet, tells of nobody.
func parseARP(b []byte) []sighting {
	if len(b) < 28 {
		return nil
	}
	if binary.BigEndian.Uint16(b[0:2]) != 1 || binary.BigEndian.Uint16(b[2:4]) != etherIPv4 || b[4] != 6 || b[5] != 4 {
		return nil
	}
	op := binary.BigEndian.Uint16(b[6:8])
	if op != 1 && op != 2 {
		return nil
	}
	mac := net.HardwareAddr(b[8:14])
	ip := net.IP(b[14:18])
	if !usableMAC(mac) || !usableIP(ip) {
		return nil
	}
	return []sighting{{IP: cloneIP(ip), MAC: cloneMAC(mac), Via: agentproto.ViaARP, Reply: op == 2}}
}

func parseIPv4(srcMAC net.HardwareAddr, b []byte) []sighting {
	if len(b) < 20 || b[0]>>4 != 4 {
		return nil
	}
	ihl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if ihl < 20 || total < ihl || total > len(b) {
		return nil
	}
	// A fragment, or the first part of a fragmented datagram, does not
	// hold the whole message.
	if binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 {
		return nil
	}
	if b[9] != 17 {
		return nil
	}
	srcIP := net.IP(b[12:16])
	return parseUDP(srcIP, srcMAC, b[ihl:total])
}

func parseIPv6(srcMAC net.HardwareAddr, b []byte) []sighting {
	if len(b) < 40 || b[0]>>4 != 6 {
		return nil
	}
	end := 40 + int(binary.BigEndian.Uint16(b[4:6]))
	if end > len(b) {
		return nil
	}
	srcIP := net.IP(b[8:24])
	payload := b[40:end]
	switch b[6] {
	case 58:
		return parseNDP(srcIP, srcMAC, payload)
	case 17:
		return parseUDP(srcIP, srcMAC, payload)
	}
	return nil
}

// parseNDP reads a router advertisement, a neighbour solicitation or a
// neighbour advertisement. The host is the one that sent the frame.
func parseNDP(srcIP net.IP, srcMAC net.HardwareAddr, b []byte) []sighting {
	if len(b) < 4 || !usableMAC(srcMAC) {
		return nil
	}
	var ip net.IP
	switch b[0] {
	case 134, 135: // router advertisement, neighbour solicitation
		ip = srcIP
	case 136: // neighbour advertisement: the address it is about
		if len(b) < 24 {
			return nil
		}
		ip = b[8:24]
	default:
		return nil
	}
	if !usableIP(ip) {
		return nil
	}
	return []sighting{{IP: cloneIP(ip), MAC: cloneMAC(srcMAC), Via: agentproto.ViaNDP}}
}

func parseUDP(srcIP net.IP, srcMAC net.HardwareAddr, b []byte) []sighting {
	if len(b) < 8 {
		return nil
	}
	sport := binary.BigEndian.Uint16(b[0:2])
	dport := binary.BigEndian.Uint16(b[2:4])
	ulen := int(binary.BigEndian.Uint16(b[4:6]))
	if ulen < 8 || ulen > len(b) {
		return nil
	}
	p := b[8:ulen]
	switch {
	case sport == portDHCPClient && dport == portDHCPServer:
		return parseDHCP(p)
	case sport == portNBNS || dport == portNBNS:
		if srcIP.To4() == nil {
			return nil
		}
		return parseNBNS(srcIP, srcMAC, p)
	case sport == portMDNS:
		return parseDNSAnswers(srcIP, srcMAC, p, agentproto.ViaMDNS)
	case sport == portLLMNR:
		return parseDNSAnswers(srcIP, srcMAC, p, agentproto.ViaLLMNR)
	}
	return nil
}

// parseDHCP reads a client's request: its MAC, the address it has or asks
// for, and the host name it gives (option 12). A request with no address
// in it tells of nobody.
func parseDHCP(p []byte) []sighting {
	if len(p) < 240 || p[0] != 1 || p[1] != 1 || p[2] != 6 {
		return nil
	}
	if binary.BigEndian.Uint32(p[236:240]) != 0x63825363 {
		return nil
	}
	mac := net.HardwareAddr(p[28:34])
	var ip net.IP
	if ci := net.IP(p[12:16]); usableIP(ci) {
		ip = ci
	}
	name := ""
	for i := 240; i < len(p); {
		code := p[i]
		if code == 0 {
			i++
			continue
		}
		if code == 255 || i+1 >= len(p) {
			break
		}
		l := int(p[i+1])
		if i+2+l > len(p) {
			break
		}
		v := p[i+2 : i+2+l]
		switch code {
		case 12:
			name = cleanName(string(v))
		case 50:
			if l == 4 && ip == nil && usableIP(net.IP(v)) {
				ip = net.IP(v)
			}
		}
		i += 2 + l
	}
	if ip == nil || !usableMAC(mac) {
		return nil
	}
	return []sighting{{IP: cloneIP(ip), MAC: cloneMAC(mac), Via: agentproto.ViaDHCP, Name: name}}
}

// NetBIOS name service record types.
const (
	nbTypeNB     = 0x20
	nbTypeNBSTAT = 0x21
)

// parseNBNS reads a NetBIOS name registration or refresh, a positive
// answer to a name query, or the answer to a node status query. Group names
// and names other than a workstation's (suffix 0x00) or server's (0x20) are
// left out.
func parseNBNS(srcIP net.IP, srcMAC net.HardwareAddr, p []byte) []sighting {
	if len(p) < 12 {
		return nil
	}
	flags := binary.BigEndian.Uint16(p[2:4])
	response := flags&0x8000 != 0
	opcode := (flags >> 11) & 0x0f
	switch {
	case !response && (opcode == 5 || opcode == 8 || opcode == 9 || opcode == 15):
	case response && opcode == 0 && flags&0x0f == 0:
	default:
		return nil
	}
	qd := int(binary.BigEndian.Uint16(p[4:6]))
	rr := int(binary.BigEndian.Uint16(p[6:8])) + int(binary.BigEndian.Uint16(p[8:10])) + int(binary.BigEndian.Uint16(p[10:12]))
	pos := 12
	for i := 0; i < qd; i++ {
		_, _, next, ok := readNBName(p, pos)
		if !ok || next+4 > len(p) {
			return nil
		}
		pos = next + 4
	}
	var out []sighting
	for i := 0; i < rr; i++ {
		name, suffix, next, ok := readNBName(p, pos)
		if !ok || next+10 > len(p) {
			return out
		}
		typ := binary.BigEndian.Uint16(p[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(p[next+8 : next+10]))
		rd := next + 10
		if rd+rdlen > len(p) {
			return out
		}
		rdata := p[rd : rd+rdlen]
		pos = rd + rdlen
		switch typ {
		case nbTypeNB:
			if !nbHostName(name, suffix) {
				continue
			}
			for j := 0; j+6 <= len(rdata); j += 6 {
				if binary.BigEndian.Uint16(rdata[j:j+2])&0x8000 != 0 {
					continue // a group name
				}
				addr := net.IP(rdata[j+2 : j+6])
				if !usableIP(addr) {
					continue
				}
				s := sighting{IP: cloneIP(addr), Via: agentproto.ViaNBNS, Name: name}
				if addr.Equal(srcIP) && usableMAC(srcMAC) {
					s.MAC = cloneMAC(srcMAC)
				}
				out = append(out, s)
			}
		case nbTypeNBSTAT:
			if !response || !usableIP(srcIP) {
				continue
			}
			if n := nodeStatusName(rdata); n != "" {
				s := sighting{IP: cloneIP(srcIP), Via: agentproto.ViaNBNS, Name: n}
				if usableMAC(srcMAC) {
					s.MAC = cloneMAC(srcMAC)
				}
				out = append(out, s)
			}
		}
	}
	return out
}

func nbHostName(name string, suffix byte) bool {
	return name != "" && name != "*" && (suffix == 0x00 || suffix == 0x20)
}

// nodeStatusName picks the first unique workstation or server name out of
// the names a node status answer lists.
func nodeStatusName(rdata []byte) string {
	if len(rdata) < 1 {
		return ""
	}
	n := int(rdata[0])
	pos := 1
	for i := 0; i < n && pos+18 <= len(rdata); i++ {
		raw := rdata[pos : pos+15]
		suffix := rdata[pos+15]
		flags := binary.BigEndian.Uint16(rdata[pos+16 : pos+18])
		pos += 18
		name := cleanName(strings.TrimRight(string(raw), " \x00"))
		if flags&0x8000 == 0 && nbHostName(name, suffix) {
			return name
		}
	}
	return ""
}

// readNBName reads the NetBIOS name at pos (which may be a pointer to one
// earlier in the message) and returns its 15 characters, its suffix byte
// and where the next field starts.
func readNBName(p []byte, pos int) (name string, suffix byte, next int, ok bool) {
	if pos >= len(p) {
		return "", 0, 0, false
	}
	at := pos
	if p[pos]&0xc0 == 0xc0 {
		if pos+2 > len(p) {
			return "", 0, 0, false
		}
		next = pos + 2
		at = int(binary.BigEndian.Uint16(p[pos:pos+2]) & 0x3fff)
		if at >= pos || p[at]&0xc0 != 0 {
			return "", 0, 0, false
		}
	}
	if p[at] != 32 || at+1+32 > len(p) {
		return "", 0, 0, false
	}
	var raw [16]byte
	enc := p[at+1 : at+33]
	for i := range raw {
		hi, lo := enc[2*i]-'A', enc[2*i+1]-'A'
		if hi > 15 || lo > 15 {
			return "", 0, 0, false
		}
		raw[i] = hi<<4 | lo
	}
	// The scope, if any, follows as ordinary labels.
	end := at + 33
	for {
		if end >= len(p) {
			return "", 0, 0, false
		}
		l := int(p[end])
		if l == 0 {
			end++
			break
		}
		if l&0xc0 != 0 {
			return "", 0, 0, false
		}
		end += 1 + l
	}
	if next == 0 {
		next = end
	}
	return cleanName(strings.TrimRight(string(raw[:15]), " \x00")), raw[15], next, true
}

// parseDNSAnswers reads an mDNS or LLMNR answer. An address record is taken
// for a name that one of the records ties to the address the packet came
// from, so a host announcing its IPv6 address over IPv4 is still taken
// with the MAC it sent from, and an answer about another host is not. A
// PTR record answering a reverse lookup of the sender gives its name too.
func parseDNSAnswers(srcIP net.IP, srcMAC net.HardwareAddr, p []byte, via string) []sighting {
	var ps dnsmessage.Parser
	h, err := ps.Start(p)
	if err != nil || !h.Response || h.RCode != dnsmessage.RCodeSuccess {
		return nil
	}
	if err := ps.SkipAllQuestions(); err != nil {
		return nil
	}
	type addr struct {
		name string
		ip   net.IP
	}
	var addrs []addr
	own := map[string]bool{}
	ptrName := ""
	rev := reverseName(srcIP)
	read := func(hdr dnsmessage.ResourceHeader) error {
		owner := strings.ToLower(hdr.Name.String())
		switch hdr.Type {
		case dnsmessage.TypeA:
			r, err := ps.AResource()
			if err != nil {
				return err
			}
			addrs = append(addrs, addr{owner, net.IP(r.A[:])})
		case dnsmessage.TypeAAAA:
			r, err := ps.AAAAResource()
			if err != nil {
				return err
			}
			addrs = append(addrs, addr{owner, net.IP(r.AAAA[:])})
		case dnsmessage.TypePTR:
			r, err := ps.PTRResource()
			if err != nil {
				return err
			}
			if owner == rev && ptrName == "" {
				ptrName = cleanName(r.PTR.String())
			}
		default:
			return errSkip
		}
		return nil
	}
	for {
		hdr, err := ps.AnswerHeader()
		if err != nil {
			break
		}
		if err := read(hdr); err == errSkip {
			if ps.SkipAnswer() != nil {
				break
			}
		} else if err != nil {
			break
		}
	}
	if ps.SkipAllAuthorities() == nil {
		for {
			hdr, err := ps.AdditionalHeader()
			if err != nil {
				break
			}
			if err := read(hdr); err == errSkip {
				if ps.SkipAdditional() != nil {
					break
				}
			} else if err != nil {
				break
			}
		}
	}

	for _, a := range addrs {
		if a.ip.Equal(srcIP) {
			own[a.name] = true
		}
	}
	var out []sighting
	seen := map[string]bool{}
	mac := net.HardwareAddr(nil)
	if usableMAC(srcMAC) {
		mac = cloneMAC(srcMAC)
	}
	for _, a := range addrs {
		if !own[a.name] || !usableIP(a.ip) || seen[a.ip.String()] {
			continue
		}
		name := cleanName(a.name)
		if name == "" {
			continue
		}
		seen[a.ip.String()] = true
		out = append(out, sighting{IP: cloneIP(a.ip), MAC: mac, Via: via, Name: name})
	}
	if ptrName != "" && !seen[srcIP.String()] && usableIP(srcIP) {
		out = append(out, sighting{IP: cloneIP(srcIP), MAC: mac, Via: via, Name: ptrName})
	}
	return out
}

var errSkip = errors.New("skip")

// reverseName is the name a reverse lookup of ip asks for, lower case with
// the closing dot.
func reverseName(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", v4[3], v4[2], v4[1], v4[0])
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return ""
	}
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i := 15; i >= 0; i-- {
		b.WriteByte(hex[ip16[i]&0x0f])
		b.WriteByte('.')
		b.WriteByte(hex[ip16[i]>>4])
		b.WriteByte('.')
	}
	b.WriteString("ip6.arpa.")
	return b.String()
}

// cleanName makes a name fit to show: no closing dot, no ".local", no
// control characters, at most 253 bytes.
func cleanName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".")
	if len(s) > 6 && strings.EqualFold(s[len(s)-6:], ".local") {
		s = s[:len(s)-6]
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 253 {
		s = s[:253]
	}
	return s
}

// usableIP reports whether ip is an address a host can have: not the
// unspecified address, not loopback, not multicast or broadcast.
func usableIP(ip net.IP) bool {
	if len(ip) != 4 && len(ip) != 16 {
		return false
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
		return false
	}
	return true
}

// usableMAC reports whether mac is a single station's address.
func usableMAC(mac net.HardwareAddr) bool {
	if len(mac) != 6 || mac[0]&1 != 0 {
		return false
	}
	return mac[0]|mac[1]|mac[2]|mac[3]|mac[4]|mac[5] != 0
}

func cloneIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return append(net.IP(nil), v4...)
	}
	return append(net.IP(nil), ip...)
}

func cloneMAC(mac net.HardwareAddr) net.HardwareAddr {
	return append(net.HardwareAddr(nil), mac...)
}
