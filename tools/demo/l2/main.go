// Command l2 is what the hosts of the demo network say on the wire besides
// their own services: HSRP hellos, CDP and LLDP announcements, a NetBIOS and
// an mDNS name, ARP announcements and, on the host that plays the attacker,
// ARP replies that claim an address of another host. It runs inside the demo
// containers only and sends on the one interface it is given.
package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"strings"
	"syscall"
	"time"
)

type config struct {
	iface    string
	interval time.Duration

	hsrp string

	cdpID       string
	cdpPlatform string
	cdpPort     string
	cdpVersion  string

	lldpName string
	lldpDesc string
	lldpPort string
	lldpDst  string

	netbios string
	mdns    string

	announce bool
	claim    string
}

func main() {
	var cfg config

	flag.StringVar(&cfg.iface, "iface", "eth0", "interface to send on")
	flag.DurationVar(&cfg.interval, "interval", 3*time.Second, "how often every announcement is sent")
	flag.StringVar(&cfg.hsrp, "hsrp", "", "send HSRPv1 hellos: group:priority:active|standby:virtual-ip")
	flag.StringVar(&cfg.cdpID, "cdp-id", "", "send CDP with this device ID")
	flag.StringVar(&cfg.cdpPlatform, "cdp-platform", "", "CDP platform")
	flag.StringVar(&cfg.cdpPort, "cdp-port", "", "CDP port ID")
	flag.StringVar(&cfg.cdpVersion, "cdp-version", "", "CDP software version")
	flag.StringVar(&cfg.lldpName, "lldp-name", "", "send LLDP with this system name")
	flag.StringVar(&cfg.lldpDesc, "lldp-desc", "", "LLDP system description")
	flag.StringVar(&cfg.lldpPort, "lldp-port", "", "LLDP port ID")
	flag.StringVar(&cfg.lldpDst, "lldp-dst", "01:80:c2:00:00:0e", "destination MAC of the LLDP frames")
	flag.StringVar(&cfg.netbios, "netbios", "", "answer NetBIOS node status queries with this name")
	flag.StringVar(&cfg.mdns, "mdns", "", "answer unicast mDNS reverse lookups with this name (.local is added)")
	flag.BoolVar(&cfg.announce, "announce", false, "send an ARP announcement of the own address every interval")
	flag.StringVar(&cfg.claim, "claim", "", "send ARP replies that say this address is at the own MAC")
	flag.Parse()

	if err := run(cfg); err != nil {
		log.Fatal(err)
	}
}

type link struct {
	fd    int
	index int
	mac   net.HardwareAddr
	ip    net.IP
}

func openLink(name string) (*link, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}

	l := &link{index: ifi.Index, mac: ifi.HardwareAddr}

	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, err
	}

	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			l.ip = n.IP.To4()

			break
		}
	}

	if l.ip == nil {
		return nil, fmt.Errorf("%s has no IPv4 address", name)
	}

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("opening a packet socket: %w", err)
	}

	l.fd = fd

	return l, nil
}

func htons(v uint16) uint16 {
	return v<<8 | v>>8
}

func (l *link) send(frame []byte) error {
	addr := &syscall.SockaddrLinklayer{Ifindex: l.index, Halen: 6}
	copy(addr.Addr[:], frame[:6])

	return syscall.Sendto(l.fd, frame, 0, addr)
}

func run(cfg config) error {
	l, err := openLink(cfg.iface)
	if err != nil {
		return err
	}

	var frames []func() ([]byte, error)

	if cfg.hsrp != "" {
		f, err := hsrpFrame(l, cfg.hsrp)
		if err != nil {
			return err
		}

		frames = append(frames, func() ([]byte, error) { return f, nil })
	}

	if cfg.cdpID != "" {
		f := cdpFrame(l, cfg)
		frames = append(frames, func() ([]byte, error) { return f, nil })
	}

	if cfg.lldpName != "" {
		f, err := lldpFrame(l, cfg)
		if err != nil {
			return err
		}

		frames = append(frames, func() ([]byte, error) { return f, nil })
	}

	if cfg.announce {
		f := arpFrame(l.mac, l.mac, 1, l.ip, l.ip)
		frames = append(frames, func() ([]byte, error) { return f, nil })
	}

	if cfg.claim != "" {
		ip := net.ParseIP(cfg.claim).To4()
		if ip == nil {
			return fmt.Errorf("-claim %q is not an IPv4 address", cfg.claim)
		}

		f := arpFrame(l.mac, l.mac, 2, ip, ip)
		frames = append(frames, func() ([]byte, error) { return f, nil })
	}

	errs := make(chan error, 2)

	if cfg.netbios != "" {
		go func() { errs <- serveNetBIOS(cfg.netbios, l.mac) }()
	}

	if cfg.mdns != "" {
		go func() { errs <- serveMDNS(cfg.mdns + ".local") }()
	}

	if len(frames) == 0 && cfg.netbios == "" && cfg.mdns == "" {
		return errors.New("nothing to send: give at least one of -hsrp, -cdp-id, -lldp-name, -netbios, -mdns, -announce, -claim")
	}

	tick := time.NewTicker(cfg.interval)
	defer tick.Stop()

	for {
		for _, next := range frames {
			f, err := next()
			if err != nil {
				return err
			}

			if err := l.send(f); err != nil {
				log.Printf("send: %v", err)
			}
		}

		select {
		case err := <-errs:
			return err
		case <-tick.C:
		}
	}
}

func ethernet(dst, src net.HardwareAddr, etherType uint16, payload []byte) []byte {
	f := make([]byte, 14, 14+len(payload))
	copy(f[0:6], dst)
	copy(f[6:12], src)
	binary.BigEndian.PutUint16(f[12:14], etherType)

	return append(f, payload...)
}

func checksum(b []byte) uint16 {
	var sum uint32

	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}

	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}

	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}

	return ^uint16(sum)
}

// udp4 is an IPv4 packet with a UDP datagram in it. The UDP checksum is left
// at zero, which IPv4 allows.
func udp4(src, dst net.IP, port uint16, payload []byte) []byte {
	p := make([]byte, 28+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8] = 1
	p[9] = syscall.IPPROTO_UDP
	copy(p[12:16], src)
	copy(p[16:20], dst)
	binary.BigEndian.PutUint16(p[10:12], checksum(p[:20]))
	binary.BigEndian.PutUint16(p[20:22], port)
	binary.BigEndian.PutUint16(p[22:24], port)
	binary.BigEndian.PutUint16(p[24:26], uint16(8+len(payload)))
	copy(p[28:], payload)

	return p
}

// hsrpFrame is an HSRPv1 hello to the all-routers group. The active router sends it from
// the virtual MAC of the group, as Cisco routers do; the standby from its own.
func hsrpFrame(l *link, spec string) ([]byte, error) {
	parts := strings.Split(spec, ":")
	if len(parts) != 4 {
		return nil, fmt.Errorf("-hsrp %q: want group:priority:active|standby:virtual-ip", spec)
	}

	var group, priority int
	if _, err := fmt.Sscanf(parts[0]+" "+parts[1], "%d %d", &group, &priority); err != nil {
		return nil, fmt.Errorf("-hsrp %q: %w", spec, err)
	}

	vip := net.ParseIP(parts[3]).To4()
	if vip == nil {
		return nil, fmt.Errorf("-hsrp %q: %q is not an IPv4 address", spec, parts[3])
	}

	src := l.mac
	state := byte(8)

	switch parts[2] {
	case "active":
		state = 16
		src = net.HardwareAddr{0x00, 0x00, 0x0c, 0x07, 0xac, byte(group)}
	case "standby":
	default:
		return nil, fmt.Errorf("-hsrp %q: the state is active or standby", spec)
	}

	hello := make([]byte, 20)
	hello[2] = state
	hello[3] = 3
	hello[4] = 10
	hello[5] = byte(priority)
	hello[6] = byte(group)
	copy(hello[8:16], "cisco")
	copy(hello[16:20], vip)

	group224 := net.IPv4(224, 0, 0, 2).To4()

	return ethernet(net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x02}, src, 0x0800,
		udp4(l.ip, group224, 1985, hello)), nil
}

func cdpTLV(t uint16, v []byte) []byte {
	b := make([]byte, 4, 4+len(v))
	binary.BigEndian.PutUint16(b[0:2], t)
	binary.BigEndian.PutUint16(b[2:4], uint16(4+len(v)))

	return append(b, v...)
}

// cdpFrame is a CDPv2 announcement in an 802.3 frame with LLC and SNAP
// headers, to 01:00:0c:cc:cc:cc.
func cdpFrame(l *link, cfg config) []byte {
	addr := []byte{0, 0, 0, 1, 1, 1, 0xcc, 0, 4}
	addr = append(addr, l.ip...)

	body := []byte{2, 180, 0, 0}
	body = append(body, cdpTLV(0x0001, []byte(cfg.cdpID))...)
	body = append(body, cdpTLV(0x0002, addr)...)
	body = append(body, cdpTLV(0x0003, []byte(cfg.cdpPort))...)
	body = append(body, cdpTLV(0x0004, []byte{0, 0, 0, 0x29})...)
	body = append(body, cdpTLV(0x0005, []byte(cfg.cdpVersion))...)
	body = append(body, cdpTLV(0x0006, []byte(cfg.cdpPlatform))...)
	body = append(body, cdpTLV(0x000a, []byte{0, 1})...)
	binary.BigEndian.PutUint16(body[2:4], checksum(body))

	llc := append([]byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}, body...)

	return ethernet(net.HardwareAddr{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, l.mac, uint16(len(llc)), llc)
}

func lldpTLV(t int, v []byte) []byte {
	b := make([]byte, 2, 2+len(v))
	binary.BigEndian.PutUint16(b, uint16(t)<<9|uint16(len(v)))

	return append(b, v...)
}

func lldpFrame(l *link, cfg config) ([]byte, error) {
	dst, err := net.ParseMAC(cfg.lldpDst)
	if err != nil {
		return nil, fmt.Errorf("-lldp-dst: %w", err)
	}

	mgmt := []byte{5, 1}
	mgmt = append(mgmt, l.ip...)
	mgmt = append(mgmt, 2, 0, 0, 0, byte(l.index), 0)

	body := lldpTLV(1, append([]byte{4}, l.mac...))
	body = append(body, lldpTLV(2, append([]byte{5}, cfg.lldpPort...))...)
	body = append(body, lldpTLV(3, []byte{0, 120})...)
	body = append(body, lldpTLV(5, []byte(cfg.lldpName))...)
	body = append(body, lldpTLV(6, []byte(cfg.lldpDesc))...)
	body = append(body, lldpTLV(8, mgmt)...)
	body = append(body, lldpTLV(0, nil)...)

	return ethernet(dst, l.mac, 0x88cc, body), nil
}

func arpFrame(eth, sender net.HardwareAddr, op uint16, senderIP, targetIP net.IP) []byte {
	a := make([]byte, 28)
	binary.BigEndian.PutUint16(a[0:2], 1)
	binary.BigEndian.PutUint16(a[2:4], 0x0800)
	a[4] = 6
	a[5] = 4
	binary.BigEndian.PutUint16(a[6:8], op)
	copy(a[8:14], sender)
	copy(a[14:18], senderIP)
	copy(a[24:28], targetIP)

	broadcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	return ethernet(broadcast, eth, 0x0806, a)
}

// serveNetBIOS answers node status queries (UDP 137) with one unique
// workstation name.
func serveNetBIOS(name string, mac net.HardwareAddr) error {
	conn, err := net.ListenPacket("udp4", ":137")
	if err != nil {
		return err
	}
	defer conn.Close()

	buf := make([]byte, 1500)

	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}

		resp := netbiosReply(buf[:n], name, mac)
		if resp == nil {
			continue
		}

		if _, err := conn.WriteTo(resp, from); err != nil {
			log.Printf("netbios: %v", err)
		}
	}
}

// serveMDNS answers PTR queries sent straight to UDP 5353 with name, the way a
// responder answers a query that asks for a unicast reply.
func serveMDNS(name string) error {
	conn, err := net.ListenPacket("udp", ":5353")
	if err != nil {
		return err
	}
	defer conn.Close()

	target := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(name, ".") {
		target = append(target, byte(len(label)))
		target = append(target, label...)
	}

	target = append(target, 0)

	buf := make([]byte, 1500)

	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}

		resp := mdnsReply(buf[:n], target)
		if resp == nil {
			continue
		}

		if _, err := conn.WriteTo(resp, from); err != nil {
			log.Printf("mdns: %v", err)
		}
	}
}

// netbiosReply is the answer to a node status query, or nil when query is not
// one.
func netbiosReply(query []byte, name string, mac net.HardwareAddr) []byte {
	if len(query) < 50 {
		return nil
	}

	resp := make([]byte, 0, 128)
	resp = append(resp, query[0], query[1], 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0)
	resp = append(resp, query[12:46]...)
	resp = append(resp, 0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0)

	entry := []byte(fmt.Sprintf("%-15.15s", strings.ToUpper(name)))
	entry = append(entry, 0x00, 0x04, 0x00)

	data := append([]byte{1}, entry...)
	data = append(data, mac...)
	data = append(data, make([]byte, 40)...)

	resp = binary.BigEndian.AppendUint16(resp, uint16(len(data)))

	return append(resp, data...)
}

// mdnsReply is the answer to a PTR query with the encoded name target, or nil
// when query is not a PTR query with one question.
func mdnsReply(query, target []byte) []byte {
	n := len(query)
	if n < 17 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return nil
	}

	end := 12
	for end < n && query[end] != 0 {
		end += int(query[end]) + 1
	}

	end += 5
	if end > n || binary.BigEndian.Uint16(query[end-4:end-2]) != 12 {
		return nil
	}

	resp := append([]byte{query[0], query[1], 0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 0}, query[12:end]...)
	resp = append(resp, 0xc0, 0x0c, 0, 12, 0, 1, 0, 0, 0, 120)
	resp = binary.BigEndian.AppendUint16(resp, uint16(len(target)))

	return append(resp, target...)
}
