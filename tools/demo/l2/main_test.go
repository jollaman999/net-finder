package main

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func testLink() *link {
	return &link{
		index: 2,
		mac:   net.HardwareAddr{0x00, 0x00, 0x0c, 0x9f, 0x10, 0x02},
		ip:    net.IPv4(198, 51, 100, 2).To4(),
	}
}

func TestHSRPFrame(t *testing.T) {
	f, err := hsrpFrame(testLink(), "10:110:active:198.51.100.253")
	if err != nil {
		t.Fatal(err)
	}

	if got := net.HardwareAddr(f[6:12]).String(); got != "00:00:0c:07:ac:0a" {
		t.Errorf("source MAC = %s, want the virtual MAC of group 10", got)
	}

	ip := f[14:]
	if got, want := net.IP(ip[16:20]), net.IPv4(224, 0, 0, 2); !got.Equal(want) {
		t.Errorf("destination = %s, want %s", got, want)
	}

	if checksum(ip[:20]) != 0 {
		t.Error("the IPv4 header checksum does not add up")
	}

	hello := ip[28:]
	if hello[2] != 16 || hello[5] != 110 || hello[6] != 10 {
		t.Errorf("state %d priority %d group %d, want 16 110 10", hello[2], hello[5], hello[6])
	}

	if got := net.IP(hello[16:20]).String(); got != "198.51.100.253" {
		t.Errorf("virtual IP = %s, want 198.51.100.253", got)
	}

	if _, err := hsrpFrame(testLink(), "10:110:listen:198.51.100.253"); err == nil {
		t.Error("an unknown state was accepted")
	}
}

func TestCDPFrame(t *testing.T) {
	f := cdpFrame(testLink(), config{cdpID: "core-sw01.lab", cdpPort: "Gi1/0/1", cdpPlatform: "cisco", cdpVersion: "17"})

	if got := int(binary.BigEndian.Uint16(f[12:14])); got != len(f)-14 {
		t.Errorf("802.3 length = %d, want %d", got, len(f)-14)
	}

	body := f[22:]
	if checksum(body) != 0 {
		t.Error("the CDP checksum does not add up")
	}

	values := map[uint16]string{}
	for pos := 4; pos+4 <= len(body); {
		typ := binary.BigEndian.Uint16(body[pos:])
		size := int(binary.BigEndian.Uint16(body[pos+2:]))
		values[typ] = string(body[pos+4 : pos+size])
		pos += size
	}

	if values[0x0001] != "core-sw01.lab" || values[0x0003] != "Gi1/0/1" {
		t.Errorf("device ID %q port %q", values[0x0001], values[0x0003])
	}
}

func TestLLDPFrame(t *testing.T) {
	f, err := lldpFrame(testLink(), config{lldpName: "ap-lobby", lldpDesc: "UniFi", lldpPort: "eth0", lldpDst: "ff:ff:ff:ff:ff:ff"})
	if err != nil {
		t.Fatal(err)
	}

	if binary.BigEndian.Uint16(f[12:14]) != 0x88cc {
		t.Fatal("not an LLDP frame")
	}

	names := map[int]string{}
	for pos := 14; pos+2 <= len(f); {
		head := binary.BigEndian.Uint16(f[pos:])
		typ, size := int(head>>9), int(head&0x1ff)
		if typ == 0 {
			break
		}
		names[typ] = string(f[pos+2 : pos+2+size])
		pos += 2 + size
	}

	if names[5] != "ap-lobby" {
		t.Errorf("system name = %q, want ap-lobby", names[5])
	}

	if names[1] != "\x04"+string(testLink().mac) {
		t.Errorf("chassis ID = %x, want the MAC", names[1])
	}
}

// TestNetBIOSReply reads the reply the way net-finder's resolveNetBIOS does.
func TestNetBIOSReply(t *testing.T) {
	query := make([]byte, 50)
	query[0], query[1] = 0x13, 0x37
	query[12] = 0x20
	query[13], query[14] = 'C', 'K'
	for i := 1; i < 16; i++ {
		query[13+i*2], query[14+i*2] = 'A', 'A'
	}
	binary.BigEndian.PutUint16(query[46:48], 0x21)
	binary.BigEndian.PutUint16(query[48:50], 1)

	resp := netbiosReply(query, "printer-2f", testLink().mac)
	if len(resp) < 57 || resp[0] != 0x13 || resp[1] != 0x37 {
		t.Fatalf("reply %x", resp)
	}

	pos := 12
	for resp[pos] != 0 {
		pos += int(resp[pos]) + 1
	}
	pos += 1 + 10

	if resp[pos] != 1 {
		t.Fatalf("%d names, want 1", resp[pos])
	}

	entry := resp[pos+1 : pos+19]
	if got := strings.TrimSpace(string(entry[:15])); got != "PRINTER-2F" {
		t.Errorf("name = %q, want PRINTER-2F", got)
	}

	if entry[15] != 0 || binary.BigEndian.Uint16(entry[16:18])&0x8000 != 0 {
		t.Error("the name is not a unique workstation name")
	}

	if netbiosReply(query[:20], "x", testLink().mac) != nil {
		t.Error("a short packet got a reply")
	}
}

func TestMDNSReply(t *testing.T) {
	query := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range []string{"22", "100", "51", "198", "in-addr", "arpa"} {
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = append(query, 0, 0, 12, 0x80, 1)

	target := []byte{9}
	target = append(target, "lobby-cam"...)
	target = append(target, 5)
	target = append(target, "local"...)
	target = append(target, 0)

	resp := mdnsReply(query, target)
	if resp == nil {
		t.Fatal("no reply to a PTR query")
	}

	if binary.BigEndian.Uint16(resp[6:8]) != 1 {
		t.Fatal("the reply has no answer")
	}

	answer := resp[len(query):]
	if binary.BigEndian.Uint16(answer[2:4]) != 12 {
		t.Errorf("answer type %d, want PTR", binary.BigEndian.Uint16(answer[2:4]))
	}

	if string(answer[12:]) != string(target) {
		t.Errorf("answer %q, want %q", answer[12:], target)
	}

	query[len(query)-3] = 1
	if mdnsReply(query, target) != nil {
		t.Error("an A query got a PTR reply")
	}
}
