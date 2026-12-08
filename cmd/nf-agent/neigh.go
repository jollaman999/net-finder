package main

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
)

// neighEntry is one complete entry of the kernel's neighbour table. Dev is
// the interface name when the source gives one, Index its index when the
// source gives that instead.
type neighEntry struct {
	IP    net.IP
	MAC   net.HardwareAddr
	Dev   string
	Index int
}

// atfCom is the ARP flag of an entry that has a MAC (ATF_COM).
const atfCom = 0x02

// parseProcARP reads /proc/net/arp: a heading line, then
// "IP address  HW type  Flags  HW address  Mask  Device" a line. Entries
// still waiting for an answer are left out.
func parseProcARP(r io.Reader) []neighEntry {
	var out []neighEntry
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 6 {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil || flags&atfCom == 0 {
			continue
		}
		ip := net.ParseIP(f[0]).To4()
		mac, err := net.ParseMAC(f[3])
		if ip == nil || err != nil || !usableIP(ip) || !usableMAC(mac) {
			continue
		}
		out = append(out, neighEntry{IP: ip, MAC: mac, Dev: f[5]})
	}
	return out
}
