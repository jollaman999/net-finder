package collect

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"net-finder/internal/models"
)

// atfCom is the flag of an ARP entry that has a MAC (ATF_COM).
const atfCom = 0x02

// parseProcARP reads /proc/net/arp: a heading line, then
// "IP address  HW type  Flags  HW address  Mask  Device" a line. Entries
// still waiting for an answer are left out.
func parseProcARP(out string) []models.SSHObservation {
	var obs []models.SSHObservation
	for i, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 6 {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err != nil || flags&atfCom == 0 {
			continue
		}
		ip, ok := hostIP(f[0])
		mac, okMAC := hostMAC(f[3])
		if !ok || !ip.Is4() || !okMAC {
			continue
		}
		obs = append(obs, models.SSHObservation{IP: ip.String(), MAC: mac, Iface: f[5], Via: "neigh", OnLink: true})
	}
	return obs
}

// parseIPNeigh reads what `ip -6 neigh show` prints:
// "2001:db8::1 dev eth0 lladdr 00:00:5e:00:53:01 router REACHABLE" a line.
// Entries without a MAC (INCOMPLETE, FAILED) are left out.
func parseIPNeigh(out string) []models.SSHObservation {
	var obs []models.SSHObservation
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		ip, ok := hostIP(f[0])
		if !ok || !ip.Is6() {
			continue
		}
		var dev, mac string
		for i := 1; i+1 < len(f); i++ {
			switch f[i] {
			case "dev":
				dev = f[i+1]
			case "lladdr":
				mac = f[i+1]
			}
		}
		switch f[len(f)-1] {
		case "FAILED", "INCOMPLETE", "NOARP":
			continue
		}
		m, okMAC := hostMAC(mac)
		if !okMAC {
			continue
		}
		obs = append(obs, models.SSHObservation{IP: ip.String(), MAC: m, Iface: dev, Via: "neigh", OnLink: true})
	}
	return obs
}

// hostIP reads an address a host can have: not unspecified, loopback or
// multicast.
func hostIP(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	return ip, true
}

// hostMAC reads the MAC of one interface: six bytes, not all zero, not a
// group address.
func hostMAC(s string) (string, bool) {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 || hw[0]&1 != 0 {
		return "", false
	}
	zero := true
	for _, b := range hw {
		if b != 0 {
			zero = false
		}
	}
	if zero {
		return "", false
	}
	return strings.ToLower(hw.String()), true
}
