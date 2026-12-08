// Package netdev reads the ARP and IPv6 neighbor tables of network devices
// over an interactive shell. It finds the prompt, tells which kind of device
// it is talking to, sends that device's commands and parses the answers.
//
// It works on any io.ReadWriter, normally an SSH shell channel with a pty,
// and knows nothing about how that channel was opened.
package netdev

import "errors"

// Vendor is a family of device command line interfaces. Devices in one family
// take the same commands and print the same table layouts.
type Vendor string

const (
	// CiscoIOS covers Cisco IOS, IOS-XE and NX-OS and the CLIs that copy
	// them closely enough, such as Arista EOS.
	CiscoIOS Vendor = "Cisco IOS"
	Junos    Vendor = "Junos"
	VRP      Vendor = "Huawei VRP"
	// Comware covers H3C and HPE Comware.
	Comware Vendor = "Comware"
	// ArubaOS covers HPE ArubaOS-Switch and the older ProCurve switches.
	ArubaOS  Vendor = "ArubaOS-Switch"
	RouterOS Vendor = "MikroTik RouterOS"
	Unknown  Vendor = "unknown"
)

// Neighbor is one entry of a device's ARP or IPv6 neighbor table.
type Neighbor struct {
	IP    string // canonical text form, IPv4 or IPv6
	MAC   string // lower case, aa:bb:cc:dd:ee:ff
	Iface string // interface as the device names it, empty if not shown
}

// ErrUnsupported is returned by Collect for a vendor it has no commands for.
var ErrUnsupported = errors.New("netdev: unsupported device")

// Commands returns the commands for v: setup turns the pager off and runs
// once per session, neighbors read the ARP and IPv6 neighbor tables.
// Unknown gets neither.
func Commands(v Vendor) (setup []string, neighbors []string) {
	switch v {
	case CiscoIOS:
		return []string{"terminal length 0"},
			[]string{"show ip arp", "show ipv6 neighbors"}
	case Junos:
		return []string{"set cli screen-length 0"},
			[]string{"show arp no-resolve", "show ipv6 neighbors"}
	case VRP:
		return []string{"screen-length 0 temporary"},
			[]string{"display arp", "display ipv6 neighbors"}
	case Comware:
		// Comware turns the pager off with "screen-length disable" and
		// wants a filter word after "display ipv6 neighbors".
		return []string{"screen-length disable"},
			[]string{"display arp", "display ipv6 neighbors all"}
	case ArubaOS:
		return []string{"no page"}, []string{"show arp"}
	case RouterOS:
		// RouterOS has no session wide pager switch; each print takes
		// without-paging instead.
		return nil, []string{
			"/ip arp print terse without-paging",
			"/ipv6 neighbor print terse without-paging",
		}
	}
	return nil, nil
}

// Collect reads the neighbor tables of a device already identified as v. The
// setup commands run on the first call for v in a session only; the
// neighbor commands run every time. Entries are returned in the order the
// device printed them, with repeats of the same IP and MAC dropped. On an
// error the entries read so far are returned with it.
func Collect(s *Session, v Vendor) ([]Neighbor, error) {
	setup, cmds := Commands(v)
	if len(cmds) == 0 {
		return nil, ErrUnsupported
	}
	if s.setupFor != v {
		for _, c := range setup {
			if _, err := s.Run(c); err != nil {
				return nil, err
			}
		}
		s.setupFor = v
	}
	seen := make(map[[2]string]bool)
	var all []Neighbor
	for _, c := range cmds {
		out, err := s.Run(c)
		if err != nil {
			return all, err
		}
		for _, n := range Parse(v, c, out) {
			k := [2]string{n.IP, n.MAC}
			if seen[k] {
				continue
			}
			seen[k] = true
			all = append(all, n)
		}
	}
	return all, nil
}
