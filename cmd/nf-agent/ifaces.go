package main

import (
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"net-finder/internal/agentproto"
	"net-finder/internal/ifclass"
)

// sysNet is where the interfaces are looked up in sysfs; tests replace it.
var sysNet = ifclass.Root

// ifaceInfo is one interface that is up, other than loopback.
type ifaceInfo struct {
	Name  string
	Index int
	MAC   net.HardwareAddr
	Nets  []*net.IPNet
	// Port is set for a port of a bridge or a link of a bond. Frames on it
	// are seen again on the bridge or bond.
	Port bool
}

// ifaceSet is the target's own interfaces at one moment.
type ifaceSet struct {
	list    []ifaceInfo
	byIndex map[int]*ifaceInfo
	byName  map[string]*ifaceInfo
	own     map[string]bool // the target's own addresses
	// internal names the interfaces that only lead inside the target
	// (ifclass.Internal). They are left out of list, and no host seen on
	// one is sent.
	internal map[string]bool
}

func newIfaceSet(list []ifaceInfo) *ifaceSet {
	s := &ifaceSet{list: list, byIndex: map[int]*ifaceInfo{}, byName: map[string]*ifaceInfo{}, own: map[string]bool{}, internal: map[string]bool{}}
	for i := range s.list {
		f := &s.list[i]
		s.byIndex[f.Index] = f
		s.byName[f.Name] = f
		for _, n := range f.Nets {
			s.own[n.IP.String()] = true
		}
	}
	return s
}

// readIfaces lists the interfaces that are up, other than loopback, those
// that only lead inside the target and the ports of those.
func readIfaces() (*ifaceSet, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	internal := map[string]bool{}
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagLoopback == 0 {
			if in, _ := ifclass.Internal(sysNet, ifi.Name); in {
				internal[ifi.Name] = true
			}
		}
	}
	var list []ifaceInfo
	for _, ifi := range ifs {
		if internal[master(ifi.Name)] {
			// A port of such a bridge: a host seen on it is not sent either.
			internal[ifi.Name] = true
		}
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if internal[ifi.Name] {
			continue
		}
		f := ifaceInfo{Name: ifi.Name, Index: ifi.Index, Port: isPort(ifi.Name)}
		if len(ifi.HardwareAddr) == 6 {
			f.MAC = ifi.HardwareAddr
		}
		addrs, err := ifi.Addrs()
		if err == nil {
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok {
					if v4 := n.IP.To4(); v4 != nil {
						n = &net.IPNet{IP: v4, Mask: n.Mask}
					}
					f.Nets = append(f.Nets, n)
				}
			}
		}
		list = append(list, f)
	}
	s := newIfaceSet(list)
	s.internal = internal
	return s, nil
}

// master is the name of the bridge or bond the interface named name is a
// port of, or "".
func master(name string) string {
	link, err := os.Readlink(filepath.Join(sysNet, name, "master"))
	if err != nil {
		return ""
	}
	return filepath.Base(link)
}

// isPort reports whether the interface named name is a bridge port or a
// bond link, as /sys/class/net shows.
func isPort(name string) bool {
	for _, d := range []string{"brport", "bonding_slave"} {
		if _, err := os.Stat("/sys/class/net/" + name + "/" + d); err == nil {
			return true
		}
	}
	return false
}

// events are the iface events that describe the set.
func (s *ifaceSet) events() []agentproto.Event {
	var out []agentproto.Event
	for _, f := range s.list {
		e := agentproto.Iface{Name: f.Name}
		if f.MAC != nil {
			e.MAC = f.MAC.String()
		}
		for _, n := range f.Nets {
			e.Addrs = append(e.Addrs, n.String())
		}
		out = append(out, agentproto.Event{Type: agentproto.TypeIface, Iface: &e})
	}
	return out
}

// key is a text that changes when anything events says changes.
func (s *ifaceSet) key() string {
	var parts []string
	for _, e := range s.events() {
		parts = append(parts, e.Iface.Name+" "+e.Iface.MAC+" "+strings.Join(e.Iface.Addrs, ","))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

// onLink reports whether ip is inside one of the subnets of the interface
// named dev, or of any interface when dev is not one of them. An IPv6
// link-local address is on the link it was seen on.
func (s *ifaceSet) onLink(ip net.IP, dev string) bool {
	if f, ok := s.byName[dev]; ok {
		if ip.To4() == nil && ip.IsLinkLocalUnicast() {
			return true
		}
		return netsContain(f.Nets, ip)
	}
	for _, f := range s.list {
		if netsContain(f.Nets, ip) {
			return true
		}
	}
	return false
}

func netsContain(nets []*net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// name is the name of the interface with this index, or "".
func (s *ifaceSet) name(index int) string {
	if f, ok := s.byIndex[index]; ok {
		return f.Name
	}
	return ""
}
