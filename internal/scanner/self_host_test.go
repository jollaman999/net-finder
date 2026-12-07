package scanner

import (
	"net"
	"testing"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// The scanner does not answer its own ARP, so it used to be missing from
// the host list; it is listed like any other host, left out of the service
// scan.
func TestScannerListsItself(t *testing.T) {
	_, sn, _ := net.ParseCIDR("192.0.2.0/24")
	own := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x05}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	s := NewScanner(lo, net.ParseIP("192.0.2.5").To4(), nil, nil, own, []*net.IPNet{sn}, nil, models.IPModeIPv4, nil)

	arp := &protocol.ARPResult{Entries: map[string][]net.HardwareAddr{
		"192.0.2.9": {net.HardwareAddr{0x02, 0, 0, 0, 0, 0x09}},
	}}
	s.processARPResults(0, arp)

	hosts := s.GetHosts()
	var self *models.HostEntry
	for i := range hosts {
		if hosts[i].IP == "192.0.2.5" {
			self = &hosts[i]
		}
	}
	if len(hosts) != 2 || self == nil {
		t.Fatalf("hosts = %+v, want 192.0.2.9 and the scanner's 192.0.2.5", hosts)
	}
	if self.MAC != own.String() || self.Subnet != "192.0.2.0/24" || self.IPVersion != 4 {
		t.Fatalf("scanner's entry = %+v, want MAC %s, subnet 192.0.2.0/24, IPv4", *self, own)
	}

	v4, v6 := s.noteTargets(hosts, map[string]bool{})
	if len(v4) != 1 || v4[0] != "192.0.2.9" || len(v6) != 0 {
		t.Fatalf("service scan targets = %v %v, want only 192.0.2.9", v4, v6)
	}
}

// Outside every scanned subnet the scanner is not listed.
func TestScannerNotListedOutsideSubnets(t *testing.T) {
	_, sn, _ := net.ParseCIDR("198.51.100.0/24")
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	s := NewScanner(lo, net.ParseIP("192.0.2.5").To4(), nil, nil, net.HardwareAddr{2, 0, 0, 0, 0, 5}, []*net.IPNet{sn}, nil, models.IPModeIPv4, nil)
	if h, ok := s.selfHost(4); ok {
		t.Fatalf("selfHost = %+v, want none", h)
	}
}
