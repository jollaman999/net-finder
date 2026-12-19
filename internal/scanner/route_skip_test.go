package scanner

import (
	"net"
	"reflect"
	"strings"
	"testing"

	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/netutil"
)

func routedHostsScanner(t *testing.T) *Scanner {
	t.Helper()
	_, sn, _ := net.ParseCIDR("192.0.2.0/24")
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	return NewScanner(lo, net.ParseIP("192.0.2.5").To4(), nil, nil, net.HardwareAddr{2, 0, 0, 0, 0, 5}, []*net.IPNet{sn}, nil, models.IPModeIPv4, nil)
}

func fakeRoutes(t *testing.T, routes map[string]string) {
	t.Helper()
	t.Cleanup(netutil.SetEgressLookup(func(ips []net.IP) []string {
		out := make([]string, len(ips))
		for i, ip := range ips {
			out[i] = routes[ip.String()]
		}
		return out
	}))
}

var routedHosts = []models.HostEntry{
	{IP: "192.0.2.9", IPVersion: 4},
	{IP: "198.51.100.7", IPVersion: 4},
	{IP: "203.0.113.4", IPVersion: 4},
	{IP: "2001:db8::7", IPVersion: 6},
}

// A host the kernel routes out of an interface other than the scan's is
// left out of the service scan and not marked scanned; one whose route cannot
// be told stays in.
func TestNoteTargetsSkipsHostsRoutedOffTheScanInterface(t *testing.T) {
	s := routedHostsScanner(t)
	netutil.SetScanInterface("lo")
	t.Cleanup(func() { netutil.SetScanInterface("") })
	fakeRoutes(t, map[string]string{
		"192.0.2.9":    "lo",
		"198.51.100.7": "wg0",
		"203.0.113.4":  "",
		"2001:db8::7":  "wg0",
	})
	scanned := map[string]bool{}
	v4, v6 := s.noteTargets(routedHosts, scanned)
	if want := []string{"192.0.2.9", "203.0.113.4"}; !reflect.DeepEqual(v4, want) || len(v6) != 0 {
		t.Fatalf("targets = %v %v, want %v and no IPv6", v4, v6, want)
	}
	if want := map[string]bool{"192.0.2.9": true, "203.0.113.4": true}; !reflect.DeepEqual(scanned, want) {
		t.Fatalf("scanned = %v, want %v", scanned, want)
	}
}

// With no scan interface set every host is a target.
func TestNoteTargetsKeepsAllWithoutScanInterface(t *testing.T) {
	s := routedHostsScanner(t)
	netutil.SetScanInterface("")
	fakeRoutes(t, map[string]string{"198.51.100.7": "wg0", "2001:db8::7": "wg0"})
	v4, v6 := s.noteTargets(routedHosts, map[string]bool{})
	if want := []string{"192.0.2.9", "198.51.100.7", "203.0.113.4"}; !reflect.DeepEqual(v4, want) || !reflect.DeepEqual(v6, []string{"2001:db8::7"}) {
		t.Fatalf("targets = %v %v, want %v and 2001:db8::7", v4, v6, want)
	}
}

// The skip is logged once a pass with the first five addresses.
func TestNoteTargetsLogsSkippedHosts(t *testing.T) {
	s := routedHostsScanner(t)
	netutil.SetScanInterface("lo")
	t.Cleanup(func() { netutil.SetScanInterface("") })
	routes := map[string]string{}
	var hosts []models.HostEntry
	for i := 1; i <= 6; i++ {
		ip := net.IPv4(198, 51, 100, byte(i)).String()
		routes[ip] = "wg0"
		hosts = append(hosts, models.HostEntry{IP: ip, IPVersion: 4})
	}
	fakeRoutes(t, routes)
	buf := captureLog(t, logx.LevelInfo)

	if v4, v6 := s.noteTargets(hosts, map[string]bool{}); len(v4)+len(v6) != 0 {
		t.Fatalf("targets = %v %v, want none", v4, v6)
	}
	want := "service scan skips 6 hosts routed out of wg0, not lo: 198.51.100.1, 198.51.100.2, 198.51.100.3, 198.51.100.4, 198.51.100.5 ...\n"
	if got := buf.String(); !strings.HasSuffix(got, want) || strings.Count(got, "service scan skips") != 1 {
		t.Fatalf("log = %q, want one line ending %q", got, want)
	}
}
