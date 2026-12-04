package scanner

import (
	"testing"
	"time"

	"net-finder/internal/models"
)

// An IP whose lookup came back empty is not looked up again on the next call,
// only after hostnameRetry.
func TestResolveHostnamesSkipsRecentMisses(t *testing.T) {
	var asked []string
	defer func(f func([]string) []models.HostnameEntry) { resolveHostnamesFn = f }(resolveHostnamesFn)
	resolveHostnamesFn = func(ips []string) []models.HostnameEntry {
		asked = append(asked, ips...)
		var out []models.HostnameEntry
		for _, ip := range ips {
			if ip == "192.0.2.1" {
				out = append(out, models.HostnameEntry{IP: ip, Hostname: "gw"})
			}
		}
		return out
	}

	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	s.state.Hosts = []models.HostEntry{
		{IP: "192.0.2.1", IPVersion: 4},
		{IP: "192.0.2.201", IPVersion: 4},
		{IP: "192.0.2.202", IPVersion: 4},
	}
	s.resolveHostnames()
	if len(asked) != 3 {
		t.Fatalf("first pass asked %v, want all three", asked)
	}

	asked = nil
	s.resolveHostnames()
	if len(asked) != 0 {
		t.Fatalf("second pass asked %v again, want nothing", asked)
	}

	for ip := range s.hostnameMiss {
		s.hostnameMiss[ip] = time.Now().Add(-hostnameRetry - time.Second)
	}
	s.resolveHostnames()
	if len(asked) != 2 {
		t.Fatalf("after hostnameRetry asked %v, want the two unnamed hosts", asked)
	}
	if s.GetHosts()[0].Hostname != "gw" {
		t.Fatalf("named host lost its name: %+v", s.GetHosts()[0])
	}
}
