package scanner

import (
	"context"
	"testing"
	"time"

	"net-finder/internal/models"
)

// An IP whose lookup came back empty is not looked up again on the next call,
// only after hostnameRetry.
func TestResolveHostnamesSkipsRecentMisses(t *testing.T) {
	var asked []string
	defer func(f func(context.Context, []string) []models.HostnameEntry) { resolveHostnamesFn = f }(resolveHostnamesFn)
	resolveHostnamesFn = func(_ context.Context, ips []string) []models.HostnameEntry {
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
	s.resolveHostnames(context.Background())
	if len(asked) != 3 {
		t.Fatalf("first pass asked %v, want all three", asked)
	}

	asked = nil
	s.resolveHostnames(context.Background())
	if len(asked) != 0 {
		t.Fatalf("second pass asked %v again, want nothing", asked)
	}

	for ip := range s.hostnameMiss {
		s.hostnameMiss[ip] = time.Now().Add(-hostnameRetry - time.Second)
	}
	s.resolveHostnames(context.Background())
	if len(asked) != 2 {
		t.Fatalf("after hostnameRetry asked %v, want the two unnamed hosts", asked)
	}
	if s.GetHosts()[0].Hostname != "gw" {
		t.Fatalf("named host lost its name: %+v", s.GetHosts()[0])
	}
}

// A name the TLS certificate of a port gave names a host no lookup named, and
// gives way to the name a lookup finds.
func TestCertNameNamesOnlyUnnamedHosts(t *testing.T) {
	defer func(f func(context.Context, []string) []models.HostnameEntry) { resolveHostnamesFn = f }(resolveHostnamesFn)
	resolveHostnamesFn = func(_ context.Context, ips []string) []models.HostnameEntry {
		var out []models.HostnameEntry
		for _, ip := range ips {
			if ip == "192.0.2.1" {
				out = append(out, models.HostnameEntry{IP: ip, Hostname: "from-ptr"})
			}
		}
		return out
	}
	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	s.state.Hosts = []models.HostEntry{{IP: "192.0.2.1", IPVersion: 4}, {IP: "192.0.2.2", IPVersion: 4}}
	s.certNames["192.0.2.1"] = "from-cert-1"
	s.certNames["192.0.2.2"] = "from-cert-2"
	s.resolveHostnames(context.Background())
	got := map[string]string{}
	for _, h := range s.GetHosts() {
		got[h.IP] = h.Hostname
	}
	if got["192.0.2.1"] != "from-ptr" || got["192.0.2.2"] != "from-cert-2" {
		t.Fatalf("names = %v, want the lookup's name first and the certificate's for the host no lookup named", got)
	}
}
