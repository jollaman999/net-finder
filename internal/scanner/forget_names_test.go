package scanner

import (
	"context"
	"testing"
	"time"

	"net-finder/internal/models"
)

// fakeLookups makes resolveHostnames find no name for any address, and
// signals on the returned channel each time it is asked. It is restored
// when the test ends.
func fakeLookups(t *testing.T) <-chan struct{} {
	asked := make(chan struct{}, 16)
	old := resolveHostnamesFn
	resolveHostnamesFn = func(_ context.Context, ips []string) []models.HostnameEntry {
		select {
		case asked <- struct{}{}:
		default:
		}
		return nil
	}
	t.Cleanup(func() { resolveHostnamesFn = old })
	return asked
}

func waitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// An address that a re-check finds answering from another MAC does not keep
// the name the old device's TLS certificate gave.
func TestCertNameForgottenOnMACChange(t *testing.T) {
	fakeLookups(t)
	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	s.state.Hosts = []models.HostEntry{{IP: "192.0.2.50", MAC: "00:11:22:33:44:55", IPVersion: 4}}
	s.setNoteLocked("192.0.2.50", "HTTPS 443 old", "old-printer.example")
	s.resolveHostnames(context.Background())
	if got := s.GetHosts()[0].Hostname; got != "old-printer.example" {
		t.Fatalf("before the change the host is named %q, want the certificate name", got)
	}

	s.state.Mu.Lock()
	s.adoptReprobedMACs(4, map[string]map[string]bool{"192.0.2.50": {"66:77:88:99:aa:bb": true}}, map[string]string{})
	s.state.Mu.Unlock()
	s.resolveHostnames(context.Background())

	got := s.GetHosts()[0]
	if got.MAC != "66:77:88:99:aa:bb" {
		t.Fatalf("MAC %q, want the new device's", got.MAC)
	}
	if got.Hostname != "" {
		t.Fatalf("new device is named %q, want no name", got.Hostname)
	}
	s.hostnameMu.RLock()
	cert := s.certNames["192.0.2.50"]
	s.hostnameMu.RUnlock()
	if cert != "" {
		t.Fatalf("certNames still holds %q", cert)
	}
}

// An address whose host aged out and came back on another device does not
// get the old device's certificate name.
func TestCertNameForgottenOnAgeOut(t *testing.T) {
	fakeLookups(t)
	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	s.state.Hosts = []models.HostEntry{{IP: "192.0.2.60", MAC: "00:11:22:33:44:66", IPVersion: 4}}
	s.setNoteLocked("192.0.2.60", "", "old-nas.example")

	s.state.Mu.Lock()
	removed := false
	for range maxHostMisses {
		if rm := s.missedLocked(4, func(string) bool { return false }); rm["192.0.2.60"] {
			s.state.Hosts = nil
			s.forgetHosts([]string{"192.0.2.60"})
			removed = true
		}
	}
	s.state.Mu.Unlock()
	if !removed {
		t.Fatalf("host was not aged out after %d misses", maxHostMisses)
	}

	s.dataGen = 1
	s.addHosts(1, []models.HostEntry{{IP: "192.0.2.60", MAC: "66:77:88:99:aa:cc", IPVersion: 4}})
	s.resolveHostnames(context.Background())
	if got := s.GetHosts()[0].Hostname; got != "" {
		t.Fatalf("new device is named %q, want no name", got)
	}
}

// A name lookup still out when the address passes to another device does not
// name the new device with what it found for the old one.
func TestLookupBeforeForgetDropped(t *testing.T) {
	const ip = "192.0.2.10"
	entered := make(chan struct{})
	release := make(chan struct{})
	second := make(chan struct{}, 1)
	calls := 0
	old := resolveHostnamesFn
	resolveHostnamesFn = func(_ context.Context, ips []string) []models.HostnameEntry {
		calls++
		if calls == 1 {
			close(entered)
			<-release
			return []models.HostnameEntry{{IP: ip, Hostname: "old-device"}}
		}
		select {
		case second <- struct{}{}:
		default:
		}
		return nil
	}
	t.Cleanup(func() { resolveHostnamesFn = old })

	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	s.state.Hosts = []models.HostEntry{{IP: ip, MAC: "00:1b:21:00:00:01", IPVersion: 4}}

	done := make(chan struct{})
	go func() { s.resolveHostnames(context.Background()); close(done) }()
	waitSignal(t, entered, "the first lookup")

	s.state.Mu.Lock()
	s.adoptReprobedMACs(4, map[string]map[string]bool{ip: {"00:1b:21:00:00:02": true}}, map[string]string{})
	s.state.Mu.Unlock()
	// The lookup adoptReprobedMACs starts asks for the address again while
	// the first one is still out.
	waitSignal(t, second, "the lookup after the MAC change")

	close(release)
	waitSignal(t, done, "the first resolveHostnames")

	s.hostnameMu.RLock()
	name, cached := s.hostnameMap[ip]
	s.hostnameMu.RUnlock()
	if cached && name == "old-device" {
		t.Fatalf("hostnameMap holds the old device's name %q for %s", name, ip)
	}
	if got := s.GetHosts()[0]; got.Hostname == "old-device" {
		t.Fatalf("new device %s is named %q", got.MAC, got.Hostname)
	}
}

// A service probe still out when the address passes to another device does
// not give the new device the old one's certificate name or note.
func TestServiceProbeBeforeForgetDropped(t *testing.T) {
	const ip = "192.0.2.20"
	asked := fakeLookups(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	oldStream := resolveNotesStreamFn
	resolveNotesStreamFn = func(ips []string, stopCh <-chan struct{}, onResult func(ip, note, name string), onHostDone func()) {
		close(entered)
		<-release
		for _, a := range ips {
			onResult(a, "HTTPS 443 old", "old-printer.example")
			onHostDone()
		}
	}
	t.Cleanup(func() { resolveNotesStreamFn = oldStream })

	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.nameJobs.Wait)
	s.state.Hosts = []models.HostEntry{{IP: ip, MAC: "00:1b:21:00:00:01", IPVersion: 4}}

	done := make(chan struct{})
	go func() { s.resolveNotes(s.noteScanGen, make(chan struct{}), []string{ip}, nil); close(done) }()
	waitSignal(t, entered, "the service probe")

	s.state.Mu.Lock()
	s.adoptReprobedMACs(4, map[string]map[string]bool{ip: {"00:1b:21:00:00:02": true}}, map[string]string{})
	s.state.Mu.Unlock()
	waitSignal(t, asked, "the lookup after the MAC change")

	close(release)
	waitSignal(t, done, "resolveNotes")
	s.resolveHostnames(context.Background())

	s.hostnameMu.RLock()
	cert := s.certNames[ip]
	s.hostnameMu.RUnlock()
	if cert != "" {
		t.Fatalf("certNames holds the old device's name %q", cert)
	}
	got := s.GetHosts()[0]
	if got.Hostname != "" || got.Note != "" {
		t.Fatalf("new device %s has name %q and note %q, want neither", got.MAC, got.Hostname, got.Note)
	}
}
