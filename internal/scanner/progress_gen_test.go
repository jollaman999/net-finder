package scanner

import (
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A scan stopped while it waits for the vendor database download used to
// write "oui_done" over the progress of the scan started after it, so a
// finished scan read "vendor database loaded" instead of "scan complete".
func TestOldScanDoesNotOverwriteNewProgress(t *testing.T) {
	s := loopbackScanner(t)
	// No oui.txt: LoadOUI downloads it, and the first download is held.
	if err := os.Remove(filepath.Join(os.Getenv("HOME"), ".cache", "net-finder", "oui.txt")); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	orig := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return nil, errors.New("no network in tests")
	})
	t.Cleanup(func() { http.DefaultTransport = orig })

	s.Start()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the first scan never reached the vendor download")
	}
	s.Stop()
	s.Start()
	waitStatus(t, s, "done")

	close(release) // the first scan goes on from its download
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.state.Mu.RLock()
		p := s.state.Progress
		s.state.Mu.RUnlock()
		if p.Phase != "scan_done" || p.Percent != 100 {
			t.Fatalf("progress of the finished scan became %+v, want scan_done 100", p)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The note scan of a scan that was stopped and replaced used to finish its
// last probe and then write into the new scan's service-scan counters: one
// more done, and running=false while the new note scan still ran, so the
// card showed it complete and the header pill went away.
func TestOldNoteScanLeavesNewCountersAlone(t *testing.T) {
	s := loopbackScanner(t)
	s.state.Mu.Lock()
	// An IPv6 host goes to the connect scan, which ends at once on a
	// closed bg; 2001:db8::/32 is not routed, so nothing is sent.
	s.state.Hosts = []models.HostEntry{{IP: "2001:db8::1", IPVersion: 6}}
	s.state.Mu.Unlock()
	s.noteScanMu.Lock()
	s.noteScanGen, s.noteScanTotal, s.noteScanDone, s.noteScanRunning = 2, 5, 3, true
	s.noteScanMu.Unlock()

	bg := make(chan struct{})
	close(bg)
	finished := make(chan struct{})
	go func() {
		s.resolveNotes(1, bg, nil, []string{"2001:db8::1"}) // the stopped generation, mid-scan
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(30 * time.Second):
		t.Fatal("the old note scan did not end")
	}

	s.noteScanMu.RLock()
	total, done, running := s.noteScanTotal, s.noteScanDone, s.noteScanRunning
	s.noteScanMu.RUnlock()
	if total != 5 || done != 3 || !running {
		t.Fatalf("new generation's counters became total=%d done=%d running=%v, want 5 3 true", total, done, running)
	}
}

// A scan stopped and replaced by a new Start went on to write its ARP,
// DHCP and HSRP/VRRP/LLDP/CDP results into the new scan's state: its hosts
// and conflicts showed for seconds while the new scan ran, and its HSRP or
// LLDP entries stayed after it finished. Results of the generation that is
// no longer current are dropped; a scan that was only stopped still keeps
// what it found.
func TestOldScanResultsStayOutOfNewScan(t *testing.T) {
	s := loopbackScanner(t)
	arp := &protocol.ARPResult{Entries: map[string][]net.HardwareAddr{
		"192.0.2.50": {net.HardwareAddr{0x02, 0, 0, 0, 0, 0x50}},
	}}

	s.state.Mu.Lock()
	s.dataGen = 2 // gen 1 was stopped and gen 2 started
	s.state.Mu.Unlock()
	s.processARPResults(1, arp)
	s.processDHCPResults(1, []models.DHCPServerInfo{{ServerIP: net.ParseIP("192.0.2.10")}})
	if s.writeResult(1, func() { t.Error("a stale write ran") }) {
		t.Error("writeResult reported a stale write as done")
	}
	s.state.Mu.RLock()
	hosts, dhcp := len(s.state.Hosts), len(s.state.DHCPServers)
	s.state.Mu.RUnlock()
	if hosts != 0 || dhcp != 0 {
		t.Fatalf("the replaced scan wrote into the new one: %d hosts, %d DHCP servers", hosts, dhcp)
	}

	s.processARPResults(2, arp) // the current scan's own results
	s.state.Mu.RLock()
	hosts = len(s.state.Hosts)
	s.state.Mu.RUnlock()
	if hosts != 1 {
		t.Fatalf("the current scan's ARP result was not kept: %d hosts", hosts)
	}
}

// Stop alone does not move dataGen, so a stopped scan's late results still
// show, as they did before.
func TestStopKeepsDataGeneration(t *testing.T) {
	s := loopbackScanner(t)
	s.Start()
	waitStatus(t, s, "done")
	s.state.Mu.RLock()
	gen := s.dataGen
	s.state.Mu.RUnlock()
	s.Stop()
	if !s.writeResult(gen, func() {}) {
		t.Fatal("after Stop alone the stopped scan's results are dropped")
	}
}
