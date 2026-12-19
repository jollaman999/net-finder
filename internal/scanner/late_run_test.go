package scanner

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/models"
)

// A scan stopped while it downloads the vendor database used to store its
// database over the one of the scan that replaced it, once the download
// ended.
func TestOldScanLeavesNewOUIDatabase(t *testing.T) {
	s := loopbackScanner(t)
	// No oui.txt: LoadOUI downloads it, and the first download is held.
	if err := os.Remove(filepath.Join(os.Getenv("HOME"), ".cache", "net-finder", "oui.txt")); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	// Each scan asks every download address once. Counting them tells when
	// the stopped scan is past its download, so restoring the transport
	// below does not race with its last request.
	var callsMu sync.Mutex
	calls := make(map[string]int)
	orig := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		callsMu.Lock()
		calls[r.URL.String()]++
		callsMu.Unlock()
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
	newDB := s.ouiDB()
	if newDB == nil {
		t.Fatal("the running scan has no vendor database")
	}

	close(release) // the first scan goes on from its download
	for i := 0; ; i++ {
		callsMu.Lock()
		both := len(calls) > 0
		for _, n := range calls {
			if n < 2 {
				both = false
			}
		}
		callsMu.Unlock()
		if both {
			break
		}
		if i == 500 {
			t.Fatalf("the stopped scan never finished its download: %v", calls)
		}
		time.Sleep(10 * time.Millisecond)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if got := s.ouiDB(); got != newDB {
			t.Fatalf("the vendor database of the running scan was replaced by the stopped scan's (%p -> %p)", newDB, got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The scan goroutine of a replaced generation can start after the one that
// replaced it. It used to clear what the current scan had found and named:
// hosts, conflicts, cached names, miss counts and the mailed alert keys.
func TestLateOldRunLeavesCurrentScanState(t *testing.T) {
	s := loopbackScanner(t)
	s.Start()
	s.Stop()
	s.Start()
	waitStatus(t, s, "done")
	s.runMu.Lock()
	cur := s.gen
	s.runMu.Unlock()

	const ip = "192.0.2.41"
	sent := time.Now()
	s.hostnameMu.Lock()
	s.hostnameMap[ip] = "kept.example"
	s.hostnameMu.Unlock()
	s.hostMissMu.Lock()
	s.hostMissCount[ip] = 2
	s.hostMissMu.Unlock()
	s.state.Mu.Lock()
	s.emailedARPKeys["arp"] = sent
	s.emailedFlipKeys["flip"] = sent
	s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: ip})
	s.state.Conflicts = []models.ConflictEntry{{IP: ip}}
	s.state.Mu.Unlock()

	closedCh := make(chan struct{})
	close(closedCh)
	s.run(cur-1, closedCh, closedCh)

	s.hostnameMu.RLock()
	name := s.hostnameMap[ip]
	s.hostnameMu.RUnlock()
	if name != "kept.example" {
		t.Errorf("cached name %q after a late run of an old generation, want kept.example", name)
	}
	s.hostMissMu.Lock()
	miss := s.hostMissCount[ip]
	s.hostMissMu.Unlock()
	if miss != 2 {
		t.Errorf("miss count %d after a late run of an old generation, want 2", miss)
	}
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if !s.emailedARPKeys["arp"].Equal(sent) || !s.emailedFlipKeys["flip"].Equal(sent) {
		t.Errorf("mailed keys ARP %v, flip %v after a late run of an old generation", s.emailedARPKeys, s.emailedFlipKeys)
	}
	if len(s.state.Conflicts) != 1 || s.state.Conflicts[0].IP != ip {
		t.Errorf("conflicts %v after a late run of an old generation, want the one at %s", s.state.Conflicts, ip)
	}
	found := false
	for _, h := range s.state.Hosts {
		if h.IP == ip {
			found = true
		}
	}
	if !found {
		t.Errorf("host %s gone after a late run of an old generation", ip)
	}
}
