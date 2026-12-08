package scanner

import (
	"testing"
	"time"

	"net-finder/internal/models"
)

func noteCounts(s *Scanner) (total, done int, running bool) {
	s.noteScanMu.RLock()
	defer s.noteScanMu.RUnlock()
	return s.noteScanTotal, s.noteScanDone, s.noteScanRunning
}

// A host that turns up after the scan phase (passive ARP/NDP, a new subnet's
// sweep) used to be left out of the service scan, which only took the hosts
// known when the scan phase ended.
func TestHostAddedAfterScanIsServiceScanned(t *testing.T) {
	s := loopbackScanner(t)
	old := noteQueueDelay
	noteQueueDelay = 10 * time.Millisecond
	t.Cleanup(func() { noteQueueDelay = old })

	s.noteScanMu.Lock()
	s.noteScanGen = 1
	s.noteScanMu.Unlock()
	// A link-local address without a zone is refused by the kernel at once,
	// so the connect scan sends nothing and takes no time on any network.
	// A global one such as 2001:db8::1 goes out by the default route where
	// there is one, and a router that rate-limits its unreachables leaves
	// connects waiting out their timeout for longer than the test waits.
	s.state.Mu.Lock()
	s.state.Hosts = []models.HostEntry{{IP: "fe80::1", IPVersion: 6}}
	s.state.Mu.Unlock()

	bg := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		s.backgroundResolveNotes(1, bg)
		close(finished)
	}()
	defer func() {
		close(bg)
		select {
		case <-finished:
		case <-time.After(30 * time.Second):
			t.Fatal("the note scan did not end after bg closed")
		}
	}()

	waitNote := func(want int) {
		t.Helper()
		for i := 0; i < 400; i++ {
			if total, done, _ := noteCounts(s); total == want && done == want {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		total, done, running := noteCounts(s)
		t.Fatalf("note scan total=%d done=%d running=%v, want total and done %d", total, done, running, want)
	}
	waitNote(1)

	s.addHosts(0, []models.HostEntry{{IP: "fe80::2", IPVersion: 6}, {IP: "fe80::3", IPVersion: 6}})
	waitNote(3)
	// A host already scanned, or added again, is not scanned twice.
	s.addHosts(0, []models.HostEntry{{IP: "fe80::2", IPVersion: 6}})
	time.Sleep(200 * time.Millisecond)
	if total, _, running := noteCounts(s); total != 3 || running {
		t.Fatalf("after a repeat: total=%d running=%v, want 3 false", total, running)
	}
}

// Before the scan phase ends the note scan takes hosts from its snapshot, and
// after a new Start the old one's queue is dropped: nothing is queued then.
func TestNoteQueueClosedOutsideNoteScan(t *testing.T) {
	s := loopbackScanner(t)
	s.addHosts(0, []models.HostEntry{{IP: "2001:db8::9", IPVersion: 6}})
	s.noteScanMu.RLock()
	n, sig := len(s.noteQueue), s.noteQueueSig
	s.noteScanMu.RUnlock()
	if n != 0 || sig != nil {
		t.Fatalf("queue before the note scan: %d hosts, sig %v, want none", n, sig)
	}

	s.noteScanMu.Lock()
	s.noteQueueSig = make(chan struct{}, 1)
	s.noteQueue = []models.HostEntry{{IP: "2001:db8::10", IPVersion: 6}}
	s.noteScanMu.Unlock()
	s.Start()
	s.noteScanMu.RLock()
	n, sig = len(s.noteQueue), s.noteQueueSig
	s.noteScanMu.RUnlock()
	if n != 0 || sig != nil {
		t.Fatalf("queue after Start: %d hosts, sig %v, want none", n, sig)
	}
}
