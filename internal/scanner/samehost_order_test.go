package scanner

import (
	"fmt"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// writerWaiting waits until a writer is blocked on state.Mu while the caller
// holds it for reading, and reports whether there came to be one.
func writerWaiting(s *Scanner) bool {
	for range 200 {
		if !s.state.Mu.TryRLock() {
			return true
		}
		s.state.Mu.RUnlock()
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

func queuedChecks(s *Scanner) []string {
	s.sameHost.mu.Lock()
	defer s.sameHost.mu.Unlock()
	return slices.Clone(s.sameHost.queue)
}

// The ARP scan used to queue the same-host check of a conflict before the
// conflict was in the list. A check that began in between found nothing
// listed at the address and was dropped. The list is held back here, so the
// order shows every time.
func TestARPScanListsConflictsBeforeQueueingTheirChecks(t *testing.T) {
	const ip = "192.0.2.10"
	s, _ := sshScanner(t, nil, nil)
	fake := &fakeSameHost{verdicts: map[string]string{ip: protocol.SameHostSame}, calls: map[string]int{}}
	s.sameHost.check = fake.check
	res := &protocol.ARPResult{Entries: map[string][]net.HardwareAddr{
		ip: hwList(t, "00:11:22:00:00:10", "00:aa:bb:00:00:10"),
	}}

	s.state.Mu.RLock()
	done := make(chan struct{})
	go func() { s.processARPResults(0, res); close(done) }()
	waiting := writerWaiting(s)
	early := queuedChecks(s)
	s.state.Mu.RUnlock()
	waitSignal(t, done, "the ARP results")
	if !waiting {
		t.Fatal("the results were never about to be written")
	}
	if len(early) != 0 {
		t.Errorf("checks of %v were queued before the conflicts were listed", early)
	}
	if got := queuedChecks(s); !slices.Equal(got, []string{ip}) {
		t.Errorf("queued checks = %v, want the one of %s", got, ip)
	}

	bg := make(chan struct{})
	loop := make(chan struct{})
	go func() { s.sameHostLoop(0, bg); close(loop) }()
	waitFor(t, "the verdict", func() bool { return conflictsByIP(s)[ip].SameHost == protocol.SameHostSame })
	close(bg)
	waitSignal(t, loop, "the check loop")
	if n := fake.count(ip); n != 1 {
		t.Errorf("%d checks ran, want 1", n)
	}
}

// The same with the check loop running, as in a scan: every conflict found
// is checked.
func TestSameHostCheckRunsForEveryScan(t *testing.T) {
	const ip = "192.0.2.10"
	dropped := 0
	const rounds = 200
	for range rounds {
		s, _ := sshScanner(t, nil, nil)
		fake := &fakeSameHost{verdicts: map[string]string{ip: protocol.SameHostSame}, calls: map[string]int{}}
		s.sameHost.check = fake.check
		bg, loop := make(chan struct{}), make(chan struct{})
		go func() { s.sameHostLoop(0, bg); close(loop) }()
		res := &protocol.ARPResult{Entries: map[string][]net.HardwareAddr{
			ip: hwList(t, "00:11:22:00:00:10", "00:aa:bb:00:00:10"),
		}}
		for i := range 100 {
			res.Entries[fmt.Sprintf("192.0.2.%d", 11+i)] = hwList(t, senderMAC(i))
		}
		s.processARPResults(0, res)
		// A queued check leaves its mark until it has run or was dropped.
		waitFor(t, "the queue to empty", func() bool {
			s.sameHost.mu.Lock()
			defer s.sameHost.mu.Unlock()
			return len(s.sameHost.queued) == 0
		})
		if fake.count(ip) == 0 {
			dropped++
		}
		close(bg)
		<-loop
	}
	if dropped != 0 {
		t.Errorf("the check never ran in %d of %d scans", dropped, rounds)
	}
}

// What a replaced scan found queues no check in the scan after it.
func TestReplacedScanQueuesNoCheck(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	s.dataGen = 2
	s.processARPResults(1, &protocol.ARPResult{Entries: map[string][]net.HardwareAddr{
		"192.0.2.10": hwList(t, "00:11:22:00:00:10", "00:aa:bb:00:00:10"),
	}})
	if got := queuedChecks(s); len(got) != 0 {
		t.Errorf("queued checks = %v, want none", got)
	}
}

// A check whose conflict is gone by the time it starts takes its mark off
// before a conflict can be listed there again: one listed in between saw the
// mark, queued nothing and was not checked.
func TestDroppedCheckTakesItsMarkOffFirst(t *testing.T) {
	const ip = "192.0.2.10"
	s, _ := sshScanner(t, nil, nil)
	sh := &s.sameHost
	sh.mu.Lock()
	sh.queued[ip] = true
	done := make(chan struct{})
	go func() { s.sameHostRun(0, ip, nil); close(done) }()
	held := 0
	for i := 0; i < 200 && held < 5; i++ {
		time.Sleep(5 * time.Millisecond)
		if s.state.Mu.TryLock() {
			s.state.Mu.Unlock()
			held = 0
		} else {
			held++
		}
	}
	sh.mu.Unlock()
	waitSignal(t, done, "the check")
	if held < 5 {
		t.Error("a conflict could be listed while the mark was still on")
	}
	s.state.Mu.Lock()
	s.state.Conflicts = []models.ConflictEntry{{IP: ip, MACs: []string{"00:11:22:00:00:10", "00:aa:bb:00:00:10"}}}
	s.classifyLocked(s.state.Conflicts, s.state.Hosts)
	s.state.Mu.Unlock()
	if got := queuedChecks(s); !slices.Equal(got, []string{ip}) {
		t.Errorf("queued checks = %v, want the one of %s", got, ip)
	}
}

// The worker of a scan that was replaced used to share the wake-up signal
// with the new one's. Not having seen its stop yet, it took the signal of a
// check queued for the new scan, which was left queued with nobody to run it.
func TestOldWorkerTakesNoSignalOfTheNewScan(t *testing.T) {
	const ip = "192.0.2.10"
	list := func(s *Scanner) {
		s.state.Mu.Lock()
		defer s.state.Mu.Unlock()
		s.state.Conflicts = []models.ConflictEntry{{IP: ip, MACs: []string{"00:11:22:00:00:10", "00:aa:bb:00:00:10"}}}
		s.classifyLocked(s.state.Conflicts, s.state.Hosts)
	}
	replace := func(s *Scanner) {
		s.state.Mu.Lock()
		s.dataGen = 2
		s.state.Mu.Unlock()
		s.sameHost.begin(2)
	}

	t.Run("idle", func(t *testing.T) {
		s, _ := sshScanner(t, nil, nil)
		fake := &fakeSameHost{verdicts: map[string]string{ip: protocol.SameHostSame}, calls: map[string]int{}}
		s.sameHost.check = fake.check
		bg := make(chan struct{})
		var loops sync.WaitGroup
		loops.Go(func() { s.sameHostLoop(0, bg) })
		time.Sleep(20 * time.Millisecond) // the old worker waits first
		replace(s)
		loops.Go(func() { s.sameHostLoop(2, bg) })
		time.Sleep(20 * time.Millisecond)
		list(s)
		waitFor(t, "the check", func() bool { return fake.count(ip) == 1 })
		close(bg)
		loops.Wait()
	})

	// The old worker is in a check as the scan is replaced, and the new one
	// has not begun when the next check is queued.
	t.Run("in a check", func(t *testing.T) {
		const rounds = 100
		lost := 0
		for range rounds {
			s, _ := sshScanner(t, nil, nil)
			began, release := make(chan struct{}, 2), make(chan struct{})
			s.sameHost.check = func(string, []string, []int, <-chan struct{}) (string, string) {
				began <- struct{}{}
				<-release
				return protocol.SameHostSame, ""
			}
			oldBG, newBG := make(chan struct{}), make(chan struct{})
			var old, cur sync.WaitGroup
			old.Go(func() { s.sameHostLoop(0, oldBG) })
			list(s)
			waitSignal(t, began, "the old worker's check")
			close(oldBG)
			replace(s)
			list(s)
			close(release)
			old.Wait()
			s.sameHost.mu.Lock()
			signalled := len(s.sameHost.sig) == 1
			s.sameHost.mu.Unlock()
			if !signalled {
				lost++
			} else {
				cur.Go(func() { s.sameHostLoop(2, newBG) })
				waitSignal(t, began, "the new worker's check")
			}
			close(newBG)
			cur.Wait()
		}
		if lost != 0 {
			t.Errorf("the old worker took the new scan's signal in %d of %d rounds", lost, rounds)
		}
	})
}
