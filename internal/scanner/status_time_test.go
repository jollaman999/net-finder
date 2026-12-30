package scanner

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
)

// loopbackScanner returns an IPv4 scanner on lo whose scan finishes in
// moments: empty vendor files keep LoadOUI off the network.
func loopbackScanner(t *testing.T) *Scanner {
	t.Helper()
	home := t.TempDir()
	cache := filepath.Join(home, ".cache", "net-finder")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"oui.txt", "mam.txt", "oui36.txt"} {
		if err := os.WriteFile(filepath.Join(cache, f), []byte("\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	logx.SetOutput(io.Discard)
	t.Cleanup(func() { logx.SetOutput(os.Stderr) })

	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	s := NewScanner(lo, nil, nil, nil, lo.HardwareAddr, nil, nil, models.IPModeIPv4, nil)
	t.Cleanup(s.Stop)
	return s
}

func waitStatus(t *testing.T, s *Scanner, want string) map[string]interface{} {
	t.Helper()
	for i := 0; i < 200; i++ {
		st := s.GetStatus()
		if st["status"] == want {
			return st
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for status %q, last %v", want, s.GetStatus()["status"])
	return nil
}

// A Stop that lands before the scan goroutine has run must still leave the
// scanner idle, not "running" with nothing behind it.
func TestStopRightAfterStartLeavesIdle(t *testing.T) {
	s := loopbackScanner(t)
	for i := 0; i < 20; i++ {
		s.Start()
		s.Stop()
		time.Sleep(50 * time.Millisecond)
		if st := s.GetStatus()["status"]; st != "idle" {
			t.Fatalf("round %d: status %v after Start then Stop, want idle", i, st)
		}
	}
}

func statusTime(t *testing.T, st map[string]interface{}, key string) time.Time {
	t.Helper()
	v, _ := st[key].(string)
	if v == "" {
		return time.Time{}
	}
	tm, err := time.Parse(time.RFC3339, v)
	if err != nil {
		t.Fatalf("%s %q: %v", key, v, err)
	}
	return tm
}

// startedAt is empty before the first scan, set by Start and renewed by each
// restart; finishedAt is set when the scan phase ends, by finishing or by
// Stop, and cleared by the next Start.
func TestStatusScanTimes(t *testing.T) {
	s := loopbackScanner(t)
	st := s.GetStatus()
	if st["startedAt"] != "" || st["finishedAt"] != "" || st["elapsedMs"] != int64(0) {
		t.Fatalf("before any scan: startedAt %q finishedAt %q elapsedMs %v, want empty, empty, 0",
			st["startedAt"], st["finishedAt"], st["elapsedMs"])
	}

	before := time.Now().Truncate(time.Second)
	s.Start()
	st = s.GetStatus()
	first := statusTime(t, st, "startedAt")
	if first.IsZero() || first.Before(before) || first.After(time.Now()) {
		t.Fatalf("startedAt %v right after Start, want between %v and now", st["startedAt"], before)
	}
	if st["finishedAt"] != "" {
		t.Fatalf("finishedAt %q while the scan runs, want empty", st["finishedAt"])
	}

	st = waitStatus(t, s, "done")
	done := statusTime(t, st, "finishedAt")
	if done.IsZero() || done.Before(first) {
		t.Fatalf("finishedAt %v after the scan, want set and not before startedAt %v", st["finishedAt"], first)
	}
	if !statusTime(t, st, "startedAt").Equal(first) {
		t.Fatalf("startedAt changed from %v to %v by finishing", first, st["startedAt"])
	}
	ms := st["elapsedMs"].(int64)
	time.Sleep(1100 * time.Millisecond)
	if again := s.GetStatus()["elapsedMs"].(int64); again != ms {
		t.Fatalf("elapsedMs went from %d to %d after the scan finished, want it fixed", ms, again)
	}

	// Stop after the scan phase only ends background work; the scan's own
	// end time stays.
	s.Stop()
	if st = s.GetStatus(); !statusTime(t, st, "finishedAt").Equal(done) {
		t.Fatalf("finishedAt %v after Stop, want %v kept", st["finishedAt"], done)
	}

	s.Start()
	st = s.GetStatus()
	second := statusTime(t, st, "startedAt")
	if !second.After(first) {
		t.Fatalf("startedAt %v after a restart, want later than %v", st["startedAt"], first)
	}
	if st["finishedAt"] != "" {
		t.Fatalf("finishedAt %q after a restart, want empty", st["finishedAt"])
	}

	// Stop during the scan phase marks when it was cut short.
	s.Stop()
	st = s.GetStatus()
	if st["status"] != "idle" || statusTime(t, st, "finishedAt").IsZero() {
		t.Fatalf("after Stop mid-scan: status %v finishedAt %q, want idle and set", st["status"], st["finishedAt"])
	}
}

// A restart drops the previous scan's service-scan counts.
func TestStartResetsNoteScanCounts(t *testing.T) {
	s := loopbackScanner(t)
	s.noteScanMu.Lock()
	s.noteScanTotal, s.noteScanDone, s.noteScanCommon = 27, 14, 20
	s.noteScanMu.Unlock()
	s.Start()
	ns := s.GetStatus()["noteScan"].(map[string]interface{})
	if ns["total"] != 0 || ns["done"] != 0 || ns["commonDone"] != 0 {
		t.Fatalf("noteScan after Start = %v, want total 0 done 0 commonDone 0", ns)
	}
}

// setSelf changes what s sends from.
func setSelf(s *Scanner, set func(me *identity)) {
	me := *s.me()
	set(&me)
	s.self.Store(&me)
}
