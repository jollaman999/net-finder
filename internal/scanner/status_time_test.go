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

// A restart drops the previous scan's service-scan counts.
func TestStartResetsNoteScanCounts(t *testing.T) {
	s := loopbackScanner(t)
	s.noteScanMu.Lock()
	s.noteScanTotal, s.noteScanDone = 27, 14
	s.noteScanMu.Unlock()
	s.Start()
	ns := s.GetStatus()["noteScan"].(map[string]interface{})
	if ns["total"] != 0 || ns["done"] != 0 {
		t.Fatalf("noteScan after Start = %v, want total 0 done 0", ns)
	}
}
