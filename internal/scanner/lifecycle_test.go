package scanner

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
)

// countGoroutines counts goroutines whose stack mentions fn.
func countGoroutines(fn string) int {
	buf := make([]byte, 8<<20)
	n := runtime.Stack(buf, true)
	c := 0
	for _, g := range strings.Split(string(buf[:n]), "\n\n") {
		if strings.Contains(g, fn) {
			c++
		}
	}
	return c
}

// After the scan phase the background work keeps going. Stop must end it,
// and a restart must replace it rather than add a second copy.
func TestStopEndsBackgroundWork(t *testing.T) {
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
	t.Setenv("HOME", home) // keeps LoadOUI off the network
	logx.SetOutput(io.Discard)
	defer logx.SetOutput(os.Stderr)

	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	s := NewScanner(lo, nil, nil, nil, lo.HardwareAddr, nil, nil, models.IPModeIPv4, nil)
	const loop = "(*Scanner).backgroundProtocolListeners("
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for i := 0; i < 200; i++ {
			if cond() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	scanDone := func() bool { return s.GetStatus()["status"] == "done" }
	loops := func(n int) func() bool { return func() bool { return countGoroutines(loop) == n } }

	s.Start()
	waitFor("first scan", scanDone)
	waitFor("one background loop", loops(1))
	if !s.IsActive() {
		t.Fatal("IsActive is false while background work runs")
	}

	s.Stop()
	waitFor("Stop to end the background loop", loops(0))
	if s.IsActive() {
		t.Fatal("IsActive is true after Stop")
	}

	s.Start()
	waitFor("second scan", scanDone)
	s.Start() // a rescan from the "done" state replaces the background work
	waitFor("third scan", scanDone)
	time.Sleep(200 * time.Millisecond)
	if n := countGoroutines(loop); n != 1 {
		t.Fatalf("%d background loops after restarting, want 1", n)
	}

	// A mode switch replaces the scan in one step and leaves one loop.
	s.Restart(models.IPModeIPv6)
	waitFor("scan after the switch", scanDone)
	if got := s.GetIPMode(); got != models.IPModeIPv6 {
		t.Fatalf("mode after Restart = %s, want ipv6", got)
	}
	waitFor("one background loop after the switch", loops(1))
	s.Stop()
	waitFor("final Stop", loops(0))
}
