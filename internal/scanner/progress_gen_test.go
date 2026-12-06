package scanner

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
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
