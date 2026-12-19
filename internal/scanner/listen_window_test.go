package scanner

import (
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
)

// setCaptures makes the four protocol listeners of s call capture, which
// blocks as long as the test wants and returns the address of the device the
// capture heard, or "" for none.
func setCaptures(s *Scanner, capture func(stop <-chan struct{}) string) {
	s.listen = protocolListeners{
		mail: s.listen.mail,
		hsrp: func(_ string, _ time.Duration, stop <-chan struct{}, _ ...models.IPMode) ([]models.HSRPEntry, error) {
			if ip := capture(stop); ip != "" {
				return []models.HSRPEntry{{Version: 2, Group: 1, SourceIP: ip}}, nil
			}
			return nil, nil
		},
		vrrp: func(_ string, _ time.Duration, stop <-chan struct{}, _ ...models.IPMode) ([]models.VRRPEntry, error) {
			if ip := capture(stop); ip != "" {
				return []models.VRRPEntry{{Version: 3, RouterID: 1, SourceIP: ip}}, nil
			}
			return nil, nil
		},
		lldp: func(_ string, _ time.Duration, stop <-chan struct{}) ([]models.LLDPNeighbor, error) {
			if ip := capture(stop); ip != "" {
				return []models.LLDPNeighbor{{ChassisID: ip, PortID: "1"}}, nil
			}
			return nil, nil
		},
		cdp: func(_ string, _ time.Duration, stop <-chan struct{}) ([]models.CDPNeighbor, error) {
			if ip := capture(stop); ip != "" {
				return []models.CDPNeighbor{{DeviceID: ip, PortID: "1"}}, nil
			}
			return nil, nil
		},
	}
}

// heardFrom reports, for each of HSRP, VRRP, LLDP and CDP in that order,
// whether the state holds an entry of the device at ip.
func heardFrom(s *Scanner, ip string) [4]bool {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	var got [4]bool
	for _, e := range s.state.HSRPEntries {
		got[0] = got[0] || e.SourceIP == ip
	}
	for _, e := range s.state.VRRPEntries {
		got[1] = got[1] || e.SourceIP == ip
	}
	for _, e := range s.state.LLDPNeighbors {
		got[2] = got[2] || e.ChassisID == ip
	}
	for _, e := range s.state.CDPNeighbors {
		got[3] = got[3] || e.DeviceID == ip
	}
	return got
}

func waitCond(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

const listenLoop = "(*Scanner).backgroundProtocolListeners("

// The scan phase used to wait for the protocol listeners' 30-second capture
// window though the ARP scan was long over, so every scan took 30 seconds.
// The scan must finish while the first capture is still listening, and what
// that capture hears must still reach the state afterwards.
func TestScanDoesNotWaitForListenerWindow(t *testing.T) {
	s := loopbackScanner(t)
	release := make(chan struct{})
	var calls atomic.Int32
	setCaptures(s, func(stop <-chan struct{}) string {
		if calls.Add(1) > 4 {
			<-stop
			return ""
		}
		select {
		case <-release:
			return "192.0.2.10"
		case <-stop:
			return ""
		}
	})

	s.Start()
	waitStatus(t, s, "done")
	if got := heardFrom(s, "192.0.2.10"); got != [4]bool{} {
		t.Fatalf("entries %v before the capture ended", got)
	}

	close(release)
	waitCond(t, "the first capture's entries", func() bool {
		return heardFrom(s, "192.0.2.10") == [4]bool{true, true, true, true}
	})
	if st := s.GetStatus()["status"]; st != "done" {
		t.Fatalf("status %v after the capture ended, want done", st)
	}
}

// What the listeners hear while the scan phase still runs lands in the
// state at once, not only after the scan.
func TestListenerResultsLandWhileScanRuns(t *testing.T) {
	s := loopbackScanner(t)
	// No oui.txt: LoadOUI downloads it, and the download is held, which
	// holds the scan phase.
	if err := os.Remove(filepath.Join(os.Getenv("HOME"), ".cache", "net-finder", "oui.txt")); err != nil {
		t.Fatal(err)
	}
	entered, releaseOUI := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	orig := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-releaseOUI
		}
		return nil, errors.New("no network in tests")
	})
	t.Cleanup(func() { http.DefaultTransport = orig })

	var calls atomic.Int32
	setCaptures(s, func(stop <-chan struct{}) string {
		if calls.Add(1) > 4 {
			<-stop
			return ""
		}
		return "192.0.2.11"
	})

	s.Start()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the scan never reached the vendor download")
	}
	waitCond(t, "the capture's entries while the scan runs", func() bool {
		return heardFrom(s, "192.0.2.11") == [4]bool{true, true, true, true}
	})
	if st := s.GetStatus()["status"]; st != "running" {
		t.Fatalf("status %v while the vendor download is held, want running", st)
	}

	close(releaseOUI)
	waitStatus(t, s, "done")
	if got := heardFrom(s, "192.0.2.11"); got != [4]bool{true, true, true, true} {
		t.Fatalf("entries %v after the scan, want all four kept", got)
	}
}

// Stop ends the listeners, and a capture of a stopped generation that ends
// late does not add what it heard to the scan that replaced it.
func TestStoppedListenersEndAndLeaveNewScan(t *testing.T) {
	s := loopbackScanner(t)
	releaseOld := make(chan struct{})
	var calls, active atomic.Int32
	setCaptures(s, func(stop <-chan struct{}) string {
		active.Add(1)
		defer active.Add(-1)
		switch n := calls.Add(1); {
		case n <= 4: // first generation: ends with Stop
			<-stop
			return ""
		case n <= 8: // second generation: ends late, after the next Start
			<-releaseOld
			return "192.0.2.20"
		default:
			<-stop
			return ""
		}
	})

	s.Start()
	waitCond(t, "four captures", func() bool { return active.Load() == 4 })
	s.Stop()
	waitCond(t, "Stop to end the captures and their loop", func() bool {
		return active.Load() == 0 && countGoroutines(listenLoop) == 0
	})
	if s.IsActive() {
		t.Fatal("IsActive is true after Stop")
	}

	s.Start()
	waitCond(t, "the second generation's captures", func() bool { return calls.Load() == 8 })
	s.Stop()
	s.Start()
	waitStatus(t, s, "done")
	waitCond(t, "the third generation's captures", func() bool { return calls.Load() == 12 })

	close(releaseOld)
	waitCond(t, "the second generation's loop to end", func() bool {
		return active.Load() == 4 && countGoroutines(listenLoop) == 1
	})
	if got := heardFrom(s, "192.0.2.20"); got != [4]bool{} {
		t.Fatalf("entries %v of a stopped generation in the current scan", got)
	}

	s.Stop()
	waitCond(t, "the last Stop to end the captures", func() bool {
		return active.Load() == 0 && countGoroutines(listenLoop) == 0
	})
}

// The first round of the listeners hears what the scan finds and is not
// mailed, as the scan phase's own capture was not. A later round mails only
// what was not known before.
func TestListenersMailOnlyAfterTheFirstRound(t *testing.T) {
	s := loopbackScanner(t)
	type mailed struct{ hsrp, vrrp, lldp, cdp []string }
	mails := make(chan mailed, 10)
	s.listen.mail = func(hsrp []models.HSRPEntry, vrrp []models.VRRPEntry, lldp []models.LLDPNeighbor, cdp []models.CDPNeighbor) {
		var m mailed
		for _, e := range hsrp {
			m.hsrp = append(m.hsrp, e.SourceIP)
		}
		for _, e := range vrrp {
			m.vrrp = append(m.vrrp, e.SourceIP)
		}
		for _, e := range lldp {
			m.lldp = append(m.lldp, e.ChassisID)
		}
		for _, e := range cdp {
			m.cdp = append(m.cdp, e.DeviceID)
		}
		mails <- m
	}
	// Rounds shorter than retryMin count as failed captures; these last
	// a little longer.
	const round = retryMin + 200*time.Millisecond
	var calls atomic.Int32
	setCaptures(s, func(stop <-chan struct{}) string {
		n := calls.Add(1)
		if n > 12 {
			<-stop
			return ""
		}
		select {
		case <-time.After(round):
		case <-stop:
			return ""
		}
		if n <= 4 || n > 8 {
			return "192.0.2.30" // first and third round: the device the scan found
		}
		return "192.0.2.31" // second round: a device that joined later
	})

	s.Start()
	waitCond(t, "the fourth round to start", func() bool { return calls.Load() > 12 })
	s.Stop()

	var got []mailed
	for len(mails) > 0 {
		got = append(got, <-mails)
	}
	want := []string{"192.0.2.31"}
	var nonEmpty []mailed
	for _, m := range got {
		if len(m.hsrp)+len(m.vrrp)+len(m.lldp)+len(m.cdp) > 0 {
			nonEmpty = append(nonEmpty, m)
		}
	}
	if len(nonEmpty) != 1 {
		t.Fatalf("mails %+v, want one with the device of the second round", got)
	}
	m := nonEmpty[0]
	for name, list := range map[string][]string{"HSRP": m.hsrp, "VRRP": m.vrrp, "LLDP": m.lldp, "CDP": m.cdp} {
		if !slices.Equal(list, want) {
			t.Errorf("%s mailed %v, want %v", name, list, want)
		}
	}
	if len(got) != 2 {
		t.Errorf("%d rounds handed to mail, want 2 (the second and the third)", len(got))
	}
}

// Where the listeners cannot open their sockets, each error is logged once a
// scan, as the scan phase's own capture logged it, and the rounds after it
// back off instead of logging again.
func TestListenerErrorsLoggedOnceAScan(t *testing.T) {
	s := loopbackScanner(t)
	buf := captureLog(t, logx.LevelInfo)
	var calls atomic.Int32
	fail := errors.New("socket: operation not permitted")
	s.listen.hsrp = func(string, time.Duration, <-chan struct{}, ...models.IPMode) ([]models.HSRPEntry, error) {
		calls.Add(1)
		return nil, fail
	}
	s.listen.vrrp = func(string, time.Duration, <-chan struct{}, ...models.IPMode) ([]models.VRRPEntry, error) {
		calls.Add(1)
		return nil, fail
	}
	s.listen.lldp = func(string, time.Duration, <-chan struct{}) ([]models.LLDPNeighbor, error) {
		calls.Add(1)
		return nil, fail
	}
	s.listen.cdp = func(string, time.Duration, <-chan struct{}) ([]models.CDPNeighbor, error) {
		calls.Add(1)
		return nil, fail
	}

	s.Start()
	waitStatus(t, s, "done")
	waitCond(t, "a second round", func() bool { return calls.Load() >= 8 })
	s.Stop()
	waitCond(t, "Stop to end the loop", func() bool { return countGoroutines(listenLoop) == 0 })

	errLine := regexp.MustCompile(`\[ERROR\] (HSRP|VRRP|LLDP|CDP) listener error: socket: operation not permitted$`)
	got := make(map[string]int)
	for _, m := range logMatches(buf, errLine) {
		got[m[1]]++
	}
	if want := map[string]int{"HSRP": 1, "VRRP": 1, "LLDP": 1, "CDP": 1}; !maps.Equal(got, want) {
		t.Errorf("listener errors logged %v, want %v", got, want)
	}
	backoffLine := regexp.MustCompile(`\[WARN\] protocol listeners: .* \(retrying with backoff\)$`)
	if n := len(logMatches(buf, backoffLine)); n != 1 {
		t.Errorf("%d backoff warnings, want 1", n)
	}
}
