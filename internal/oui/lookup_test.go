package oui

import (
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeTransport struct {
	calls atomic.Int32
	body  string
}

func (f *fakeTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.calls.Add(1)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(f.body)), Header: http.Header{}}, nil
}

func withTransport(t *testing.T, body string) *fakeTransport {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	ft := &fakeTransport{body: body}
	old := http.DefaultTransport
	http.DefaultTransport = ft
	t.Cleanup(func() { http.DefaultTransport = old })
	return ft
}

func emptyDB() *OUIDatabase {
	return &OUIDatabase{Vendors: map[string]string{}, apiCache: map[string]string{}}
}

func TestLookupSkipsOnlineForLocallyAdministered(t *testing.T) {
	ft := withTransport(t, "Some Vendor")
	mac, _ := net.ParseMAC("02:11:22:33:44:55")
	if got := emptyDB().Lookup(mac); got != "LAA(Virtual/Local)" {
		t.Fatalf("Lookup = %q", got)
	}
	if n := ft.calls.Load(); n != 0 {
		t.Fatalf("%d online lookups for a locally administered MAC", n)
	}
}

func TestLookupRejectsBlockPage(t *testing.T) {
	withTransport(t, "<html><body>Access to this site is blocked</body></html>")
	mac, _ := net.ParseMAC("3c:aa:bb:00:00:02")
	if got := emptyDB().Lookup(mac); got != "Unknown" {
		t.Fatalf("Lookup = %q, want Unknown", got)
	}
}

func TestLookupPersistsOnlyHits(t *testing.T) {
	withTransport(t, "Acme Networks")
	db := emptyDB()
	mac, _ := net.ParseMAC("3c:aa:bb:00:00:02")
	if got := db.Lookup(mac); got != "Acme Networks" {
		t.Fatalf("Lookup = %q", got)
	}
	db.apiMu.Lock()
	db.apiCache["3C:AA:CC"] = "" // a miss
	db.apiMu.Unlock()
	db.saveAPICache()
	data, err := os.ReadFile(apiCachePath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "3C:AA:BB\tAcme Networks") || strings.Contains(string(data), "3C:AA:CC") {
		t.Fatalf("cache file:\n%s", data)
	}
}

// gatedTransport answers each request with status and body once open is
// closed, and counts the requests.
type gatedTransport struct {
	calls  atomic.Int32
	open   chan struct{}
	status int
	body   string
}

func withGate(t *testing.T, status int, body string) *gatedTransport {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	g := &gatedTransport{open: make(chan struct{}), status: status, body: body}
	old := http.DefaultTransport
	http.DefaultTransport = g
	t.Cleanup(func() { http.DefaultTransport = old })
	return g
}

func (g *gatedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	g.calls.Add(1)
	select {
	case <-g.open:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	return &http.Response{StatusCode: g.status, Body: io.NopCloser(strings.NewReader(g.body)), Header: http.Header{}}, nil
}

// waitAPIIdle waits until no online lookup is queued or running.
func waitAPIIdle(t *testing.T, db *OUIDatabase) {
	t.Helper()
	for i := 0; ; i++ {
		db.apiMu.Lock()
		busy := db.apiWorker || len(db.apiJobs) > 0
		db.apiMu.Unlock()
		if !busy {
			return
		}
		if i == 1000 {
			t.Fatal("the online lookups did not end")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestLookupCachedDoesNotAskOnline(t *testing.T) {
	g := withGate(t, http.StatusOK, "Acme Networks")
	db := emptyDB()
	db.Vendors["00:11:22"] = "Vendor A"
	for _, c := range []struct {
		mac    string
		vendor string
		final  bool
	}{
		{"00:11:22:00:00:01", "Vendor A", true},
		{"02:11:22:00:00:01", "LAA(Virtual/Local)", true},
		{"3c:aa:bb:00:00:02", "Unknown", false},
	} {
		mac, _ := net.ParseMAC(c.mac)
		if v, final := db.LookupCached(mac); v != c.vendor || final != c.final {
			t.Errorf("LookupCached(%s) = %q, %v; want %q, %v", c.mac, v, final, c.vendor, c.final)
		}
	}
	if n := g.calls.Load(); n != 0 {
		t.Fatalf("%d online requests", n)
	}

	close(g.open)
	mac, _ := net.ParseMAC("3c:aa:bb:00:00:02")
	if v := db.Lookup(mac); v != "Acme Networks" {
		t.Fatalf("Lookup = %q", v)
	}
	if v, final := db.LookupCached(mac); v != "Acme Networks" || !final {
		t.Fatalf("LookupCached after the online answer = %q, %v", v, final)
	}
}

// However many ask for one prefix at once, in the background or waiting
// for it, it is asked online once, and every one of them gets the answer.
func TestLookupOnlineOncePerPrefix(t *testing.T) {
	g := withGate(t, http.StatusOK, "Acme Networks")
	db := emptyDB()
	got := make(chan string, 20)
	for i := range 10 {
		mac := net.HardwareAddr{0x3c, 0xaa, 0xbb, 0, 0, byte(i)}
		db.LookupOnline(mac, func(v string) { got <- v })
	}
	for i := range 3 {
		go func() {
			got <- db.Lookup(net.HardwareAddr{0x3c, 0xaa, 0xbb, 1, 0, byte(i)})
		}()
	}
	for i := 0; g.calls.Load() == 0; i++ {
		if i == 500 {
			t.Fatal("no online request")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if n := g.calls.Load(); n != 1 {
		t.Fatalf("%d online requests while one is open, want 1", n)
	}
	close(g.open)
	for range 13 {
		select {
		case v := <-got:
			if v != "Acme Networks" {
				t.Fatalf("answer = %q", v)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("an asker got no answer")
		}
	}
	waitAPIIdle(t, db)
	if n := g.calls.Load(); n != 1 {
		t.Fatalf("%d online requests, want 1", n)
	}

	// Answered from the cache now, still on another goroutine.
	db.LookupOnline(net.HardwareAddr{0x3c, 0xaa, 0xbb, 2, 0, 0}, func(v string) { got <- v })
	if v := <-got; v != "Acme Networks" || g.calls.Load() != 1 {
		t.Fatalf("cached answer = %q after %d requests", v, g.calls.Load())
	}
}

// A prefix no API knows is answered Unknown, and asked online only once.
func TestLookupOnlineMiss(t *testing.T) {
	g := withGate(t, http.StatusNotFound, "not found")
	close(g.open)
	db := emptyDB()
	got := make(chan string, 1)
	mac, _ := net.ParseMAC("3c:aa:bb:00:00:02")
	db.LookupOnline(mac, func(v string) { got <- v })
	if v := <-got; v != "Unknown" {
		t.Fatalf("answer = %q, want Unknown", v)
	}
	waitAPIIdle(t, db)
	asked := g.calls.Load()
	db.LookupOnline(mac, func(v string) { got <- v })
	if v := <-got; v != "Unknown" || g.calls.Load() != asked {
		t.Fatalf("second answer = %q, requests %d -> %d", v, asked, g.calls.Load())
	}
}

// The background queue holds maxAPIQueued prefixes at most; one past that
// is not queued, and is not answered.
func TestLookupOnlineQueueBound(t *testing.T) {
	g := withGate(t, http.StatusNotFound, "")
	db := &OUIDatabase{Vendors: map[string]string{}}
	var answered atomic.Int32
	accepted := 0
	for i := range maxAPIQueued + 10 {
		mac := net.HardwareAddr{0x3c, byte(i >> 8), byte(i), 0, 0, 1}
		if db.LookupOnline(mac, func(string) { answered.Add(1) }) {
			accepted++
		}
	}
	db.apiMu.Lock()
	queued, jobs := len(db.apiQueue), len(db.apiJobs)
	db.apiMu.Unlock()
	if queued > maxAPIQueued || jobs > maxAPIQueued+1 || jobs < maxAPIQueued || accepted != jobs {
		t.Fatalf("queued %d, lookups %d, accepted %d; want at most %d queued, every lookup accepted", queued, jobs, accepted, maxAPIQueued)
	}
	close(g.open)
	waitAPIIdle(t, db)
	if n := answered.Load(); int(n) != jobs {
		// The answers run on their own goroutine after the lookup ends.
		for i := 0; int(answered.Load()) != jobs && i < 500; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if n = answered.Load(); int(n) != jobs {
			t.Fatalf("%d answers, want %d", n, jobs)
		}
	}
}

// One waiting for an answer while it holds a lock gets it even when another
// one waiting for the same answer needs that lock to take it.
func TestLookupOnlineAnswersEachWaiterApart(t *testing.T) {
	g := withGate(t, http.StatusOK, "Acme Networks")
	db := emptyDB()
	var mu sync.Mutex
	first := make(chan string, 1)
	db.LookupOnline(net.HardwareAddr{0x3c, 0xaa, 0xbb, 0, 0, 1}, func(v string) {
		mu.Lock()
		defer mu.Unlock()
		first <- v
	})
	for i := 0; g.calls.Load() == 0; i++ {
		if i == 500 {
			t.Fatal("no online request")
		}
		time.Sleep(10 * time.Millisecond)
	}
	second := make(chan string, 1)
	go func() {
		mu.Lock()
		defer mu.Unlock()
		second <- db.Lookup(net.HardwareAddr{0x3c, 0xaa, 0xbb, 0, 0, 2})
	}()
	time.Sleep(100 * time.Millisecond)
	close(g.open)
	for _, ch := range []chan string{second, first} {
		select {
		case v := <-ch:
			if v != "Acme Networks" {
				t.Fatalf("answer = %q", v)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("a waiter got no answer: the answers wait for one another")
		}
	}
}
