package oui

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// listServer answers each path with its body in lists, 503 for one it has
// none for, and counts the requests by path.
type listServer struct {
	mu    sync.Mutex
	lists map[string]string
	calls map[string]int
}

// serveLists points every OUI download at a listServer without any list,
// isolates HOME, and returns the server and the cache dir.
func serveLists(t *testing.T) (*listServer, string) {
	t.Helper()
	_, dir := failingSources(t)
	s := &listServer{lists: map[string]string{}, calls: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.calls[r.URL.Path]++
		body, ok := s.lists[r.URL.Path]
		s.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	ouiURLs = []string{srv.URL + "/oui.txt", srv.URL + "/mirror/oui.txt", srv.URL + "/manuf"}
	extendedOUIURLs[0].url = srv.URL + "/mam.txt"
	extendedOUIURLs[1].url = srv.URL + "/oui36.txt"
	return s, dir
}

func (s *listServer) set(path, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lists[path] = body
}

// load runs LoadOUI and returns the database and the requests it made.
func (s *listServer) load(t *testing.T) (*OUIDatabase, map[string]int) {
	t.Helper()
	s.mu.Lock()
	s.calls = map[string]int{}
	s.mu.Unlock()
	db, err := LoadOUI()
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return db, s.calls
}

// ieeeList is an IEEE list long enough to be taken for one. It names vendor
// for the prefix 3C-AA-xx, xx being last.
func ieeeList(last, vendor string) string {
	var b strings.Builder
	for i := range minOUIEntries {
		fmt.Fprintf(&b, "3C-%02X-%02X   (hex)\t\tFiller\n", i>>8, i&0xff)
	}
	fmt.Fprintf(&b, "3C-AA-%s   (hex)\t\t%s\n", last, vendor)
	return b.String()
}

func wantCalls(t *testing.T, when string, got, want map[string]int) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("requests %s = %v, want %v", when, got, want)
	}
}

// setClock makes ouiNow return *now.
func setClock(t *testing.T, now *time.Time) {
	t.Helper()
	old := ouiNow
	ouiNow = func() time.Time { return *now }
	t.Cleanup(func() { ouiNow = old })
}

var allFailed = map[string]int{"/oui.txt": 1, "/mirror/oui.txt": 1, "/manuf": 1, "/mam.txt": 1, "/oui36.txt": 1}

// noListWait is how long a failed download waits while there is no list at
// all; with an old one it waits ouiRetryDelay.
const noListWait = 10 * time.Minute

func TestNoCacheDownloadedOnceTheDelayPassed(t *testing.T) {
	s, dir := serveLists(t)
	now := time.Now()
	setClock(t, &now)

	_, calls := s.load(t)
	wantCalls(t, "without a cache", calls, allFailed)

	s.set("/oui.txt", ieeeList("01", "Large"))
	s.set("/mam.txt", ieeeList("02", "Medium"))
	s.set("/oui36.txt", ieeeList("03", "Small"))
	now = now.Add(noListWait - time.Minute)
	db, calls := s.load(t)
	wantCalls(t, "before the retry time", calls, map[string]int{})
	if v := db.Vendors["3C:AA:01"]; v != "" {
		t.Errorf("vendor %q before the retry time, want none", v)
	}

	now = now.Add(2 * time.Minute)
	db, calls = s.load(t)
	wantCalls(t, "once the retry time passed", calls, map[string]int{"/oui.txt": 1, "/mam.txt": 1, "/oui36.txt": 1})
	for prefix, want := range map[string]string{"3C:AA:01": "Large", "3C:AA:02": "Medium", "3C:AA:03": "Small"} {
		if v := db.Vendors[prefix]; v != want {
			t.Errorf("vendor of %s = %q, want %q", prefix, v, want)
		}
	}

	_, calls = s.load(t)
	wantCalls(t, "with fresh caches", calls, map[string]int{})

	// The download that worked cleared the failure before it.
	for _, name := range []string{"oui.txt", "mam.txt", "oui36.txt"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	_, calls = s.load(t)
	wantCalls(t, "after the caches were removed", calls, map[string]int{"/oui.txt": 1, "/mam.txt": 1, "/oui36.txt": 1})
}

// Each list waits for its own failure, and a list one of its sources gave
// has not failed.
func TestNoCacheOnlyTheFailedListWaits(t *testing.T) {
	s, _ := serveLists(t)
	now := time.Now()
	setClock(t, &now)
	s.set("/mirror/oui.txt", ieeeList("01", "Large"))
	s.set("/oui36.txt", ieeeList("03", "Small"))

	_, calls := s.load(t)
	wantCalls(t, "of the first load", calls, map[string]int{"/oui.txt": 1, "/mirror/oui.txt": 1, "/mam.txt": 1, "/oui36.txt": 1})

	db, calls := s.load(t)
	wantCalls(t, "of the second load", calls, map[string]int{})
	for prefix, want := range map[string]string{"3C:AA:01": "Large", "3C:AA:03": "Small"} {
		if v := db.Vendors[prefix]; v != want {
			t.Errorf("vendor of %s = %q, want %q", prefix, v, want)
		}
	}

	now = now.Add(noListWait + time.Minute)
	_, calls = s.load(t)
	wantCalls(t, "once the retry time passed", calls, map[string]int{"/mam.txt": 1})
}

// Which wait applies is told by what there is when the list is loaded, not
// by what there was when the download failed.
func TestCacheAppearsAfterAFailureWithoutOne(t *testing.T) {
	s, dir := serveLists(t)
	now := time.Now()
	setClock(t, &now)
	_, calls := s.load(t)
	wantCalls(t, "without a cache", calls, allFailed)

	writeStaleCaches(t, dir)
	now = now.Add(ouiRetryDelay - time.Minute)
	db, calls := s.load(t)
	wantCalls(t, "with an old cache before six hours", calls, map[string]int{})
	if v := db.Vendors["3C:AA:BB"]; v != "Stale Vendor" {
		t.Errorf("vendor %q, want the old cache's", v)
	}
	now = now.Add(2 * time.Minute)
	_, calls = s.load(t)
	wantCalls(t, "with an old cache after six hours", calls, allFailed)
}

func TestCacheRemovedAfterAFailureWithOne(t *testing.T) {
	s, dir := serveLists(t)
	now := time.Now()
	setClock(t, &now)
	writeStaleCaches(t, dir)
	_, calls := s.load(t)
	wantCalls(t, "with an old cache", calls, allFailed)

	for _, name := range []string{"oui.txt", "mam.txt", "oui36.txt"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(noListWait - time.Minute)
	_, calls = s.load(t)
	wantCalls(t, "without the cache before ten minutes", calls, map[string]int{})
	now = now.Add(2 * time.Minute)
	_, calls = s.load(t)
	wantCalls(t, "without the cache after ten minutes", calls, allFailed)
}

// The failures are kept in memory only: a new process tries at once.
func TestNoCacheTriedAgainByANewProcess(t *testing.T) {
	s, _ := serveLists(t)
	s.load(t)
	_, calls := s.load(t)
	wantCalls(t, "of the same process", calls, map[string]int{})

	ouiListMu.Lock()
	old := ouiFailedAt
	ouiFailedAt = map[string]time.Time{}
	ouiListMu.Unlock()
	t.Cleanup(func() {
		ouiListMu.Lock()
		ouiFailedAt = old
		ouiListMu.Unlock()
	})
	_, calls = s.load(t)
	wantCalls(t, "of a new process", calls, allFailed)
}

// apiTransport sends the online lookups to the server at addr, whatever
// host they ask, and everything else where it goes.
type apiTransport struct {
	addr string
	next http.RoundTripper
}

func (a apiTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme == "https" {
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host = "http", a.addr
	}
	return a.next.RoundTrip(r)
}

// While the download waits, vendors come from custom-oui.conf and the
// online lookup.
func TestNoCacheVendorsStillLookedUpOnline(t *testing.T) {
	s, _ := serveLists(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "Acme Networks")
	}))
	t.Cleanup(api.Close)
	old := http.DefaultTransport
	http.DefaultTransport = apiTransport{addr: api.Listener.Addr().String(), next: old}
	t.Cleanup(func() { http.DefaultTransport = old })

	s.load(t)
	db, calls := s.load(t)
	wantCalls(t, "while the download waits", calls, map[string]int{})

	if v := db.Lookup(net.HardwareAddr{0x52, 0x54, 0x00, 1, 2, 3}); v != "QEMU/KVM" {
		t.Errorf("vendor from custom-oui.conf = %q, want QEMU/KVM", v)
	}
	got := make(chan string, 1)
	if !db.LookupOnline(net.HardwareAddr{0x3c, 0xaa, 0xbb, 1, 2, 3}, func(v string) { got <- v }) {
		t.Fatal("LookupOnline took no lookup")
	}
	select {
	case v := <-got:
		if v != "Acme Networks" {
			t.Errorf("vendor looked up online = %q, want Acme Networks", v)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the online lookup did not end")
	}
	waitAPIIdle(t, db)
}

// Wireshark's list, the last source of oui.txt, names the blocks of a shared
// prefix by a mask. A block it does not name is of no known company, and the
// online lookup, which asks by the prefix, must not name one.
func TestBlocksOfASharedPrefixInWiresharkList(t *testing.T) {
	s, _ := serveLists(t)
	var b strings.Builder
	for i := range minOUIEntries {
		fmt.Fprintf(&b, "3C:%02X:%02X\tFiller\tFiller\n", i>>8, i&0xff)
	}
	b.WriteString("C8:5C:E2\tIEEERegistra\tIEEE Registration Authority\n" +
		"C8:5C:E2:70:00:00/28\tSeven\tSeven Ltd.\n" +
		"8c-1f-64-af-a0-00/36\tSmallOne\tSmall One\n" +
		"00:11:22\tWhole\tWhole Prefix Inc.\n")
	s.set("/manuf", b.String())
	db, _ := s.load(t)

	for _, c := range []struct {
		mac, want string
		final     bool
	}{
		{"c8:5c:e2:71:00:01", "Seven Ltd.", true},
		{"c8:5c:e2:11:00:01", "Unknown", true},
		{"8c:1f:64:af:a0:01", "Small One", true},
		{"8c:1f:64:11:10:01", "Unknown", true},
		{"00:11:22:33:44:55", "Whole Prefix Inc.", true},
		{"00:11:23:33:44:55", "Unknown", false}, // not shared: asked online
	} {
		mac, err := net.ParseMAC(c.mac)
		if err != nil {
			t.Fatal(err)
		}
		if v, final := db.LookupCached(mac); v != c.want || final != c.final {
			t.Errorf("%s: %q (final %v), want %q (final %v)", c.mac, v, final, c.want, c.final)
		}
	}
}
