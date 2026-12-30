package oui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// failingSources points every OUI download at a local server that answers
// 503, isolates HOME, and returns the request counter and the cache dir.
func failingSources(t *testing.T) (*atomic.Int32, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)

	oldURLs, oldExt := ouiURLs, extendedOUIURLs
	t.Cleanup(func() { ouiURLs, extendedOUIURLs = oldURLs, oldExt })
	ouiURLs = []string{srv.URL + "/oui.txt", srv.URL + "/mirror/oui.txt", srv.URL + "/manuf"}
	extendedOUIURLs = []struct {
		name  string
		url   string
		cache string
	}{
		{"MA-M(28bit)", srv.URL + "/mam.txt", "mam.txt"},
		{"MA-S(36bit)", srv.URL + "/oui36.txt", "oui36.txt"},
	}
	return &calls, filepath.Join(home, ".cache", "net-finder")
}

// writeStaleCaches leaves an oui.txt, mam.txt and oui36.txt older than
// ouiMaxAge in dir.
func writeStaleCaches(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-ouiMaxAge - 24*time.Hour)
	for _, name := range []string{"oui.txt", "mam.txt", "oui36.txt"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("3C-AA-BB   (hex)\t\tStale Vendor\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
}

// loadAndRefresh loads the database as a scan does: with the lists there
// are, and then with those due downloaded.
func loadAndRefresh(t *testing.T) *OUIDatabase {
	t.Helper()
	db, err := LoadOUI()
	if err != nil {
		t.Fatal(err)
	}
	if db.NeedsRefresh() {
		if next := db.Refresh(); next != nil {
			return next
		}
	}
	return db
}

func TestLoadOUIStaleCacheFailedDownloadNotRetriedEachLoad(t *testing.T) {
	calls, dir := failingSources(t)
	writeStaleCaches(t, dir)

	var got []int32
	for range 3 {
		db := loadAndRefresh(t)
		if v := db.Vendors["3C:AA:BB"]; v != "Stale Vendor" {
			t.Fatalf("vendor from stale cache = %q, want Stale Vendor", v)
		}
		got = append(got, calls.Load())
	}
	if got[0] != 5 || got[1] != 5 || got[2] != 5 {
		t.Fatalf("requests after each LoadOUI = %v, want [5 5 5]", got)
	}
}

func TestLoadOUIStaleCacheRetriedAfterDelay(t *testing.T) {
	calls, dir := failingSources(t)
	writeStaleCaches(t, dir)
	now := time.Now()
	oldNow := ouiNow
	ouiNow = func() time.Time { return now }
	t.Cleanup(func() { ouiNow = oldNow })

	load := func() int32 {
		t.Helper()
		loadAndRefresh(t)
		return calls.Load()
	}
	if got := load(); got != 5 {
		t.Fatalf("requests after first LoadOUI = %d, want 5", got)
	}
	now = now.Add(ouiRetryDelay - time.Minute)
	if got := load(); got != 5 {
		t.Fatalf("requests before the retry time = %d, want 5", got)
	}
	now = now.Add(2 * time.Minute)
	if got := load(); got != 10 {
		t.Fatalf("requests once the retry time passed = %d, want 10", got)
	}
	if got := load(); got != 10 {
		t.Fatalf("requests right after the second failure = %d, want 10", got)
	}
}

func TestLoadOUINoCacheFailedDownloadNotRetriedEachLoad(t *testing.T) {
	calls, _ := failingSources(t)

	var got []int32
	for range 3 {
		if _, err := LoadOUI(); err != nil {
			t.Fatal(err)
		}
		got = append(got, calls.Load())
	}
	if got[0] != 5 || got[1] != 5 || got[2] != 5 {
		t.Fatalf("requests after each LoadOUI = %v, want [5 5 5]", got)
	}
}
