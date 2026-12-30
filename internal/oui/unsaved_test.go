package oui

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// blockCache puts a plain file where the cache dir goes, so that no list can
// be saved, not even by root.
func blockCache(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dir), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0644); err != nil {
		t.Fatal(err)
	}
}

func wantVendors(t *testing.T, when string, db *OUIDatabase, want map[string]string) {
	t.Helper()
	for prefix, w := range want {
		if v := db.Vendors[prefix]; v != w {
			t.Errorf("vendor of %s %s = %q, want %q", prefix, when, v, w)
		}
	}
}

func (s *listServer) setAll(suffix string) map[string]string {
	s.set("/oui.txt", ieeeList("01", "Large"+suffix))
	s.set("/mam.txt", ieeeList("02", "Medium"+suffix))
	s.set("/oui36.txt", ieeeList("03", "Small"+suffix))
	return map[string]string{"3C:AA:01": "Large" + suffix, "3C:AA:02": "Medium" + suffix, "3C:AA:03": "Small" + suffix}
}

func (s *listServer) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lists = map[string]string{}
}

var eachOnce = map[string]int{"/oui.txt": 1, "/mam.txt": 1, "/oui36.txt": 1}

// Lists that could not be saved used to be downloaded again by every scan.
func TestUnsavedListNotDownloadedEachLoad(t *testing.T) {
	s, dir := serveLists(t)
	now := time.Now()
	setClock(t, &now)
	blockCache(t, dir)
	want := s.setAll("")

	db, calls := s.load(t)
	wantCalls(t, "of the first load", calls, eachOnce)
	wantVendors(t, "of the first load", db, want)
	for range 2 {
		db, calls = s.load(t)
		wantCalls(t, "of a later load", calls, map[string]int{})
		wantVendors(t, "of a later load", db, want)
	}

	// It ages like a saved one.
	want = s.setAll(" 2")
	now = now.Add(ouiMaxAge - time.Minute)
	_, calls = s.load(t)
	wantCalls(t, "before the list is old", calls, map[string]int{})
	now = now.Add(2 * time.Minute)
	db, calls = s.load(t)
	wantCalls(t, "once the list is old", calls, eachOnce)
	wantVendors(t, "once the list is old", db, want)

	// An old one is used on while its download fails, for six hours at a time.
	s.clear()
	now = now.Add(ouiMaxAge + time.Minute)
	_, calls = s.load(t)
	wantCalls(t, "of the failed refresh", calls, allFailed)
	now = now.Add(ouiRetryDelay - time.Minute)
	db, calls = s.load(t)
	wantCalls(t, "within six hours of the failure", calls, map[string]int{})
	wantVendors(t, "within six hours of the failure", db, want)
	now = now.Add(2 * time.Minute)
	_, calls = s.load(t)
	wantCalls(t, "after six hours", calls, allFailed)
}

// Once the cache can be written the list is saved, over an older one too,
// with the age it has, and the copy in memory is dropped.
func TestUnsavedListSavedLater(t *testing.T) {
	s, dir := serveLists(t)
	now := time.Now()
	setClock(t, &now)
	blockCache(t, dir)
	want := s.setAll("")
	s.load(t)

	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	writeStaleCaches(t, dir)
	downloaded := now
	now = now.Add(24 * time.Hour)
	db, calls := s.load(t)
	wantCalls(t, "once the cache can be written", calls, map[string]int{})
	wantVendors(t, "once the cache can be written", db, want)
	for _, name := range []string{"oui.txt", "mam.txt", "oui36.txt"} {
		p := filepath.Join(dir, name)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if d := info.ModTime().Sub(downloaded).Abs(); d > 2*time.Second {
			t.Errorf("%s is dated %v off its download", name, d)
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	_, calls = s.load(t)
	wantCalls(t, "after the saved lists were removed", calls, eachOnce)
}

// Scans replaced while they load overlap, here as the cache becomes
// writable.
func TestUnsavedListLoadedAtOnce(t *testing.T) {
	s, dir := serveLists(t)
	now := time.Now()
	setClock(t, &now)
	blockCache(t, dir)
	want := s.setAll("")

	loadAll := func(when string) {
		t.Helper()
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				db, err := LoadOUI()
				if err != nil {
					t.Error(err)
					return
				}
				wantVendors(t, when, db, want)
			})
		}
		if when == "as the cache becomes writable" {
			if err := os.Remove(dir); err != nil {
				t.Error(err)
			}
		}
		wg.Wait()
	}
	loadAll("without a list")
	_, calls := s.load(t)
	wantCalls(t, "after they all downloaded", calls, map[string]int{})
	loadAll("as the cache becomes writable")
	_, calls = s.load(t)
	wantCalls(t, "after the lists could be saved", calls, map[string]int{})
	for _, name := range []string{"oui.txt", "mam.txt", "oui36.txt"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
}
