package oui

import (
	"testing"
	"time"
)

// Old lists are used at once, without a request, and downloaded by Refresh;
// a list there is no copy of is waited for.
func TestLoadOUIDoesNotWaitForOldLists(t *testing.T) {
	s, dir := serveLists(t)
	writeStaleCaches(t, dir)
	want := s.setAll("")

	db, err := LoadOUI()
	if err != nil {
		t.Fatal(err)
	}
	wantCalls(t, "of LoadOUI with old lists", s.calls, map[string]int{})
	if v := db.Vendors["3C:AA:BB"]; v != "Stale Vendor" || !db.NeedsRefresh() {
		t.Fatalf("vendor %q, NeedsRefresh %v; want the old list's and true", v, db.NeedsRefresh())
	}
	next := db.Refresh()
	wantCalls(t, "of Refresh", s.calls, eachOnce)
	if next == nil {
		t.Fatal("Refresh returned no database")
	}
	wantVendors(t, "after Refresh", next, want)
	if v := db.Vendors["3C:AA:01"]; v != "" || next.NeedsRefresh() {
		t.Errorf("the old database has %q, the new one NeedsRefresh %v; want none and false", v, next.NeedsRefresh())
	}
	// One loaded before the download asks no more, and gets the same lists.
	again := db.Refresh()
	wantCalls(t, "of a second Refresh", s.calls, eachOnce)
	if again == nil {
		t.Fatal("the second Refresh returned no database")
	}
	wantVendors(t, "after a second Refresh", again, want)
	if next.Refresh() != nil {
		t.Error("Refresh of the new database returned another one")
	}
}

// One list that fails keeps its old copy; the others are replaced. When all
// fail there is no new database, and none is due for ouiRetryDelay.
func TestRefreshKeepsWhatFails(t *testing.T) {
	s, dir := serveLists(t)
	now := time.Now()
	setClock(t, &now)
	writeStaleCaches(t, dir)

	db, _ := LoadOUI()
	if db.Refresh() != nil {
		t.Error("Refresh returned a database though every download failed")
	}
	if db, _ = LoadOUI(); db.NeedsRefresh() {
		t.Error("a refresh is due right after one failed")
	}
	now = now.Add(ouiRetryDelay)
	s.set("/mam.txt", ieeeList("02", "Medium"))
	if db, _ = LoadOUI(); !db.NeedsRefresh() {
		t.Fatal("no refresh is due once the delay has passed")
	}
	next := db.Refresh()
	if next == nil {
		t.Fatal("Refresh returned no database though one list was downloaded")
	}
	wantVendors(t, "after one list was downloaded", next, map[string]string{"3C:AA:02": "Medium", "3C:AA:BB": "Stale Vendor"})
}

// What online lookups found, before Refresh or after it, is known to the
// database it returns: a mail waiting for a lookup reads the answer there.
func TestRefreshKeepsOnlineAnswers(t *testing.T) {
	s, dir := serveLists(t)
	writeStaleCaches(t, dir)
	s.setAll("")
	db, _ := LoadOUI()
	set := func(prefix, vendor string) {
		db.apiMu.Lock()
		defer db.apiMu.Unlock()
		db.setAPICacheLocked(prefix, vendor)
	}
	set("00:11:22", "Before")
	next := db.Refresh()
	set("00:11:33", "After")
	set("00:11:44", "")
	for mac, want := range map[[6]byte]string{{0, 0x11, 0x22}: "Before", {0, 0x11, 0x33}: "After", {0, 0x11, 0x44}: "Unknown"} {
		if v, final := next.LookupCached(mac[:]); v != want || !final {
			t.Errorf("%x: %q (final %v), want %q", mac, v, final, want)
		}
	}
}
