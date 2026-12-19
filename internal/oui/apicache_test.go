package oui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// cacheHome points HOME at a temporary folder holding fresh, empty vendor
// files, so LoadOUI neither downloads nor touches the real cache.
func cacheHome(t *testing.T) {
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
}

// readAPICacheFile parses api-cache.txt, failing on any line that is not a
// comment or a prefix and vendor.
func readAPICacheFile(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile(apiCachePath())
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.HasSuffix(s, "\n") {
		t.Fatalf("api-cache.txt does not end with a newline:\n%.300s", s)
	}
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 2 || len(f[0]) != 8 || f[1] == "" {
			t.Fatalf("api-cache.txt has a broken line %q:\n%.300s", line, s)
		}
		if _, dup := got[f[0]]; dup {
			t.Fatalf("api-cache.txt has %s twice:\n%.300s", f[0], s)
		}
		got[f[0]] = f[1]
	}
	return got
}

func setAPICache(db *OUIDatabase, prefix, vendor string) {
	db.apiMu.Lock()
	db.setAPICacheLocked(prefix, vendor)
	db.apiMu.Unlock()
}

// Each scan loads an OUIDatabase of its own, and one replaced by a newer
// scan still finishes the lookups queued on it. A save by either keeps what
// the other saved.
func TestSaveAPICacheKeepsOtherInstances(t *testing.T) {
	cacheHome(t)
	older, _ := LoadOUI()
	newer, _ := LoadOUI()
	setAPICache(older, "00:11:22", "Old Scan Vendor")
	older.saveAPICache()
	setAPICache(newer, "00:33:44", "New Scan Vendor")
	newer.saveAPICache()
	setAPICache(older, "00:55:66", "Late Old Scan Vendor")
	setAPICache(older, "00:77:88", "") // a miss is still not saved
	older.saveAPICache()

	got := readAPICacheFile(t)
	want := map[string]string{
		"00:11:22": "Old Scan Vendor",
		"00:33:44": "New Scan Vendor",
		"00:55:66": "Late Old Scan Vendor",
	}
	if len(got) != len(want) {
		t.Fatalf("api-cache.txt = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("api-cache.txt = %v, want %v", got, want)
		}
	}

	// A database loaded afterwards sees all of them.
	next, _ := LoadOUI()
	for k, v := range want {
		if next.apiCache[k] != v {
			t.Fatalf("loaded apiCache[%s] = %q, want %q", k, next.apiCache[k], v)
		}
	}
}

// Two instances saving at once leave a whole file holding both.
func TestSaveAPICacheConcurrent(t *testing.T) {
	cacheHome(t)
	big, _ := LoadOUI()
	small, _ := LoadOUI()
	want := map[string]string{"AA:BB:CC": "Small"}
	for i := 0; i < 200; i++ {
		k, v := fmt.Sprintf("00:00:%02X", i), fmt.Sprintf("Big Vendor Number %d", i)
		setAPICache(big, k, v)
		want[k] = v
	}
	setAPICache(small, "AA:BB:CC", "Small")
	for round := 0; round < 300; round++ {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); big.saveAPICache() }()
		go func() { defer wg.Done(); small.saveAPICache() }()
		wg.Wait()
		got := readAPICacheFile(t)
		if len(got) != len(want) {
			t.Fatalf("round %d: api-cache.txt holds %d prefixes, want %d", round, len(got), len(want))
		}
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("round %d: api-cache.txt[%s] = %q, want %q", round, k, got[k], v)
			}
		}
	}
	entries, err := os.ReadDir(filepath.Dir(apiCachePath()))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		switch e.Name() {
		case "oui.txt", "mam.txt", "oui36.txt", "api-cache.txt", "custom-oui.conf":
		default:
			t.Fatalf("a stray file %s is left in the cache folder", e.Name())
		}
	}
}
