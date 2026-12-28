package oui

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// serveOUI points every source at a server that answers 200 with body.
func serveOUI(t *testing.T, body string) string {
	t.Helper()
	_, dir := failingSources(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, body) }))
	t.Cleanup(srv.Close)
	for i := range ouiURLs {
		ouiURLs[i] = srv.URL
	}
	for i := range extendedOUIURLs {
		extendedOUIURLs[i].url = srv.URL
	}
	return dir
}

// A login page answered with 200 in place of the list leaves the old one.
func TestJunkAnswerKeepsTheOldList(t *testing.T) {
	dir := serveOUI(t, "<html><body>Please log in to the network</body></html>")
	writeStaleCaches(t, dir)
	db, err := LoadOUI()
	if err != nil {
		t.Fatal(err)
	}
	if v := db.Vendors["3C:AA:BB"]; v != "Stale Vendor" {
		t.Errorf("vendor %q, want the old list's", v)
	}
	for _, name := range []string{"oui.txt", "mam.txt", "oui36.txt"} {
		if b, _ := os.ReadFile(filepath.Join(dir, name)); !strings.Contains(string(b), "Stale Vendor") {
			t.Errorf("%s was replaced with %q", name, b)
		}
	}
}

// A real list replaces the old one and leaves no temporary file behind.
func TestDownloadedListReplacesTheOldOne(t *testing.T) {
	var b strings.Builder
	for i := range minOUIEntries {
		fmt.Fprintf(&b, "3C-00-%02X   (hex)\t\tVendor %d\n", i%8, i%8) // blocks of MA-M share a prefix
	}
	dir := serveOUI(t, b.String())
	writeStaleCaches(t, dir)
	db, err := LoadOUI()
	if err != nil {
		t.Fatal(err)
	}
	if v := db.Vendors["3C:00:07"]; v != "Vendor 7" {
		t.Errorf("vendor %q, want the new list's", v)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.Contains(f.Name(), ".tmp-") {
			t.Errorf("%s left behind", f.Name())
		}
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "oui.txt")); string(got) != b.String() {
		t.Errorf("oui.txt holds %d bytes, want the %d downloaded", len(got), b.Len())
	}
}
