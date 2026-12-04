package oui

import (
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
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
