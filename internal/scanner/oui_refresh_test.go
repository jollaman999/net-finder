package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/oui"
)

// vendorSite serves the vendor lists, whatever address they are asked at,
// from a local server. A request is held until open is closed.
type vendorSite struct {
	open  chan struct{}
	once  sync.Once
	mu    sync.Mutex
	lists map[string]string // file name -> body; 503 for any other
	calls map[string]int    // file name -> requests
}

func (v *vendorSite) release() { v.once.Do(func() { close(v.open) }) }

func (v *vendorSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := path.Base(r.URL.Path)
	v.mu.Lock()
	v.calls[name]++
	v.mu.Unlock()
	<-v.open
	v.mu.Lock()
	body, ok := v.lists[name]
	v.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	io.WriteString(w, body)
}

func (v *vendorSite) asked() map[string]int {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make(map[string]int)
	for k, n := range v.calls {
		out[k] = n
	}
	return out
}

type toHost struct {
	host string
	next http.RoundTripper
}

func (h toHost) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL = &url.URL{Scheme: "http", Host: h.host, Path: r.URL.Path}
	return h.next.RoundTrip(r)
}

// vendorList is a list long enough to be taken for one, with lines added.
func vendorList(lines string) string {
	var b strings.Builder
	for i := range 1100 {
		fmt.Fprintf(&b, "3C-%02X-%02X   (hex)\t\tFiller\n", i>>8, i&0xff)
	}
	return b.String() + lines
}

const (
	oldNames = "00-11-22   (hex)\t\tOld A\n00-11-33   (hex)\t\tOld B\n00-11-44   (hex)\t\tOld Shared\n"
	newNames = "00-11-22   (hex)\t\tNew A\n00-11-33   (hex)\t\tNew B\n00-11-44   (hex)\t\tIEEE Registration Authority\n00-11-55   (hex)\t\tNew C\n"
	newMAM   = "00-11-44   (hex)\t\tSeven Ltd.\n700000-7FFFFF     (base 16)\t\tSeven Ltd.\n"
)

// oldVendorLists gives the vendor lists of HOME an age of 30 days, with
// oldNames in oui.txt, and serves newer ones from a local server.
func oldVendorLists(t *testing.T) *vendorSite {
	t.Helper()
	cache := filepath.Join(os.Getenv("HOME"), ".cache", "net-finder")
	old := time.Now().Add(-30 * 24 * time.Hour)
	for f, body := range map[string]string{"oui.txt": oldNames, "mam.txt": "\n", "oui36.txt": "\n"} {
		p := filepath.Join(cache, f)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	v := &vendorSite{open: make(chan struct{}), calls: map[string]int{},
		lists: map[string]string{"oui.txt": vendorList(newNames), "mam.txt": vendorList(newMAM), "oui36.txt": vendorList("")}}
	srv := httptest.NewServer(v)
	t.Cleanup(srv.Close)
	t.Cleanup(v.release)
	orig := http.DefaultTransport
	http.DefaultTransport = toHost{srv.Listener.Addr().String(), orig}
	t.Cleanup(func() { http.DefaultTransport = orig })
	return v
}

func dbName(s *Scanner, prefix string) string {
	if db := s.ouiDB(); db != nil {
		return db.Vendors[prefix]
	}
	return ""
}

// listOldVendors lists hosts, conflicts, servers and alerts with the names
// of oldNames.
func listOldVendors(s *Scanner) {
	const a, b, shared, online, later = "00:11:22:00:00:01", "00:11:33:00:00:02", "00:11:44:10:00:03", "00:11:66:00:00:04", "00:11:55:00:00:05"
	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	s.state.Hosts = []models.HostEntry{
		{IP: "192.0.2.1", MAC: a, Vendor: "Old A", IPVersion: 4, IsBond: true, BondMACs: []string{a, b}, BondVendors: []string{"Old A", "Old B"}},
		{IP: "192.0.2.2", MAC: shared, Vendor: "Old Shared", IPVersion: 4},
		{IP: "192.0.2.3", MAC: online, Vendor: "Found Online", IPVersion: 4},
		{IP: "192.0.2.4", MAC: later, Vendor: "Unknown", IPVersion: 4},
		{IP: "192.0.2.5", IPVersion: 4},
	}
	s.state.Conflicts = []models.ConflictEntry{{IP: "192.0.2.9", MACs: []string{a, b}, Vendors: []string{"Old A", "Old B"}, Kind: "conflict"}}
	s.state.DHCPServers = []models.DHCPServerJSON{{ServerMAC: a, Vendor: "Old A"}}
	s.state.DHCPv6Servers = []models.DHCPv6ServerJSON{{ServerMAC: b, Vendor: "Old B"}}
	s.state.ARPAlerts = []models.ARPSpoofAlert{{IP: "192.0.2.9", OldMACs: []string{a}, OldVendors: []string{"Old A"}, NewMAC: b, NewVendor: "Old B"}}
	s.state.NDPAlerts = []models.NDPSpoofAlert{{IP: "2001:db8::9", OldMACs: []string{b}, OldVendors: []string{"Old B"}, NewMAC: a, NewVendor: "Old A"}}
	s.ssh.init()
	s.ssh.seen["t1"] = map[string]*sshSighting{"192.0.2.1": {at: time.Now(), macs: map[string]sshMAC{a: {at: time.Now(), vendor: "Old A"}}}}
}

// listedVendors returns every vendor name s lists, by where.
func listedVendors(s *Scanner) map[string][]string {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	out := map[string][]string{}
	for _, h := range s.state.Hosts {
		out["host "+h.IP] = append([]string{h.Vendor}, h.BondVendors...)
	}
	for _, c := range s.state.Conflicts {
		out["conflict"] = slices.Clone(c.Vendors)
	}
	for _, d := range s.state.DHCPServers {
		out["dhcp"] = []string{d.Vendor}
	}
	for _, d := range s.state.DHCPv6Servers {
		out["dhcpv6"] = []string{d.Vendor}
	}
	for _, a := range s.state.ARPAlerts {
		out["arp"] = append(slices.Clone(a.OldVendors), a.NewVendor)
	}
	for _, a := range s.state.NDPAlerts {
		out["ndp"] = append(slices.Clone(a.OldVendors), a.NewVendor)
	}
	for _, m := range s.ssh.seen["t1"]["192.0.2.1"].macs {
		out["ssh"] = []string{m.vendor}
	}
	return out
}

// A scan with vendor lists past their age used to wait until new ones were
// downloaded. It goes on with the old names, and what it lists gets the new
// ones once they are there.
func TestScanDoesNotWaitForNewVendorLists(t *testing.T) {
	s := loopbackScanner(t)
	v := oldVendorLists(t)

	s.Start()
	waitStatus(t, s, "done")
	if got := dbName(s, "00:11:22"); got != "Old A" {
		t.Fatalf("vendor while the download is held = %q, want Old A", got)
	}
	listOldVendors(s)
	before, conflictsBefore := s.GetHosts(), s.GetConflicts()

	// Readers of the lists run beside the change.
	stop, read := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(read)
		for !closed(stop) {
			json.Marshal(s.GetHosts())
			json.Marshal(s.GetConflicts())
			json.Marshal(s.GetARPAlerts())
		}
	}()
	v.release()
	waitFor(t, "the new vendor lists", func() bool { return dbName(s, "00:11:22") == "New A" })
	got := listedVendors(s)
	close(stop)
	<-read

	want := map[string][]string{
		"host 192.0.2.1": {"New A", "New A", "New B"},
		"host 192.0.2.2": {"Unknown"},      // the prefix is split now, and the block is in no list
		"host 192.0.2.3": {"Found Online"}, // in no list
		"host 192.0.2.4": {"New C"},
		"host 192.0.2.5": {""}, // no MAC
		"conflict":       {"New A", "New B"},
		"dhcp":           {"New A"},
		"dhcpv6":         {"New B"},
		"arp":            {"New A", "New B"},
		"ndp":            {"New B", "New A"},
		"ssh":            {"New A"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("vendors listed after the download:\n got %v\nwant %v", got, want)
	}
	// Lists handed out before are the reader's; they are not written to.
	if h := before[0]; h.Vendor != "Old A" || h.BondVendors[1] != "Old B" || conflictsBefore[0].Vendors[0] != "Old A" {
		t.Errorf("a list handed out before was changed: %+v %+v", h, conflictsBefore[0])
	}
}

// A scan stopped or replaced while the new lists are downloaded starts no
// second download, and the one running serves the scan that is there when it
// ends.
func TestNewVendorListsDownloadedOnceAcrossScans(t *testing.T) {
	s := loopbackScanner(t)
	v := oldVendorLists(t)

	s.Start()
	waitStatus(t, s, "done")
	waitFor(t, "the download", func() bool { return len(v.asked()) > 0 })
	s.Stop()
	for range 3 {
		s.Start()
		waitStatus(t, s, "done")
	}
	listOldVendors(s)
	if got := v.asked(); !reflect.DeepEqual(got, map[string]int{"oui.txt": 1}) {
		t.Errorf("requests while the download is held = %v, want one for oui.txt", got)
	}
	v.release()
	waitFor(t, "the new vendor lists", func() bool { return dbName(s, "00:11:22") == "New A" })
	if got := listedVendors(s)["conflict"]; !slices.Equal(got, []string{"New A", "New B"}) {
		t.Errorf("vendors of the conflict = %q", got)
	}
	s.Start()
	waitStatus(t, s, "done")
	if got := dbName(s, "00:11:22"); got != "New A" {
		t.Errorf("vendor in the next scan = %q, want New A", got)
	}
	if got := v.asked(); !reflect.DeepEqual(got, map[string]int{"oui.txt": 1, "mam.txt": 1, "oui36.txt": 1}) {
		t.Errorf("requests in all = %v, want one a list", got)
	}
}

// New lists that cannot be downloaded leave the database as it is, and the
// next scan does not ask for them again.
func TestFailedVendorListsKeepTheOldNames(t *testing.T) {
	s := loopbackScanner(t)
	v := oldVendorLists(t)
	v.lists = nil
	v.release()

	idle := func() bool {
		s.state.Mu.RLock()
		defer s.state.Mu.RUnlock()
		return !s.ouiRefresh.running
	}
	s.Start()
	waitStatus(t, s, "done")
	waitFor(t, "the downloads to fail", idle)
	want := map[string]int{"oui.txt": 2, "manuf": 1, "mam.txt": 1, "oui36.txt": 1} // oui.txt has a mirror
	if got := v.asked(); !reflect.DeepEqual(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
	s.Start()
	waitStatus(t, s, "done")
	waitFor(t, "the second scan's download", idle)
	if got := v.asked(); !reflect.DeepEqual(got, want) {
		t.Errorf("requests after the next scan = %v, want %v", got, want)
	}
	if got := dbName(s, "00:11:22"); got != "Old A" {
		t.Errorf("vendor = %q, want Old A", got)
	}
}

// A result whose names were read before the new lists came, and listed
// after, gets the new names too.
func TestLateResultGetsTheNewVendorNames(t *testing.T) {
	s := loopbackScanner(t)
	v := oldVendorLists(t)
	s.Start()
	waitStatus(t, s, "done")

	const mac = "00:11:22:00:00:01"
	vendors, unknown := s.sshVendors([]string{mac})
	v.release()
	waitFor(t, "the new vendor lists", func() bool { return dbName(s, "00:11:22") == "New A" })
	s.state.Mu.Lock()
	s.addHostsLocked([]models.HostEntry{{IP: "192.0.2.1", MAC: mac, Vendor: vendors[mac], IPVersion: 4}})
	s.state.Mu.Unlock()
	if got := s.GetHosts()[0].Vendor; got != "Old A" {
		t.Fatalf("vendor as listed = %q, want Old A", got)
	}
	s.lookupScanVendors(s.dataGen, nil, unknown, nil)
	if got := s.GetHosts()[0].Vendor; got != "New A" {
		t.Errorf("vendor = %q, want New A", got)
	}
}

// A host that only gets a new vendor name is not mailed as a new one, nor
// its conflict again, also when it is seen again.
func TestNewVendorNamesMailNothing(t *testing.T) {
	s, mails := sshMailSetup(t)
	v := oldVendorLists(t)
	db, err := oui.LoadOUI()
	if err != nil {
		t.Fatal(err)
	}
	s.ouiPtr.Store(db)
	see := func() {
		s.ObserveSSH("t1", []models.SSHObservation{obs("198.51.100.50", "00:11:22:00:00:50", "")})
		s.ObserveSSH("t2", []models.SSHObservation{obs("198.51.100.50", "00:11:33:00:00:51", "")})
	}
	see()
	waitFor(t, "the host and conflict mails", func() bool { return len(mails()) == 2 })

	s.refreshOUI()
	v.release()
	waitFor(t, "the new vendor lists", func() bool { return dbName(s, "00:11:22") == "New A" })
	see()
	h, c := s.GetHosts(), s.GetConflicts()
	if len(h) != 1 || h[0].Vendor != "New A" || len(c) != 1 || !slices.Equal(c[0].Vendors, []string{"New A", "New B"}) {
		t.Errorf("listed %+v %+v, want the new names", h, c)
	}
	time.Sleep(500 * time.Millisecond)
	if got := mails(); len(got) != 2 {
		t.Errorf("%d mails after the names changed, want the 2 before", len(got))
	}
}
