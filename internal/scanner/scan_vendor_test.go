package scanner

import (
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// delayedVendors answers the online vendor lookups: after delay, and once
// open is closed when it is not nil, with the body bodies holds for the
// prefix (macvendors form, "00-1b-21"), or 404 for a prefix it has none for.
type delayedVendors struct {
	delay  time.Duration
	open   chan struct{}
	bodies map[string]string
	mu     sync.Mutex
	calls  int
}

func (v *delayedVendors) RoundTrip(r *http.Request) (*http.Response, error) {
	v.mu.Lock()
	v.calls++
	v.mu.Unlock()
	if v.open != nil {
		select {
		case <-v.open:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	select {
	case <-time.After(v.delay):
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	prefix := parts[0]
	if len(parts) > 2 {
		prefix = parts[2]
	}
	body, ok := v.bodies[prefix]
	if !ok {
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: http.Header{}}, nil
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
}

// useDelayedVendors sends every HTTP request of the test to v.
func useDelayedVendors(t *testing.T, v *delayedVendors) {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = v
	t.Cleanup(func() { http.DefaultTransport = old })
}

func hwList(t *testing.T, list ...string) []net.HardwareAddr {
	t.Helper()
	var out []net.HardwareAddr
	for _, m := range list {
		out = append(out, mustMAC(t, m))
	}
	return out
}

// Prefixes the vendor table of sshScanner does not hold, one or more for
// each step of a scan, so each step has lookups of its own to make.
var scanVendorBodies = map[string]string{
	"00-1b-21": "Acme Networks", "00-25-90": "Acme Networks", "00-1d-d8": "Acme Networks",
	"00-1e-67": "Acme Networks", "00-21-5a": "Acme Networks", "00-22-19": "Acme Networks",
	"00-23-ae": "Acme Networks", "00-24-e8": "Acme Networks", "00-26-b9": "Acme Networks",
	"00-14-22": "Acme Networks",
}

// The steps of a scan and of a sweep used to look up online, one after the
// other, the vendor of every MAC whose prefix the tables do not hold: up to
// 2 x 5s a prefix before the results were listed. Each step now lists them
// with vendor Unknown at once and fills the vendor in when the lookup
// answers.
func TestScanStepsDoNotWaitForOnlineVendor(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const delay = 250 * time.Millisecond
	vt := &delayedVendors{delay: delay, bodies: scanVendorBodies}
	useDelayedVendors(t, vt)
	s, _ := sshScanner(t, nil, nil)
	t.Cleanup(s.nameJobs.Wait)
	setSelf(s, func(me *identity) { me.mac = mustMAC(t, "00:1e:67:00:00:05") })

	steps := []struct {
		name string
		run  func()
	}{
		{"processARPResults", func() {
			s.processARPResults(0, &protocol.ARPResult{Entries: map[string][]net.HardwareAddr{
				"192.0.2.10": hwList(t, "00:1b:21:00:00:10"),
				"192.0.2.12": hwList(t, "00:25:90:00:00:12", "00:11:22:00:00:12"),
				"192.0.2.13": hwList(t, "00:1d:d8:00:01:20", "00:1d:d8:00:01:21"),
			}})
		}},
		{"processNDPResults", func() {
			s.processNDPResults(0, &protocol.NDPResult{Entries: map[string][]net.HardwareAddr{
				"2001:db8::10": hwList(t, "00:21:5a:00:00:10"),
			}})
		}},
		{"processDHCPResults", func() {
			s.processDHCPResults(0, []models.DHCPServerInfo{{ServerIP: net.ParseIP("192.0.2.1"), ServerMAC: mustMAC(t, "00:22:19:00:00:01")}})
		}},
		{"processDHCPv6Results", func() {
			s.processDHCPv6Results(0, []models.DHCPv6ServerInfo{{ServerIP: net.ParseIP("2001:db8::1"), ServerMAC: mustMAC(t, "00:23:ae:00:00:01")}})
		}},
		{"mergeARPResult", func() {
			s.mergeARPResult(0, &protocol.ARPResult{Entries: map[string][]net.HardwareAddr{
				"192.0.2.20": hwList(t, "00:24:e8:00:00:20"),
				"192.0.2.22": hwList(t, "00:26:b9:00:00:22", "00:11:22:00:00:22"),
			}})
		}},
		{"mergeNDPResult", func() {
			s.mergeNDPResult(0, &protocol.NDPResult{Entries: map[string][]net.HardwareAddr{
				"2001:db8::20": hwList(t, "00:14:22:00:00:20"),
			}})
		}},
	}
	for _, st := range steps {
		start := time.Now()
		st.run()
		took := time.Since(start)
		t.Logf("%s took %v", st.name, took)
		if took > delay/2 {
			t.Errorf("%s took %v: it waited for the online vendor lookup (%v a request)", st.name, took, delay)
		}
	}

	h := hostsByIP(s)
	for _, ip := range []string{"192.0.2.10", "192.0.2.5", "2001:db8::10", "192.0.2.20", "2001:db8::20"} {
		if h[ip].Vendor != "Unknown" {
			t.Errorf("%s listed with vendor %q before the lookup answered, want Unknown", ip, h[ip].Vendor)
		}
	}

	filled := func() bool {
		h := hostsByIP(s)
		for _, ip := range []string{"192.0.2.10", "192.0.2.12", "192.0.2.5", "2001:db8::10", "192.0.2.20", "192.0.2.22", "2001:db8::20"} {
			if h[ip].Vendor != "Acme Networks" {
				return false
			}
		}
		if !slices.Equal(h["192.0.2.13"].BondVendors, []string{"Acme Networks", "Acme Networks"}) {
			return false
		}
		c := conflictsByIP(s)
		for _, ip := range []string{"192.0.2.12", "192.0.2.22"} {
			if !slices.Contains(c[ip].Vendors, "Acme Networks") || !slices.Contains(c[ip].Vendors, "Vendor A") {
				return false
			}
		}
		d4, d6 := s.GetDHCPServers(), s.GetDHCPv6Servers()
		return len(d4) == 1 && d4[0].Vendor == "Acme Networks" && len(d6) == 1 && d6[0].Vendor == "Acme Networks"
	}
	if !waitUntil(20*time.Second, filled) {
		t.Fatalf("vendors not filled in: hosts %+v conflicts %+v dhcp %+v dhcpv6 %+v",
			s.GetHosts(), s.GetConflicts(), s.GetDHCPServers(), s.GetDHCPv6Servers())
	}
}

// A lookup that answers after the address went to another device, or
// after another scan replaced the lists, writes its vendor nowhere.
func TestScanVendorNotFilledAfterChange(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	vt := &delayedVendors{open: make(chan struct{}), bodies: map[string]string{"00-1b-21": "Acme Networks"}}
	useDelayedVendors(t, vt)
	var once sync.Once
	open := func() { once.Do(func() { close(vt.open) }) }
	t.Cleanup(open)
	s, _ := sshScanner(t, nil, nil)
	t.Cleanup(s.nameJobs.Wait)

	s.processARPResults(0, &protocol.ARPResult{Entries: map[string][]net.HardwareAddr{
		"192.0.2.10": hwList(t, unknownMAC1),
		"192.0.2.11": hwList(t, "00:1b:21:00:00:11"),
	}})
	// 192.0.2.10 is another device's now; 00:25:90 has no vendor online.
	s.state.Mu.Lock()
	for i := range s.state.Hosts {
		if s.state.Hosts[i].IP == "192.0.2.10" {
			s.state.Hosts[i].MAC = unknownMAC2
		}
	}
	s.state.Mu.Unlock()

	open()
	waitVendorKnown(t, s.ouiDB(), unknownMAC1)
	if !waitUntil(5*time.Second, func() bool { return hostsByIP(s)["192.0.2.11"].Vendor == "Acme Networks" }) {
		t.Fatalf("vendor of the host that kept its MAC not filled in: %+v", hostsByIP(s)["192.0.2.11"])
	}
	if h := hostsByIP(s)["192.0.2.10"]; h.Vendor != "Unknown" {
		t.Fatalf("host whose IP another MAC took got vendor %q, want Unknown", h.Vendor)
	}

	// A scan replaced by the next one: its lookup does not write into the
	// lists of the new scan.
	vt2 := &delayedVendors{open: make(chan struct{}), bodies: map[string]string{"00-26-b9": "Acme Networks"}}
	useDelayedVendors(t, vt2)
	var once2 sync.Once
	open2 := func() { once2.Do(func() { close(vt2.open) }) }
	t.Cleanup(open2)
	s.processDHCPResults(0, []models.DHCPServerInfo{{ServerIP: net.ParseIP("192.0.2.1"), ServerMAC: mustMAC(t, "00:26:b9:00:00:01")}})
	s.state.Mu.Lock()
	s.dataGen = 1
	s.state.DHCPServers = []models.DHCPServerJSON{{ServerIP: "192.0.2.1", ServerMAC: "00:26:b9:00:00:01", Vendor: "Unknown"}}
	s.state.Mu.Unlock()
	open2()
	waitVendorKnown(t, s.ouiDB(), "00:26:b9:00:00:01")
	time.Sleep(200 * time.Millisecond)
	if d := s.GetDHCPServers(); len(d) != 1 || d[0].Vendor != "Unknown" {
		t.Fatalf("the replaced scan's lookup wrote into the new scan's list: %+v", d)
	}
}

// mailRows returns a mail as its subject and its table rows, tags dropped,
// times masked and rows sorted: the rows of a mail come in map order. full
// is the whole mail, times masked, with the rows sorted the same way.
func mailRows(m string) (rows, full string) {
	subject := regexp.MustCompile(`(?m)^Subject: (.*?)\r?$`).FindStringSubmatch(m)
	m = regexp.MustCompile(`\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}`).ReplaceAllString(m, "TIME")
	tag := regexp.MustCompile(`<[^>]*>`)
	space := regexp.MustCompile(`\s+`)
	tr := regexp.MustCompile(`(?s)<tr[^>]*>.*?</tr>`)
	raw := tr.FindAllString(m, -1)
	var text []string
	for _, r := range raw {
		text = append(text, strings.TrimSpace(space.ReplaceAllString(tag.ReplaceAllString(r, " "), " ")))
	}
	slices.Sort(text)
	slices.Sort(raw)
	head := ""
	if subject != nil {
		head = subject[1]
	}
	return head + "\n" + strings.Join(text, "\n"), tr.ReplaceAllString(m, "<tr/>") + strings.Join(raw, "\n")
}

// The mails of a scan name the vendors the online lookups find, as many
// mails as when the scan waited for the lookups, each with the same rows.
func TestScanMailsNameOnlineVendor(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	vt := &delayedVendors{delay: 100 * time.Millisecond, bodies: scanVendorBodies}
	useDelayedVendors(t, vt)
	s, mails := sshMailSetup(t)
	t.Cleanup(s.nameJobs.Wait)

	s.processARPResults(0, &protocol.ARPResult{Entries: map[string][]net.HardwareAddr{
		"192.0.2.10": hwList(t, "00:1b:21:00:00:10"),
		"192.0.2.12": hwList(t, "00:25:90:00:00:12", "00:11:22:00:00:12"),
		"192.0.2.13": hwList(t, "00:1d:d8:00:01:20", "00:1d:d8:00:01:21"),
	}})
	s.processDHCPResults(0, []models.DHCPServerInfo{{ServerIP: net.ParseIP("192.0.2.1"), ServerMAC: mustMAC(t, "00:22:19:00:00:01")}})
	s.processDHCPv6Results(0, []models.DHCPv6ServerInfo{{ServerIP: net.ParseIP("2001:db8::1"), ServerMAC: mustMAC(t, "00:23:ae:00:00:01")}})
	s.mergeARPResult(0, &protocol.ARPResult{Entries: map[string][]net.HardwareAddr{
		"192.0.2.20": hwList(t, "00:24:e8:00:00:20"),
		"192.0.2.22": hwList(t, "00:26:b9:00:00:22", "00:11:22:00:00:22"),
	}})
	s.mergeNDPResult(0, &protocol.NDPResult{Entries: map[string][]net.HardwareAddr{
		"2001:db8::20": hwList(t, "00:14:22:00:00:20"),
	}})

	const want = 7
	waitUntil(20*time.Second, func() bool { return len(mails()) >= want })
	time.Sleep(300 * time.Millisecond)
	var got, full []string
	for _, m := range mails() {
		rows, f := mailRows(m)
		got = append(got, rows)
		full = append(full, f)
	}
	slices.Sort(got)
	slices.Sort(full)
	t.Logf("sha256 of the mails, times masked and rows sorted: %x", sha256.Sum256([]byte(strings.Join(full, "\x00"))))
	wantMails := []string{
		"[Net Finder] DHCP Servers Detected (1)\n" +
			"192.0.2.1 00:22:19:00:00:01 Acme Networks\n" +
			"Server IP Server MAC Vendor Offered IP Gateway DNS",
		"[Net Finder] DHCPv6 Servers Detected (1)\n" +
			"2001:db8::1 00:23:ae:00:00:01 Acme Networks 0\n" +
			"Server IP Server MAC Vendor Preference DNS",
		"[Net Finder] Host Discovery - 192.0.2.0/24 (2 hosts)\n" +
			"192.0.2.20 - 00:24:e8:00:00:20 Acme Networks\n" +
			"192.0.2.22 - 00:26:b9:00:00:22 Acme Networks\n" +
			"IP Hostname MAC Address Vendor",
		"[Net Finder] Host Discovery - 192.0.2.0/24 (3 hosts)\n" +
			"192.0.2.10 - 00:1b:21:00:00:10 Acme Networks\n" +
			"192.0.2.12 - 00:25:90:00:00:12 Acme Networks\n" +
			"192.0.2.13 - 00:1d:d8:00:01:20 Acme Networks\n" +
			"IP Hostname MAC Address Vendor",
		"[Net Finder] Host Discovery - 2001:db8::/64 (1 hosts)\n" +
			"2001:db8::20 - 00:14:22:00:00:20 Acme Networks\n" +
			"IP Hostname MAC Address Vendor",
		"[Net Finder] IP Conflict - 192.0.2.0/24 (1)\n" +
			"192.0.2.12 - 00:25:90:00:00:12 00:11:22:00:00:12 Acme Networks Vendor A\n" +
			"IP Hostname MAC Address Vendor",
		"[Net Finder] IP Conflict - 192.0.2.0/24 (1)\n" +
			"192.0.2.22 - 00:26:b9:00:00:22 00:11:22:00:00:22 Acme Networks Vendor A\n" +
			"IP Hostname MAC Address Vendor",
	}
	if len(wantMails) != want || !slices.Equal(got, wantMails) {
		t.Fatalf("%d mails, want %d:\n%s", len(got), want, strings.Join(got, "\n----\n"))
	}
}
