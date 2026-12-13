package scanner

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/alert"
	"net-finder/internal/db"
	"net-finder/internal/models"
	"net-finder/internal/oui"
)

// Global MACs of prefixes the vendor table of sshScanner does not hold.
const (
	unknownMAC1 = "00:1b:21:00:00:10"
	unknownMAC2 = "00:25:90:00:00:11"
)

// stalledServer accepts TCP connections and never answers on them, as a
// proxy that holds requests or an internet that drops the packets. Every
// HTTP request of the process goes to it until the test ends. stop makes
// the server drop what it holds and refuse new connections, so lookups
// still running end at once.
type stalledServer struct {
	ln       net.Listener
	accepted atomic.Int32
	mu       sync.Mutex
	held     []net.Conn
	once     sync.Once
}

func newStalledServer(t *testing.T) *stalledServer {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &stalledServer{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			s.mu.Lock()
			s.held = append(s.held, c)
			s.mu.Unlock()
		}
	}()
	old := http.DefaultTransport
	addr := ln.Addr().String()
	http.DefaultTransport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}}
	t.Cleanup(func() {
		s.stop()
		http.DefaultTransport = old
	})
	return s
}

func (s *stalledServer) stop() {
	s.once.Do(func() {
		s.ln.Close()
		s.mu.Lock()
		for _, c := range s.held {
			c.Close()
		}
		s.mu.Unlock()
	})
}

// waitVendorKnown waits until the online lookup of each MAC in macs has
// ended.
func waitVendorKnown(t *testing.T, db *oui.OUIDatabase, macs ...string) {
	t.Helper()
	for _, m := range macs {
		hw := mustMAC(t, m)
		for i := 0; ; i++ {
			if _, final := db.LookupCached(hw); final {
				break
			}
			if i == 500 {
				t.Fatalf("the online lookup of %s did not end", m)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// ObserveSSH does not wait for an online vendor lookup: the collection
// calls it under its own lock, and two prefixes nobody answers for used to
// hold that lock for 2 x 2 x 5s. The lookups run in the background, one at
// a time and once per prefix however often the MACs are seen meanwhile.
func TestObserveSSHDoesNotWaitForOnlineVendor(t *testing.T) {
	srv := newStalledServer(t)
	s, _ := sshScanner(t, nil, nil)
	db := s.ouiDB()
	sightings := []models.SSHObservation{
		obs("192.0.2.10", unknownMAC1, ""),
		obs("192.0.2.11", unknownMAC2, ""),
	}

	start := time.Now()
	s.ObserveSSH("t1", sightings)
	took := time.Since(start)
	t.Logf("ObserveSSH with two prefixes only an online lookup knows took %v", took)
	if took > time.Second {
		t.Fatalf("ObserveSSH took %v: it waited for the online vendor lookup", took)
	}
	got := hostsByIP(s)
	for _, o := range sightings {
		if h := got[o.IP]; h.MAC != o.MAC || h.Vendor != "Unknown" {
			t.Fatalf("%s = %+v, want listed with its MAC and vendor Unknown until the lookup answers", o.IP, h)
		}
	}

	for i := 0; srv.accepted.Load() == 0; i++ {
		if i == 500 {
			t.Fatal("no online lookup was started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for range 5 {
		start := time.Now()
		s.ObserveSSH("t1", sightings)
		s.ObserveSSH("t2", sightings)
		if d := time.Since(start); d > time.Second {
			t.Fatalf("ObserveSSH again took %v", d)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if n := srv.accepted.Load(); n != 1 {
		t.Fatalf("%d online requests at once, want 1: one lookup at a time, each prefix once", n)
	}

	srv.stop()
	waitVendorKnown(t, db, unknownMAC1, unknownMAC2)
	if h := hostsByIP(s)["192.0.2.10"]; h.Vendor != "Unknown" {
		t.Fatalf("vendor after no API answered = %q, want Unknown", h.Vendor)
	}
}

// gatedTransport answers every request with body once open is closed, and
// counts the requests per path.
type gatedTransport struct {
	open  chan struct{}
	body  string
	mu    sync.Mutex
	calls map[string]int
}

func (g *gatedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	g.mu.Lock()
	g.calls[r.URL.Path]++
	g.mu.Unlock()
	select {
	case <-g.open:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(g.body)), Header: http.Header{}}, nil
}

// The vendor an online lookup finds after ObserveSSH returned is filled in
// where the sightings put the MAC with none: the host the sighting listed
// and the conflict it opened. A vendor known already is left alone.
func TestObserveSSHFillsVendorLater(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	g := &gatedTransport{open: make(chan struct{}), body: "Acme Networks", calls: map[string]int{}}
	old := http.DefaultTransport
	http.DefaultTransport = g
	t.Cleanup(func() { http.DefaultTransport = old })

	s, _ := sshScanner(t, nil, nil)
	const known = "00:11:22:00:00:20"
	s.ObserveSSH("t1", []models.SSHObservation{
		obs("192.0.2.10", unknownMAC1, ""),
		obs("192.0.2.20", known, ""),
		obs("192.0.2.20", "00:1b:21:00:00:20", ""),
	})
	if h := hostsByIP(s)["192.0.2.10"]; h.Vendor != "Unknown" {
		t.Fatalf("vendor before the lookup answers = %q, want Unknown", h.Vendor)
	}
	c, ok := conflictsByIP(s)["192.0.2.20"]
	if !ok {
		t.Fatalf("no conflict at 192.0.2.20: %+v", s.GetConflicts())
	}
	before := c.Vendors

	close(g.open)
	var h models.HostEntry
	for i := 0; ; i++ {
		h = hostsByIP(s)["192.0.2.10"]
		c = conflictsByIP(s)["192.0.2.20"]
		if h.Vendor == "Acme Networks" && strings.Contains(strings.Join(c.Vendors, ","), "Acme Networks") {
			break
		}
		if i == 500 {
			t.Fatalf("vendor never filled in: host %+v, conflict %+v", h, c)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for k, m := range c.MACs {
		want := "Acme Networks"
		if m == known {
			want = "Vendor A"
		}
		if c.Vendors[k] != want {
			t.Errorf("conflict vendor of %s = %q, want %q (vendors %q)", m, c.Vendors[k], want, c.Vendors)
		}
	}
	if strings.Contains(strings.Join(before, ","), "Acme") {
		t.Errorf("the conflict handed out before the lookup answered was written into: %q", before)
	}
	g.mu.Lock()
	n := g.calls["/00-1b-21"]
	g.mu.Unlock()
	if n != 1 {
		t.Errorf("%d online requests for 00:1b:21, want 1", n)
	}
}

// sshMailSetup sets up mail through a fake SMTP server and an OUI database
// that knows 00:11:22 only, loaded as the scan loads it, and returns the
// scanner and the mails sent so far.
func sshMailSetup(t *testing.T) (*Scanner, func() []string) {
	t.Helper()
	port, mails := fakeMailServer(t)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	am, err := alert.NewAlertManager(store, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := am.AddConfig(models.AlertConfig{Type: "email", SmtpHost: "127.0.0.1", SmtpPort: port, SmtpFrom: "nf@example.com", SmtpTo: "ops@example.com"}); err != nil {
		t.Fatal(err)
	}
	s, _ := sshScanner(t, am, nil)
	cache := filepath.Join(os.Getenv("HOME"), ".cache", "net-finder")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"oui.txt", "mam.txt", "oui36.txt"} {
		if err := os.WriteFile(filepath.Join(cache, f), []byte("00-11-22   (hex)\t\tVendor A\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ouiDB, err := oui.LoadOUI()
	if err != nil {
		t.Fatal(err)
	}
	s.ouiPtr.Store(ouiDB)
	return s, mails
}

// mailVendors sets up mail as sshMailSetup does, and returns the scanner
// and a function that waits for the mails of the new host 198.51.100.50 and
// of the conflict there, and returns the vendor names in each (none for a
// mail not sent within wait).
func mailVendors(t *testing.T) (*Scanner, func(wait time.Duration) (host, conflict []string)) {
	t.Helper()
	s, mails := sshMailSetup(t)
	re := regexp.MustCompile(`Acme Networks|Unknown|Vendor A`)
	return s, func(wait time.Duration) (host, conflict []string) {
		var hostMail, conflictMail string
		for end := time.Now().Add(wait); time.Now().Before(end) && (hostMail == "" || conflictMail == ""); {
			time.Sleep(10 * time.Millisecond)
			for _, m := range mails() {
				if strings.Contains(m, "Host Discovery") && strings.Contains(m, "198.51.100.50") {
					hostMail = m
				}
				if strings.Contains(m, "Conflict") && strings.Contains(m, "00:25:90:00:00:51") {
					conflictMail = m
				}
			}
		}
		return re.FindAllString(hostMail, -1), re.FindAllString(conflictMail, -1)
	}
}

type answerTransport struct{ body string }

func (a answerTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(a.body)), Header: http.Header{}}, nil
}

// The mails of a host and a conflict SSH sightings add name the vendor an
// online lookup finds, as when the lookup was made before the sighting was
// taken in.
func TestObserveSSHMailNamesOnlineVendor(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	old := http.DefaultTransport
	http.DefaultTransport = answerTransport{body: "Acme Networks"}
	t.Cleanup(func() { http.DefaultTransport = old })
	s, mailed := mailVendors(t)

	s.ObserveSSH("t1", []models.SSHObservation{obs("198.51.100.50", "00:1b:21:00:00:50", "")})
	s.ObserveSSH("t2", []models.SSHObservation{obs("198.51.100.50", "00:25:90:00:00:51", "")})
	host, conflict := mailed(5 * time.Second)
	if !slices.Equal(host, []string{"Acme Networks"}) || !slices.Equal(conflict, []string{"Acme Networks", "Acme Networks"}) {
		t.Fatalf("vendors in the host mail %q, in the conflict mail %q; want Acme Networks in each", host, conflict)
	}
}

// The mails wait for the online lookup they need, and go without its
// answer once sshMailWait has passed.
func TestObserveSSHMailWaitsForVendor(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	g := &gatedTransport{open: make(chan struct{}), body: "Acme Networks", calls: map[string]int{}}
	old := http.DefaultTransport
	http.DefaultTransport = g
	t.Cleanup(func() { http.DefaultTransport = old })
	s, mailed := mailVendors(t)

	s.ObserveSSH("t1", []models.SSHObservation{obs("198.51.100.50", "00:1b:21:00:00:50", "")})
	s.ObserveSSH("t2", []models.SSHObservation{obs("198.51.100.50", "00:25:90:00:00:51", "")})
	if host, conflict := mailed(300 * time.Millisecond); host != nil || conflict != nil {
		t.Fatalf("mailed before the vendor lookup answered: host %q, conflict %q", host, conflict)
	}
	close(g.open)
	host, conflict := mailed(5 * time.Second)
	if !slices.Equal(host, []string{"Acme Networks"}) || !slices.Equal(conflict, []string{"Acme Networks", "Acme Networks"}) {
		t.Fatalf("vendors in the host mail %q, in the conflict mail %q; want Acme Networks in each", host, conflict)
	}
}

func TestObserveSSHMailGoesAfterTheLimit(t *testing.T) {
	srv := newStalledServer(t)
	old := sshMailWait
	sshMailWait = 200 * time.Millisecond
	t.Cleanup(func() { sshMailWait = old })
	s, mailed := mailVendors(t)

	s.ObserveSSH("t1", []models.SSHObservation{
		obs("198.51.100.50", "00:11:22:00:00:50", ""),
		obs("198.51.100.50", "00:25:90:00:00:51", ""),
	})
	host, conflict := mailed(3 * time.Second)
	if !slices.Equal(host, []string{"Vendor A"}) || !slices.Equal(conflict, []string{"Vendor A", "Unknown"}) {
		t.Fatalf("vendors in the host mail %q, in the conflict mail %q; want the mails sent with Unknown for the lookup that has not answered", host, conflict)
	}
	srv.stop()
	waitVendorKnown(t, s.ouiDB(), "00:25:90:00:00:51")
}

// vendorTransport answers a vendor lookup once open is closed: Beta Corp for
// 00:25:90, Acme Networks for any other prefix.
type vendorTransport struct{ open chan struct{} }

func (v vendorTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	select {
	case <-v.open:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	body := "Acme Networks"
	if strings.Contains(r.URL.Path, "00-25-90") {
		body = "Beta Corp"
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
}

// A target forgotten while the mails of a conflict wait for a vendor lookup
// does not take the conflict's mail with it: the host, the conflict and its
// resolution are mailed, each naming the vendors found. The mails go from
// goroutines of their own, so their order is not set.
func TestObserveSSHForgetWhileMailsWait(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	open := make(chan struct{})
	old := http.DefaultTransport
	http.DefaultTransport = vendorTransport{open: open}
	t.Cleanup(func() { http.DefaultTransport = old })
	s, mails := sshMailSetup(t)
	go func() {
		time.Sleep(500 * time.Millisecond)
		close(open)
	}()

	s.ObserveSSH("t1", []models.SSHObservation{obs("198.51.100.50", "00:1b:21:00:00:50", "")})
	s.ObserveSSH("t2", []models.SSHObservation{obs("198.51.100.50", "00:25:90:00:00:51", "")})
	s.ForgetSSH("t1")

	var got []string
	for i := 0; i < 500 && len(got) < 3; i++ {
		time.Sleep(10 * time.Millisecond)
		got = mails()
	}
	time.Sleep(200 * time.Millisecond)
	got = mails()
	subject := regexp.MustCompile(`Subject: \[Net Finder\] ([A-Za-z ]+) -`)
	vendor := regexp.MustCompile(`Acme Networks|Beta Corp|Unknown`)
	var mailed []string
	for _, m := range got {
		sm := subject.FindStringSubmatch(m)
		if sm == nil {
			t.Fatalf("a mail with no subject: %q", m)
		}
		mailed = append(mailed, sm[1]+": "+strings.Join(vendor.FindAllString(m, -1), ", "))
	}
	slices.Sort(mailed)
	want := []string{
		"Host Discovery: Acme Networks",
		"IP Conflict Resolved: Acme Networks, Beta Corp",
		"IP Conflict: Acme Networks, Beta Corp",
	}
	if !slices.Equal(mailed, want) {
		t.Fatalf("mails %q; want %q", mailed, want)
	}
}

// The mails waiting for lookups that do not answer leave no goroutine
// behind once they are sent.
func TestObserveSSHMailWaitLeavesNoGoroutine(t *testing.T) {
	srv := newStalledServer(t)
	old := sshMailWait
	sshMailWait = 200 * time.Millisecond
	t.Cleanup(func() { sshMailWait = old })
	s, mails := sshMailSetup(t)
	time.Sleep(100 * time.Millisecond)
	before := runtime.NumGoroutine()

	const n = 50
	for i := range n {
		ip := fmt.Sprintf("198.51.100.%d", 100+i)
		s.ObserveSSH("t1", []models.SSHObservation{obs(ip, fmt.Sprintf("3c:%02x:01:00:00:01", i), "")})
	}
	for i := 0; len(mails()) < n; i++ {
		if i == 500 {
			t.Fatalf("%d of %d host mails sent", len(mails()), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	after := runtime.NumGoroutine()
	for i := 0; i < 100 && after > before+10; i++ {
		time.Sleep(10 * time.Millisecond)
		after = runtime.NumGoroutine()
	}
	t.Logf("goroutines: %d before, %d once the mails are sent", before, after)
	if after > before+10 {
		t.Fatalf("%d goroutines once the mails are sent, %d before", after, before)
	}
	srv.stop()
	for i := range n {
		waitVendorKnown(t, s.ouiDB(), fmt.Sprintf("3c:%02x:01:00:00:01", i))
	}
}

// The mails of an update past maxSSHMails waiting go at once with the
// vendors known by then.
func TestObserveSSHMailQueueBound(t *testing.T) {
	srv := newStalledServer(t)
	old := maxSSHMails
	maxSSHMails = 1
	t.Cleanup(func() { maxSSHMails = old })
	s, mails := sshMailSetup(t)

	for i := range 3 {
		ip := fmt.Sprintf("198.51.100.%d", 60+i)
		s.ObserveSSH("t1", []models.SSHObservation{obs(ip, fmt.Sprintf("3c:%02x:02:00:00:01", i), "")})
	}
	var got []string
	for i := 0; i < 200 && len(got) == 0; i++ {
		time.Sleep(10 * time.Millisecond)
		got = mails()
	}
	if len(got) == 0 || !strings.Contains(got[0], "Host Discovery") || !strings.Contains(got[0], "Unknown") {
		t.Fatalf("mails within 2s while the queue is full: %q; want a host mail with vendor Unknown", got)
	}
	srv.stop()
	for i := 0; len(mails()) < 3; i++ {
		if i == 1000 {
			t.Fatalf("%d of 3 host mails sent once the lookups ended", len(mails()))
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := range 3 {
		waitVendorKnown(t, s.ouiDB(), fmt.Sprintf("3c:%02x:02:00:00:01", i))
	}
}

// The mails of SSH updates do not wait for one another to reach the SMTP
// server: one that accepts connections and never answers held each mail
// for the SMTP session limit, so the mail of the third new host reached it
// two minutes after the first.
func TestObserveSSHMailsDoNotWaitForSMTP(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	var at []time.Duration
	start := time.Now()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			at = append(at, time.Since(start))
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	})
	accepted := func() []time.Duration {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(at)
	}
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	am, err := alert.NewAlertManager(store, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := am.AddConfig(models.AlertConfig{Type: "email", SmtpHost: "127.0.0.1", SmtpPort: port, SmtpFrom: "nf@example.com", SmtpTo: "ops@example.com"}); err != nil {
		t.Fatal(err)
	}
	s, _ := sshScanner(t, am, nil)

	const n = 3
	for i := range n {
		s.ObserveSSH("t1", []models.SSHObservation{obs(fmt.Sprintf("198.51.100.%d", 70+i), fmt.Sprintf("00:11:22:00:03:%02x", i), "")})
	}
	got := accepted()
	for i := 0; i < 200 && len(got) < n; i++ {
		time.Sleep(10 * time.Millisecond)
		got = accepted()
	}
	if len(got) != n || got[n-1]-got[0] > time.Second {
		t.Fatalf("SMTP connections within 2s at %v; want %d, all within 1s of the first", got, n)
	}
}
