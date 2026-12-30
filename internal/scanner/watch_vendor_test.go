package scanner

import (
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

// watchVendorScanner returns sshScanner's scanner on the loopback interface,
// with online vendor lookups answered Acme Networks once the returned func
// is called.
func watchVendorScanner(t *testing.T) (*Scanner, *gatedTransport, func()) {
	t.Helper()
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	t.Setenv("HOME", t.TempDir())
	g := &gatedTransport{open: make(chan struct{}), body: "Acme Networks", calls: map[string]int{}}
	old := http.DefaultTransport
	http.DefaultTransport = g
	t.Cleanup(func() { http.DefaultTransport = old })
	var once sync.Once
	open := func() { once.Do(func() { close(g.open) }) }
	s, _ := sshScanner(t, nil, nil)
	t.Cleanup(s.nameJobs.Wait)
	t.Cleanup(open)
	setSelf(s, func(me *identity) { me.iface = lo })
	return s, g, open
}

// The ARP watch used to wait for the online vendor lookup of a host it had
// just seen, up to 2 x 5s a prefix, and saw no spoofing meanwhile. The host
// is now listed with vendor Unknown and the vendor filled in when the lookup
// answers.
func TestARPWatchGoesOnWhileVendorResolves(t *testing.T) {
	s, g, open := watchVendorScanner(t)
	s.arpResult = protocol.NewARPResult()
	s.state.Hosts = []models.HostEntry{{IP: "192.0.2.61", MAC: "00:11:22:00:00:61", IPVersion: 4}}
	spoof := models.ARPSpoofAlert{IP: "192.0.2.61", OldMACs: []string{"00:11:22:00:00:61"}, NewMAC: "00:11:22:00:01:61", AlertType: "arp_spoof", Count: 1}
	fakeARPWatch(t,
		arpWindow{observed: map[string]string{"192.0.2.77": unknownMAC1}},
		arpWindow{alerts: []models.ARPSpoofAlert{spoof}},
	)
	stop := startWatch(s.backgroundARPMonitor)
	t.Cleanup(func() { open(); stop() })

	if !waitUntil(2*time.Second, func() bool { return len(s.GetARPAlerts()) == 1 }) {
		t.Fatal("the next watch window's spoofing was not reported while a vendor lookup was out")
	}
	if h, ok := hostsByIP(s)["192.0.2.77"]; !ok || h.Vendor != "Unknown" {
		t.Fatalf("host before the lookup answers = %+v, want listed with vendor Unknown", h)
	}
	open()
	if !waitUntil(5*time.Second, func() bool { return hostsByIP(s)["192.0.2.77"].Vendor == "Acme Networks" }) {
		t.Fatalf("vendor never filled in: %+v", hostsByIP(s)["192.0.2.77"])
	}
	if h := hostsByIP(s)["192.0.2.61"]; h.Vendor != "" {
		t.Errorf("a host the lookup was not for got vendor %q", h.Vendor)
	}
	g.mu.Lock()
	n := g.calls["/00-1b-21"]
	g.mu.Unlock()
	if n != 1 {
		t.Errorf("%d online requests for 00:1b:21, want 1", n)
	}
}

// The NDP watch goes on the same way.
func TestNDPWatchGoesOnWhileVendorResolves(t *testing.T) {
	s, _, open := watchVendorScanner(t)
	s.ndpResult = protocol.NewNDPResult()
	s.state.Hosts = []models.HostEntry{{IP: "2001:db8::61", MAC: "00:11:22:00:00:61", IPVersion: 6}}
	spoof := models.NDPSpoofAlert{IP: "2001:db8::61", OldMACs: []string{"00:11:22:00:00:61"}, NewMAC: "00:11:22:00:01:61", AlertType: "ndp_spoof", Count: 1}
	fakeNDPWatch(t,
		ndpWindow{observed: map[string]string{"2001:db8::77": unknownMAC1}},
		ndpWindow{alerts: []models.NDPSpoofAlert{spoof}},
	)
	stop := startWatch(s.backgroundNDPMonitor)
	t.Cleanup(func() { open(); stop() })

	if !waitUntil(2*time.Second, func() bool { return len(s.GetNDPAlerts()) == 1 }) {
		t.Fatal("the next watch window's spoofing was not reported while a vendor lookup was out")
	}
	if h, ok := hostsByIP(s)["2001:db8::77"]; !ok || h.Vendor != "Unknown" {
		t.Fatalf("host before the lookup answers = %+v, want listed with vendor Unknown", h)
	}
	open()
	if !waitUntil(5*time.Second, func() bool { return hostsByIP(s)["2001:db8::77"].Vendor == "Acme Networks" }) {
		t.Fatalf("vendor never filled in: %+v", hostsByIP(s)["2001:db8::77"])
	}
}

// The new-host mails of the watches name the vendor the online lookup
// finds, one mail per watch window, as when the watch waited for the
// lookup. They go in the order the windows came, after the lookup.
func TestWatchHostMailsNameOnlineVendor(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	g := &gatedTransport{open: make(chan struct{}), body: "Acme Networks", calls: map[string]int{}}
	old := http.DefaultTransport
	http.DefaultTransport = g
	t.Cleanup(func() { http.DefaultTransport = old })
	s, mails := sshMailSetup(t)
	t.Cleanup(s.nameJobs.Wait)
	var once sync.Once
	open := func() { once.Do(func() { close(g.open) }) }
	t.Cleanup(open)
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	setSelf(s, func(me *identity) { me.iface = lo })
	_, v6, _ := net.ParseCIDR("2001:db8::/64")
	s.subnetsV6 = []*net.IPNet{v6}

	s.ingestObserved(0, nil, map[string]string{"192.0.2.40": "00:1b:21:00:00:40"}, map[string][]string{})
	s.ingestObserved(0, nil, map[string]string{"192.0.2.41": "00:11:22:00:00:41"}, map[string][]string{})
	s.ingestObservedV6(0, nil, map[string]string{"2001:db8::42": "00:1b:21:00:00:42"}, map[string][]string{})

	time.Sleep(300 * time.Millisecond)
	if got := mails(); len(got) != 0 {
		t.Fatalf("mailed before the vendor lookup answered: %q", got)
	}
	open()
	var got []string
	for i := 0; i < 500 && len(got) < 3; i++ {
		time.Sleep(10 * time.Millisecond)
		got = mails()
	}
	time.Sleep(200 * time.Millisecond)
	got = mails()

	host := regexp.MustCompile(`192\.0\.2\.4[0-9]|2001:db8::4[0-9]|Acme Networks|Vendor A|Unknown`)
	var mailed []string
	for _, m := range got {
		if !strings.Contains(m, "Host Discovery") {
			t.Fatalf("a mail that is not a host mail: %q", m)
		}
		mailed = append(mailed, strings.Join(host.FindAllString(m, -1), " "))
	}
	slices.Sort(mailed)
	want := []string{
		"192.0.2.40 Acme Networks",
		"192.0.2.41 Vendor A",
		"2001:db8::42 Acme Networks",
	}
	if !slices.Equal(mailed, want) {
		t.Fatalf("host mails %q; want %q", mailed, want)
	}
}
