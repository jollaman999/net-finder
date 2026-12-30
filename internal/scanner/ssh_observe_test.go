package scanner

import (
	"bufio"
	"context"
	"encoding/base64"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"net-finder/internal/alert"
	"net-finder/internal/db"
	"net-finder/internal/models"
	"net-finder/internal/netutil"
	"net-finder/internal/oui"
	"net-finder/internal/protocol"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// sshScanner returns an IPv4 scanner on 192.0.2.0/24 and 2001:db8::/64 with
// a vendor table that holds every global MAC the tests use, so no lookup
// goes online, a clock the test moves, and name lookups that find only the
// names in names.
func sshScanner(t testing.TB, am *alert.AlertManager, names map[string]string) (*Scanner, *fakeClock) {
	t.Helper()
	_, v4, _ := net.ParseCIDR("192.0.2.0/24")
	_, v6, _ := net.ParseCIDR("2001:db8::/64")
	own := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x05}
	s := NewScanner(nil, net.ParseIP("192.0.2.5").To4(), nil, nil, own, []*net.IPNet{v4}, []*net.IPNet{v6}, models.IPModeIPv4, am)
	s.ouiPtr.Store(&oui.OUIDatabase{Vendors: map[string]string{
		"00:11:22": "Vendor A",
		"00:AA:BB": "Vendor B",
		"00:CC:DD": "Vendor C",
	}})
	clk := &fakeClock{t: time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)}
	s.ssh.now = clk.now

	old := resolveHostnamesFn
	resolveHostnamesFn = func(_ context.Context, ips []string) []models.HostnameEntry {
		var out []models.HostnameEntry
		for _, ip := range ips {
			if n, ok := names[ip]; ok {
				out = append(out, models.HostnameEntry{IP: ip, Hostname: n})
			}
		}
		return out
	}
	t.Cleanup(func() { resolveHostnamesFn = old })
	// Run before the line above: the lookup in the background ends first.
	t.Cleanup(func() { waitSSHNames(t, s) })
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })
	return s, clk
}

// waitSSHNames waits for the background name lookup to end.
func waitSSHNames(t testing.TB, s *Scanner) {
	t.Helper()
	for i := 0; i < 400; i++ {
		s.ssh.resolveMu.Lock()
		busy := s.ssh.resolving
		s.ssh.resolveMu.Unlock()
		if !busy {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the name lookup did not end")
}

func hostsByIP(s *Scanner) map[string]models.HostEntry {
	out := make(map[string]models.HostEntry)
	for _, h := range s.GetHosts() {
		out[h.IP] = h
	}
	return out
}

func conflictsByIP(s *Scanner) map[string]models.ConflictEntry {
	out := make(map[string]models.ConflictEntry)
	for _, c := range s.GetConflicts() {
		out[c.IP] = c
	}
	return out
}

func obs(ip, mac, name string) models.SSHObservation {
	return models.SSHObservation{IP: ip, MAC: mac, Name: name, Via: "neigh"}
}

// A host an SSH target sees is listed with its MAC, vendor, name and the
// targets that see it; addresses no host can be reached at are left out.
func TestObserveSSHListsNewHosts(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	linkLocal4 := net.IPv4(169, 254, 0, 9).String()
	s.ObserveSSH("t1", []models.SSHObservation{
		obs("198.51.100.7", "00:11:22:00:00:07", "printer"),
		obs("192.0.2.9", "00:AA:BB:00:00:09", ""),
		obs("2001:db8::7", "00:11:22:00:00:77", ""),
		obs("fe80::1", "00:11:22:00:00:01", ""),
		obs(linkLocal4, "00:11:22:00:00:02", ""),
		obs("not-an-ip", "00:11:22:00:00:03", ""),
		obs("198.51.100.8", "00:00:00:00:00:00", ""),
		obs("198.51.100.7", "00:11:22:00:00:07", ""),
	})
	s.ObserveSSH("t0", []models.SSHObservation{obs("198.51.100.7", "00:11:22:00:00:07", "")})
	waitSSHNames(t, s)

	got := hostsByIP(s)
	if len(got) != 4 {
		t.Fatalf("hosts = %+v, want 198.51.100.7, 198.51.100.8, 192.0.2.9 and 2001:db8::7", got)
	}
	h := got["198.51.100.7"]
	if h.MAC != "00:11:22:00:00:07" || h.Vendor != "Vendor A" || h.Hostname != "printer" || h.IPVersion != 4 || h.Subnet != "" ||
		!slices.Equal(h.Sources, []string{"t0", "t1"}) {
		t.Errorf("198.51.100.7 = %+v", h)
	}
	if h := got["192.0.2.9"]; h.MAC != "00:aa:bb:00:00:09" || h.Vendor != "Vendor B" || h.Subnet != "192.0.2.0/24" {
		t.Errorf("192.0.2.9 = %+v", h)
	}
	if h := got["198.51.100.8"]; h.MAC != "" || h.Vendor != "" {
		t.Errorf("198.51.100.8 with an all-zero MAC = %+v, want no MAC", h)
	}
	if h := got["2001:db8::7"]; h.IPVersion != 6 || h.Subnet != "2001:db8::/64" || h.Vendor != "Vendor A" {
		t.Errorf("2001:db8::7 = %+v", h)
	}
}

// A host the L3 probe found behind a router has no MAC. One an SSH target
// sees gets its MAC and vendor, and with them the MAC rules of the exclusion
// list. It was found by the scan, so it stays once the target stops seeing
// it.
func TestObserveSSHFillsRoutedHost(t *testing.T) {
	s, clk := sshScanner(t, nil, nil)
	const ip = "203.0.113.40"
	s.addHosts(0, []models.HostEntry{{IP: ip, IPVersion: 4}})
	// The exclusion check's MAC table outlives a test run.
	netutil.NoteMAC(net.ParseIP(ip), mustMAC(t, "00:11:22:00:00:40"))
	r, err := netutil.ParseExcludeRules([]string{"00:cc:dd"})
	if err != nil {
		t.Fatal(err)
	}
	netutil.SetExcludeRules(r)
	if netutil.ExcludedString(ip) {
		t.Fatal("excluded before its MAC is known")
	}

	s.ObserveSSH("t1", []models.SSHObservation{obs(ip, "00:cc:dd:00:00:40", "behind")})
	h := hostsByIP(s)[ip]
	if h.MAC != "00:cc:dd:00:00:40" || h.Vendor != "Vendor C" || h.Hostname != "behind" || !slices.Equal(h.Sources, []string{"t1"}) || !h.Excluded {
		t.Fatalf("host = %+v", h)
	}
	if !netutil.ExcludedString(ip) {
		t.Fatal("the MAC rule does not cover the host once its MAC is known")
	}

	clk.add(sshAge + time.Minute)
	s.ageSSH()
	h, ok := hostsByIP(s)[ip]
	if !ok || len(h.Sources) != 0 || h.MAC != "00:cc:dd:00:00:40" {
		t.Fatalf("after the target stopped seeing it: listed=%v %+v, want listed with its MAC and no sources", ok, h)
	}
}

// A name the lookup finds names a host; a name an SSH target heard names
// only a host the lookup did not name, also once the scan has rebuilt the
// host's entry.
func TestObserveSSHLookupNameWins(t *testing.T) {
	s, _ := sshScanner(t, nil, map[string]string{
		"192.0.2.21":    "from-ptr",
		"198.51.100.23": "from-ptr-new",
	})
	const (
		mac21 = "00:11:22:00:00:21"
		mac22 = "00:11:22:00:00:22"
	)
	s.addHosts(0, []models.HostEntry{{IP: "192.0.2.21", MAC: mac21, IPVersion: 4}, {IP: "192.0.2.22", MAC: mac22, IPVersion: 4}})
	s.resolveHostnames(context.Background())

	s.ObserveSSH("t1", []models.SSHObservation{
		obs("192.0.2.21", mac21, "heard-21"),
		obs("192.0.2.22", mac22, "heard-22"),
		obs("198.51.100.23", "00:11:22:00:00:23", "heard-23"),
	})
	waitSSHNames(t, s)
	names := func() map[string]string {
		out := map[string]string{}
		for ip, h := range hostsByIP(s) {
			if !s.isSelf(ip) {
				out[ip] = h.Hostname
			}
		}
		return out
	}
	want := map[string]string{"192.0.2.21": "from-ptr", "192.0.2.22": "heard-22", "198.51.100.23": "from-ptr-new"}
	if got := names(); !maps.Equal(got, want) {
		t.Fatalf("names = %v, want %v", got, want)
	}

	res := protocol.NewARPResult()
	res.Add(net.ParseIP("192.0.2.21"), mustMAC(t, mac21))
	res.Add(net.ParseIP("192.0.2.22"), mustMAC(t, mac22))
	s.processARPResults(0, res)
	s.resolveHostnames(context.Background())
	if got := names(); !maps.Equal(got, want) {
		t.Fatalf("names after the ARP rebuild = %v, want %v", got, want)
	}
	if h := hostsByIP(s)["192.0.2.22"]; !slices.Equal(h.Sources, []string{"t1"}) {
		t.Fatalf("sources after the ARP rebuild = %v, want [t1]", h.Sources)
	}
}

// MACs of more than one device for one IPv4 address open a conflict, as the
// ARP scan's do, whether the other MAC is the one the scan found or another
// target's. One device's MACs make a bond. IPv6 opens none, as for NDP.
// Once a single MAC is left the conflict is resolved, and a MAC an SSH
// sighting wrote into the host gives way to it.
func TestObserveSSHConflicts(t *testing.T) {
	s, clk := sshScanner(t, nil, nil)
	s.addHosts(0, []models.HostEntry{
		{IP: "192.0.2.60", MAC: "00:11:22:00:00:60", Vendor: "Vendor A", Subnet: "192.0.2.0/24", IPVersion: 4},
		{IP: "192.0.2.70", MAC: "00:11:22:00:00:70", Vendor: "Vendor A", Subnet: "192.0.2.0/24", IPVersion: 4},
	})
	s.ObserveSSH("t1", []models.SSHObservation{
		obs("192.0.2.60", "00:aa:bb:00:00:61", ""),
		obs("192.0.2.70", "00:11:22:00:00:71", ""),
		obs("198.51.100.80", "00:11:22:00:00:80", ""),
		obs("2001:db8::90", "00:11:22:00:00:90", ""),
	})
	s.ObserveSSH("t2", []models.SSHObservation{
		obs("198.51.100.80", "00:cc:dd:00:00:81", ""),
		obs("2001:db8::90", "00:aa:bb:00:00:91", ""),
	})

	got := conflictsByIP(s)
	if len(got) != 2 {
		t.Fatalf("conflicts = %+v, want 192.0.2.60 and 198.51.100.80", got)
	}
	if c := got["192.0.2.60"]; c.Kind != "conflict" || !sameMACs(c.MACs, []string{"00:11:22:00:00:60", "00:aa:bb:00:00:61"}) || c.Subnet != "192.0.2.0/24" {
		t.Errorf("192.0.2.60 = %+v", c)
	}
	if c := got["198.51.100.80"]; c.Kind != "conflict" || !sameMACs(c.MACs, []string{"00:11:22:00:00:80", "00:cc:dd:00:00:81"}) {
		t.Errorf("198.51.100.80 = %+v", c)
	}
	hosts := hostsByIP(s)
	if h := hosts["192.0.2.70"]; !h.IsBond || !sameMACs(h.BondMACs, []string{"00:11:22:00:00:70", "00:11:22:00:00:71"}) {
		t.Errorf("192.0.2.70 = %+v, want a bond of its two MACs", h)
	}
	if h := hosts["192.0.2.60"]; h.MAC != "00:11:22:00:00:60" {
		t.Errorf("192.0.2.60 MAC = %s, want the one the scan found", h.MAC)
	}

	// Only t2 goes on seeing 198.51.100.80.
	clk.add(20 * time.Minute)
	s.ObserveSSH("t2", []models.SSHObservation{obs("198.51.100.80", "00:cc:dd:00:00:81", "")})
	clk.add(11 * time.Minute)
	s.ageSSH()

	if got := conflictsByIP(s); len(got) != 0 {
		t.Fatalf("conflicts once one MAC is left = %+v, want none", got)
	}
	hosts = hostsByIP(s)
	if h := hosts["198.51.100.80"]; h.MAC != "00:cc:dd:00:00:81" || h.Vendor != "Vendor C" || !slices.Equal(h.Sources, []string{"t2"}) {
		t.Errorf("198.51.100.80 = %+v, want t2's MAC and t2 alone", h)
	}
	if h := hosts["192.0.2.60"]; h.MAC != "00:11:22:00:00:60" || len(h.Sources) != 0 {
		t.Errorf("192.0.2.60 = %+v, want the scan's MAC and no sources", h)
	}
}

// A target that has not seen a host for sshAge is taken out of its sources;
// a host no target sees any more and the scan never found leaves the list.
func TestObserveSSHAging(t *testing.T) {
	s, clk := sshScanner(t, nil, nil)
	s.ObserveSSH("t1", []models.SSHObservation{obs("198.51.100.50", "00:11:22:00:00:50", ""), obs("198.51.100.51", "00:11:22:00:00:51", "")})
	s.ObserveSSH("t2", []models.SSHObservation{obs("198.51.100.50", "00:11:22:00:00:50", "")})

	clk.add(29 * time.Minute)
	s.ObserveSSH("t2", []models.SSHObservation{obs("198.51.100.50", "00:11:22:00:00:50", "")})
	s.ageSSH()
	if got := hostsByIP(s); len(got) != 2 || !slices.Equal(got["198.51.100.51"].Sources, []string{"t1"}) {
		t.Fatalf("before sshAge: %+v, want both hosts as they were", got)
	}

	clk.add(2 * time.Minute)
	s.ageSSH()
	got := hostsByIP(s)
	if _, ok := got["198.51.100.51"]; ok || !slices.Equal(got["198.51.100.50"].Sources, []string{"t2"}) {
		t.Fatalf("after t1's sshAge: %+v, want 198.51.100.51 gone and 198.51.100.50 seen by t2 alone", got)
	}

	clk.add(sshAge)
	s.ageSSH()
	if got := hostsByIP(s); len(got) != 0 {
		t.Fatalf("after t2's sshAge: %+v, want none", got)
	}
}

// ForgetSSH takes the target out of every host's sources at once.
func TestForgetSSH(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	s.addHosts(0, []models.HostEntry{{IP: "203.0.113.52", IPVersion: 4}})
	s.ObserveSSH("t1", []models.SSHObservation{
		obs("198.51.100.50", "00:11:22:00:00:50", ""),
		obs("198.51.100.51", "00:11:22:00:00:51", ""),
		obs("203.0.113.52", "00:11:22:00:00:52", ""),
	})
	s.ObserveSSH("t2", []models.SSHObservation{obs("198.51.100.50", "00:11:22:00:00:50", "")})

	s.ForgetSSH("t1")
	got := hostsByIP(s)
	if len(got) != 2 || !slices.Equal(got["198.51.100.50"].Sources, []string{"t2"}) || len(got["203.0.113.52"].Sources) != 0 {
		t.Fatalf("after forgetting t1: %+v, want 198.51.100.50 seen by t2 and 203.0.113.52 with no sources", got)
	}
	s.ForgetSSH("t2")
	if got := hostsByIP(s); len(got) != 1 || got["203.0.113.52"].IP == "" {
		t.Fatalf("after forgetting t2: %+v, want only 203.0.113.52", got)
	}
}

// The re-check does not drop a host an SSH target sees for not answering:
// it may be on another link altogether.
func TestMissCountSparesSSHHosts(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	s.addHosts(0, []models.HostEntry{
		{IP: "192.0.2.30", MAC: "00:11:22:00:00:30", IPVersion: 4},
		{IP: "192.0.2.31", MAC: "00:11:22:00:00:31", IPVersion: 4},
		{IP: "2001:db8::30", MAC: "00:11:22:00:00:30", IPVersion: 6},
		{IP: "2001:db8::31", MAC: "00:11:22:00:00:31", IPVersion: 6},
	})
	s.ObserveSSH("t1", []models.SSHObservation{obs("192.0.2.30", "00:11:22:00:00:30", ""), obs("2001:db8::30", "00:11:22:00:00:30", "")})

	silent := func(string) bool { return false }
	var rm4, rm6 map[string]bool
	for range maxHostMisses {
		s.state.Mu.Lock()
		rm4, rm6 = s.missedLocked(4, silent), s.missedLocked(6, silent)
		s.state.Mu.Unlock()
	}
	if !rm4["192.0.2.31"] || rm4["192.0.2.30"] || len(rm4) != 1 {
		t.Errorf("IPv4 dropped = %v, want 192.0.2.31 alone", rm4)
	}
	if !rm6["2001:db8::31"] || rm6["2001:db8::30"] || len(rm6) != 1 {
		t.Errorf("IPv6 dropped = %v, want 2001:db8::31 alone", rm6)
	}
}

// The ARP and NDP rebuilds keep the hosts an SSH target sees, and the
// start of a new scan keeps them as found: the collectors go on reporting
// them, but the scan may never find them.
func TestRebuildAndNewScanKeepSSHHosts(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	const macA, macB = "00:11:22:00:00:33", "00:11:22:00:00:34"
	s.addHosts(0, []models.HostEntry{
		{IP: "192.0.2.33", MAC: macA, IPVersion: 4},
		{IP: "192.0.2.35", MAC: "00:11:22:00:00:35", IPVersion: 4},
	})
	s.ObserveSSH("t1", []models.SSHObservation{
		obs("192.0.2.33", macA, ""),
		obs("192.0.2.34", macB, "quiet"),
		obs("2001:db8::34", macB, ""),
	})

	res := protocol.NewARPResult()
	res.Add(net.ParseIP("192.0.2.33"), mustMAC(t, macA))
	s.processARPResults(0, res)
	s.processNDPResults(0, protocol.NewNDPResult())
	got := hostsByIP(s)
	for _, ip := range []string{"192.0.2.33", "192.0.2.34", "2001:db8::34"} {
		if !slices.Equal(got[ip].Sources, []string{"t1"}) {
			t.Errorf("%s after the rebuilds = %+v, want listed with source t1", ip, got[ip])
		}
	}
	if _, ok := got["192.0.2.35"]; ok {
		t.Errorf("192.0.2.35 did not answer the ARP scan and is still listed")
	}
	s.state.Mu.Lock()
	only33, only34 := s.ssh.only["192.0.2.33"], s.ssh.only["192.0.2.34"]
	s.state.Mu.Unlock()
	if only33 || !only34 {
		t.Errorf("found by the scan: 192.0.2.33 only=%v, 192.0.2.34 only=%v; want false, true", only33, only34)
	}

	s.addHosts(0, []models.HostEntry{{IP: "192.0.2.36", MAC: "00:11:22:00:00:36", IPVersion: 4}})
	subs := []*net.IPNet{cidr(t, net.IPv4(192, 0, 2, 0), 24)}
	s.state.Mu.Lock()
	kept := s.keptSSHLocked(s.state.Hosts, keptExcluded(s.state.Hosts, subs))
	only33 = s.ssh.only["192.0.2.33"]
	s.state.Mu.Unlock()
	var ips []string
	for _, h := range kept {
		ips = append(ips, h.IP)
	}
	if !slices.Equal(ips, []string{"192.0.2.33", "192.0.2.34", "2001:db8::34"}) {
		t.Fatalf("kept by a new scan = %v, want the three hosts t1 sees", ips)
	}
	if kept[1].MAC != macB || kept[1].Hostname != "quiet" {
		t.Errorf("192.0.2.34 kept as %+v, want it as found", kept[1])
	}
	if !only33 {
		t.Error("192.0.2.33 still counts as found after a new scan started")
	}
}

// A host an SSH target adds is mailed as a new host, and a conflict it
// opens as a conflict, as the scan's are.
func TestObserveSSHMailsNewHostAndConflict(t *testing.T) {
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
	s.ObserveSSH("t1", []models.SSHObservation{obs("198.51.100.44", "00:11:22:00:00:44", "")})
	s.ObserveSSH("t2", []models.SSHObservation{obs("198.51.100.44", "00:cc:dd:00:00:45", "")})

	var hostMail, conflictMail bool
	for i := 0; i < 500 && !(hostMail && conflictMail); i++ {
		time.Sleep(10 * time.Millisecond)
		for _, m := range mails() {
			hostMail = hostMail || (strings.Contains(m, "Host Discovery") && strings.Contains(m, "198.51.100.44"))
			conflictMail = conflictMail || (strings.Contains(m, "Conflict") && strings.Contains(m, "00:cc:dd:00:00:45"))
		}
	}
	if !hostMail || !conflictMail {
		t.Fatalf("new host mailed=%v, conflict mailed=%v; mails: %q", hostMail, conflictMail, mails())
	}
}

// decodeMail returns a mail with its base64 body decoded, the headers as
// they are.
func decodeMail(m string) string {
	head, body, _ := strings.Cut(m, "\r\n\r\n")
	if !strings.Contains(head, "Content-Transfer-Encoding: base64") {
		return m
	}
	text, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return m
	}
	return head + "\r\n\r\n" + string(text)
}

// fakeMailServer is an SMTP server without STARTTLS that keeps the text of
// each message, its body decoded.
func fakeMailServer(t *testing.T) (int, func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var msgs []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				c.Write([]byte("220 fake ESMTP\r\n"))
				var body *strings.Builder
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if body != nil {
						if strings.TrimRight(line, "\r\n") == "." {
							mu.Lock()
							msgs = append(msgs, decodeMail(body.String()))
							mu.Unlock()
							body = nil
							c.Write([]byte("250 queued\r\n"))
							continue
						}
						body.WriteString(line)
						continue
					}
					switch cmd := strings.ToUpper(strings.Fields(line + " x")[0]); cmd {
					case "EHLO":
						c.Write([]byte("250 fake\r\n"))
					case "DATA":
						body = &strings.Builder{}
						c.Write([]byte("354 go\r\n"))
					case "QUIT":
						c.Write([]byte("221 bye\r\n"))
						return
					default:
						c.Write([]byte("250 ok\r\n"))
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(msgs)
	}
}

// Two MACs open a conflict only when both were seen within sshTogether, as
// two answers to one ARP scan. A MAC seen some minutes after another, with
// the first not seen again, is the address moving to another device: the
// host takes the new MAC and no conflict opens.
func TestSSHConflictNeedsMACsSeenTogether(t *testing.T) {
	s, clk := sshScanner(t, nil, nil)
	const (
		a61, b61 = "00:11:22:00:00:61", "00:cc:dd:00:00:61"
		a62, b62 = "00:11:22:00:00:62", "00:cc:dd:00:00:62"
		a63, b63 = "00:11:22:00:00:63", "00:aa:bb:00:00:63"
	)
	s.addHosts(0, []models.HostEntry{{IP: "192.0.2.63", MAC: a63, Vendor: "Vendor A", Subnet: "192.0.2.0/24", IPVersion: 4}})
	s.ObserveSSH("t1", []models.SSHObservation{obs("198.51.100.61", a61, "old-box"), obs("198.51.100.62", a62, "")})

	clk.add(5 * time.Minute)
	s.ObserveSSH("t1", []models.SSHObservation{obs("198.51.100.61", b61, ""), obs("192.0.2.63", b63, "")})
	s.ObserveSSH("t2", []models.SSHObservation{obs("198.51.100.62", b62, "")})
	if got := conflictsByIP(s); len(got) != 0 {
		t.Fatalf("conflicts after MACs seen 5 minutes apart = %+v, want none", got)
	}
	hosts := hostsByIP(s)
	if h := hosts["198.51.100.61"]; h.MAC != b61 || h.Vendor != "Vendor C" || h.Hostname != "" {
		t.Errorf("198.51.100.61 = %+v, want the new MAC, its vendor and not the old device's name", h)
	}
	if h := hosts["192.0.2.63"]; h.MAC != a63 {
		t.Errorf("192.0.2.63 MAC = %s, want the one the scan found", h.MAC)
	}

	// Within sshTogether of each other: a conflict.
	clk.add(time.Minute)
	s.ObserveSSH("t1", []models.SSHObservation{obs("198.51.100.61", a61, "")})
	s.state.Mu.Lock()
	s.scanAnsweredLocked("192.0.2.63", []string{a63})
	s.state.Mu.Unlock()
	s.ObserveSSH("t1", []models.SSHObservation{obs("192.0.2.63", b63, "")})
	got := conflictsByIP(s)
	if c := got["198.51.100.61"]; c.Kind != "conflict" || !sameMACs(c.MACs, []string{a61, b61}) {
		t.Errorf("198.51.100.61 = %+v, want a conflict of both MACs", c)
	}
	if c := got["192.0.2.63"]; c.Kind != "conflict" || c.MACs[0] != a63 || !sameMACs(c.MACs, []string{a63, b63}) {
		t.Errorf("192.0.2.63 = %+v, want a conflict led by the scan's MAC", c)
	}
	if _, ok := got["198.51.100.62"]; ok {
		t.Errorf("198.51.100.62 opened a conflict from sightings 5 minutes apart")
	}
}

// A host the scan found on the exclusion list stays as it was found, also
// once the SSH target that saw it stops seeing it after a new scan started.
func TestExcludedHostKeptThroughSSHAging(t *testing.T) {
	s, clk := sshScanner(t, nil, nil)
	const ip = "192.0.2.27"
	s.addHosts(0, []models.HostEntry{{IP: ip, MAC: "00:11:22:00:00:27", Hostname: "quiet-box", Subnet: "192.0.2.0/24", IPVersion: 4}})
	r, err := netutil.ParseExcludeRules([]string{ip})
	if err != nil {
		t.Fatal(err)
	}
	netutil.SetExcludeRules(r)
	s.ObserveSSH("t1", []models.SSHObservation{obs(ip, "00:11:22:00:00:27", "")})

	subs := []*net.IPNet{cidr(t, net.IPv4(192, 0, 2, 0), 24)}
	s.state.Mu.Lock()
	s.state.Hosts = s.keptSSHLocked(s.state.Hosts, keptExcluded(s.state.Hosts, subs))
	s.state.Mu.Unlock()
	if _, ok := hostsByIP(s)[ip]; !ok {
		t.Fatal("the excluded host was dropped at the start of a new scan")
	}

	clk.add(sshAge + time.Minute)
	s.ageSSH()
	h, ok := hostsByIP(s)[ip]
	if !ok || h.Hostname != "quiet-box" || !h.Excluded || len(h.Sources) != 0 {
		t.Fatalf("after the target stopped seeing it: listed=%v %+v, want listed as found, marked, with no sources", ok, h)
	}
}

// The ARP scan rebuilds the conflict list from its own answers. A conflict
// SSH sightings opened stays through it, and is not mailed a second time.
func TestSSHConflictMailedOnceThroughARPRebuild(t *testing.T) {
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
	both := []models.SSHObservation{obs("198.51.100.46", "00:11:22:00:00:46", "")}
	s.ObserveSSH("t1", both)
	s.ObserveSSH("t2", []models.SSHObservation{obs("198.51.100.46", "00:cc:dd:00:00:47", "")})
	conflictMails := func() int {
		n := 0
		for _, m := range mails() {
			if strings.Contains(m, "IP Conflict") {
				n++
			}
		}
		return n
	}
	for i := 0; i < 500 && conflictMails() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}

	s.processARPResults(0, protocol.NewARPResult())
	if _, ok := conflictsByIP(s)["198.51.100.46"]; !ok {
		t.Fatal("the conflict SSH sightings opened was dropped by the ARP rebuild")
	}
	s.ObserveSSH("t1", both)
	s.ageSSH()
	time.Sleep(300 * time.Millisecond)
	if n := conflictMails(); n != 1 {
		t.Fatalf("conflict mails = %d, want 1", n)
	}
}

// A certificate name wins over a name an SSH target heard, whichever came
// first; a lookup name wins over both.
func TestCertNameBeatsSSHName(t *testing.T) {
	s, _ := sshScanner(t, nil, map[string]string{"198.51.100.73": "from-ptr"})
	s.ObserveSSH("t1", []models.SSHObservation{
		obs("198.51.100.71", "00:11:22:00:00:71", "heard-71"),
		obs("198.51.100.72", "00:11:22:00:00:72", "heard-72"),
		obs("198.51.100.73", "00:11:22:00:00:73", "heard-73"),
	})
	waitSSHNames(t, s)

	s.state.Mu.Lock()
	s.setNoteLocked("198.51.100.71", "", "from-cert-71")
	s.setNoteLocked("198.51.100.73", "", "from-cert-73")
	s.state.Mu.Unlock()
	if h := hostsByIP(s)["198.51.100.71"]; h.Hostname != "from-cert-71" {
		t.Fatalf("198.51.100.71 = %q once the service scan found a certificate name, want from-cert-71", h.Hostname)
	}
	s.hostnameMu.Lock()
	s.certNames["198.51.100.72"] = "from-cert-72"
	s.hostnameMu.Unlock()
	s.resolveHostnames(context.Background())

	want := map[string]string{"198.51.100.71": "from-cert-71", "198.51.100.72": "from-cert-72", "198.51.100.73": "from-ptr"}
	for ip, h := range hostsByIP(s) {
		if h.Hostname != want[ip] {
			t.Errorf("%s = %q, want %q", ip, h.Hostname, want[ip])
		}
	}

	// A heard name does not take the place of a certificate name.
	s.ObserveSSH("t1", []models.SSHObservation{obs("198.51.100.71", "00:11:22:00:00:71", "heard-again")})
	if h := hostsByIP(s)["198.51.100.71"]; h.Hostname != "from-cert-71" {
		t.Errorf("198.51.100.71 = %q after a heard name, want from-cert-71", h.Hostname)
	}
}

// The re-check resolves a conflict when one MAC answers it, but not one an
// SSH target opened while it still sees the other MAC: the target may be
// on a link the re-check does not reach.
func TestReverifyKeepsSSHConflict(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	s.addHosts(0, []models.HostEntry{
		{IP: "192.0.2.81", MAC: "00:11:22:00:00:81", Subnet: "192.0.2.0/24", IPVersion: 4},
		{IP: "192.0.2.82", MAC: "00:11:22:00:00:82", Subnet: "192.0.2.0/24", IPVersion: 4},
	})
	s.ObserveSSH("t1", []models.SSHObservation{obs("192.0.2.81", "00:cc:dd:00:00:81", "")})
	s.state.Mu.Lock()
	s.state.Conflicts = append(s.state.Conflicts, models.ConflictEntry{IP: "192.0.2.82", MACs: []string{"00:11:22:00:00:82", "00:aa:bb:00:00:82"}})
	resolved, kept, _ := s.resolveConflictsLocked(map[string]map[string]bool{
		"192.0.2.81": {"00:11:22:00:00:81": true},
		"192.0.2.82": {"00:11:22:00:00:82": true},
	}, nil)
	s.state.Mu.Unlock()
	if len(kept) != 1 || kept[0].IP != "192.0.2.81" || !resolved["192.0.2.82"] || resolved["192.0.2.81"] {
		t.Fatalf("kept=%+v resolved=%v, want 192.0.2.81 kept and 192.0.2.82 resolved", kept, resolved)
	}
}

// A host an SSH target adds goes to the service scan like one the scan
// finds; one already listed is not queued again.
func TestSSHHostQueuedForServiceScan(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	s.addHosts(0, []models.HostEntry{{IP: "192.0.2.90", MAC: "00:11:22:00:00:90", IPVersion: 4}})
	s.noteScanMu.Lock()
	s.noteQueueSig = make(chan struct{}, 1)
	s.noteScanMu.Unlock()

	s.ObserveSSH("t1", []models.SSHObservation{obs("198.51.100.91", "00:11:22:00:00:91", ""), obs("192.0.2.90", "00:11:22:00:00:90", "")})
	s.noteScanMu.RLock()
	var queued []string
	for _, h := range s.noteQueue {
		queued = append(queued, h.IP)
	}
	s.noteScanMu.RUnlock()
	if !slices.Equal(queued, []string{"198.51.100.91"}) {
		t.Fatalf("queued for the service scan = %v, want [198.51.100.91]", queued)
	}
}

// A host name an SSH target reports is kept to one line of at most 255
// bytes, the longest a DNS name can be, cut on a character boundary.
// A name within that is kept as it is.
func TestObserveSSHClipsLongName(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	long := strings.Repeat("a", 1<<20)
	wide := strings.Repeat("\u00e9", 200)
	s.ObserveSSH("t1", []models.SSHObservation{
		obs("198.51.100.1", "00:11:22:00:00:01", long),
		obs("198.51.100.2", "00:11:22:00:00:02", wide),
		obs("198.51.100.3", "00:11:22:00:00:03", " printer.example.com "),
		obs("198.51.100.4", "00:11:22:00:00:04", "nas\x1b[31m\r\nsecond line"),
		obs("198.51.100.5", "00:11:22:00:00:05", strings.Repeat("b", 255)),
	})
	waitSSHNames(t, s)

	got := hostsByIP(s)
	if n := got["198.51.100.1"].Hostname; n != strings.Repeat("a", 255) {
		t.Errorf("1 MiB name kept as %d bytes, want the first 255", len(n))
	}
	if n := got["198.51.100.2"].Hostname; n != strings.Repeat("\u00e9", 127) {
		t.Errorf("400 byte name kept as %q (%d bytes), want 127 whole characters", n, len(n))
	}
	if n := got["198.51.100.3"].Hostname; n != "printer.example.com" {
		t.Errorf("name = %q, want printer.example.com", n)
	}
	if n := got["198.51.100.4"].Hostname; n != "nas[31m" {
		t.Errorf("name = %q, want nas[31m", n)
	}
	if n := got["198.51.100.5"].Hostname; n != strings.Repeat("b", 255) {
		t.Errorf("255 byte name kept as %d bytes, want all 255", len(n))
	}
}
