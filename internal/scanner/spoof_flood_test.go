package scanner

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"net"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// signalledARPWatch is fakeARPWatch, and the returned channel is closed once
// the watch asks for the window after the last, that is once it has merged
// all of them.
func signalledARPWatch(t *testing.T, windows ...arpWindow) <-chan struct{} {
	done := make(chan struct{})
	var mu sync.Mutex
	n := 0
	old := monitorARPFn
	monitorARPFn = func(_ string, _ map[string][]string, _ string, _ func(string) string, _ time.Duration, stop <-chan struct{}) ([]models.ARPSpoofAlert, map[string]string, error) {
		mu.Lock()
		i := n
		n++
		mu.Unlock()
		if i < len(windows) {
			return windows[i].alerts, windows[i].observed, nil
		}
		if i == len(windows) {
			close(done)
		}
		<-stop
		return nil, nil, nil
	}
	t.Cleanup(func() { monitorARPFn = old })
	return done
}

// signalledNDPWatch is signalledARPWatch for the NDP capture.
func signalledNDPWatch(t *testing.T, windows ...ndpWindow) <-chan struct{} {
	done := make(chan struct{})
	var mu sync.Mutex
	n := 0
	old := monitorNDPFn
	monitorNDPFn = func(_ string, _ map[string][]string, _ string, _ time.Duration, stop <-chan struct{}) ([]models.NDPSpoofAlert, map[string]string, error) {
		mu.Lock()
		i := n
		n++
		mu.Unlock()
		if i < len(windows) {
			return windows[i].alerts, windows[i].observed, nil
		}
		if i == len(windows) {
			close(done)
		}
		<-stop
		return nil, nil, nil
	}
	t.Cleanup(func() { monitorNDPFn = old })
	return done
}

// floodWatch runs watch until done is closed, reading the hosts every 20ms
// meanwhile, and returns the longest read.
func floodWatch(t *testing.T, s *Scanner, watch func(gen uint64, bg <-chan struct{}), done <-chan struct{}) time.Duration {
	t.Helper()
	stop := startWatch(watch)
	t.Cleanup(stop)
	var worst time.Duration
	end := time.After(90 * time.Second)
	for {
		select {
		case <-done:
			return max(worst, getHostsTime(s, 30*time.Second))
		case <-end:
			t.Fatalf("the watch had not merged all windows after 90s (longest host read %v)", worst)
		default:
		}
		worst = max(worst, getHostsTime(s, 30*time.Second))
		time.Sleep(20 * time.Millisecond)
	}
}

var spoofRowsRe = regexp.MustCompile(`(ARP|NDP) Spoofing(?: Alert)? \((\d+)\)`)

// mailAlertCounts returns the alert count each mail states in its subject.
func mailAlertCounts(t *testing.T, mails []string) []int {
	t.Helper()
	var rows []int
	for _, m := range mails {
		sub := spoofRowsRe.FindStringSubmatch(m)
		if sub == nil {
			t.Fatalf("mail without an alert count: %.300q", m)
		}
		n, _ := strconv.Atoi(sub[2])
		rows = append(rows, n)
	}
	return rows
}

// overflowMails returns how many of mails list an overflow alert.
func overflowMails(mails []string) int {
	n := 0
	for _, m := range mails {
		if strings.Contains(m, "Alerts past the limit") || strings.Contains(m, ">"+protocol.OverflowIP+"</td>") {
			n++
		}
	}
	return n
}

// settledMails waits until no mail has come for a second, up to 20s.
func settledMails(mails func() []string) []string {
	last, at := -1, time.Now()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if n := len(mails()); n != last {
			last, at = n, time.Now()
		} else if n > 0 && time.Since(at) > time.Second {
			break
		}
	}
	return mails()
}

const floodWindows, floodPerWindow = 6, 10000

// A host sending ARP with an Ethernet source other than the ARP sender, a
// new sender address each time, made one mac_mismatch alert per frame. The
// list had no bound and each window was merged into it by a linear search
// under state.Mu: 6 windows of 10000 kept a read of the API waiting 31.5s and
// listed 60000 alerts. The list is now bounded, the alerts past the bound are
// counted in one overflow alert of their type, severity and subnet, and a
// window mails no more than the bound of one window.
func TestARPMismatchFloodBounded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s, mails := sshMailSetup(t)
	t.Cleanup(s.nameJobs.Wait)
	setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "nf-test0"} })
	s.arpResult = protocol.NewARPResult()
	var ws []arpWindow
	k := 0
	for w := 0; w < floodWindows; w++ {
		var as []models.ARPSpoofAlert
		for i := 0; i < floodPerWindow; i++ {
			k++
			as = append(as, models.ARPSpoofAlert{
				IP:        fmt.Sprintf("198.51.100.%d", k&0xff),
				OldMAC:    "02:aa:aa:aa:aa:aa",
				NewMAC:    fmt.Sprintf("02:00:%02x:%02x:%02x:01", (k>>16)&0xff, (k>>8)&0xff, k&0xff),
				AlertType: "mac_mismatch", Severity: "critical", Count: 1,
			})
		}
		ws = append(ws, arpWindow{alerts: as, observed: map[string]string{}})
	}
	done := signalledARPWatch(t, ws...)
	worst := floodWatch(t, s, s.backgroundARPMonitor, done)

	alerts := s.GetARPAlerts()
	total, overflow := 0, 0
	for _, a := range alerts {
		total += a.Count
		if a.IP == protocol.OverflowIP {
			overflow++
			if a.AlertType != "mac_mismatch" || a.Severity != "critical" {
				t.Errorf("overflow alert = %+v, want a critical mac_mismatch", a)
			}
		}
	}
	got := settledMails(mails)
	t.Logf("alerts listed=%d, longest host read %v, mails %d", len(alerts), worst, len(got))
	if len(alerts) > maxCriticalSpoofAlerts+1 {
		t.Errorf("%d alerts listed, want at most %d and the overflow alert", len(alerts), maxCriticalSpoofAlerts)
	}
	if overflow != 1 {
		t.Errorf("%d overflow alerts, want 1", overflow)
	}
	if total != floodWindows*floodPerWindow {
		t.Errorf("the alerts count %d packets, want %d", total, floodWindows*floodPerWindow)
	}
	if worst > time.Second {
		t.Errorf("a read of the hosts waited %v for the merge", worst)
	}
	if len(got) == 0 || len(got) > floodWindows {
		t.Errorf("%d mails, want one to %d (one a window at most)", len(got), floodWindows)
	}
	for i, n := range mailAlertCounts(t, got) {
		if n > protocol.MaxWindowAlerts+1 {
			t.Errorf("mail %d lists %d alerts, want at most %d and the overflow alert", i, n, protocol.MaxWindowAlerts)
		}
	}
	if n := overflowMails(got); n != 1 {
		t.Errorf("%d mails list the overflow alert, want 1", n)
	}
}

// The NDP watch is bounded the same way.
func TestNDPMismatchFloodBounded(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s, mails := sshMailSetup(t)
	t.Cleanup(s.nameJobs.Wait)
	setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "nf-test0"} })
	s.ndpResult = protocol.NewNDPResult()
	var ws []ndpWindow
	k := 0
	for w := 0; w < floodWindows; w++ {
		var as []models.NDPSpoofAlert
		for i := 0; i < floodPerWindow; i++ {
			k++
			as = append(as, models.NDPSpoofAlert{
				IP:        fmt.Sprintf("2001:db8::%x", k),
				OldMAC:    "02:aa:aa:aa:aa:aa",
				NewMAC:    fmt.Sprintf("02:00:%02x:%02x:%02x:01", (k>>16)&0xff, (k>>8)&0xff, k&0xff),
				AlertType: "mac_mismatch", Severity: "critical", Count: 1,
			})
		}
		ws = append(ws, ndpWindow{alerts: as, observed: map[string]string{}})
	}
	done := signalledNDPWatch(t, ws...)
	worst := floodWatch(t, s, s.backgroundNDPMonitor, done)

	alerts := s.GetNDPAlerts()
	total, overflow := 0, 0
	for _, a := range alerts {
		total += a.Count
		if a.IP == protocol.OverflowIP {
			overflow++
		}
	}
	got := settledMails(mails)
	t.Logf("alerts listed=%d, longest host read %v, mails %d", len(alerts), worst, len(got))
	if len(alerts) > maxCriticalSpoofAlerts+1 {
		t.Errorf("%d alerts listed, want at most %d and the overflow alert", len(alerts), maxCriticalSpoofAlerts)
	}
	if overflow != 1 {
		t.Errorf("%d overflow alerts, want 1", overflow)
	}
	if total != floodWindows*floodPerWindow {
		t.Errorf("the alerts count %d packets, want %d", total, floodWindows*floodPerWindow)
	}
	if worst > time.Second {
		t.Errorf("a read of the hosts waited %v for the merge", worst)
	}
	if len(got) == 0 || len(got) > floodWindows {
		t.Errorf("%d mails, want one to %d (one a window at most)", len(got), floodWindows)
	}
	for i, n := range mailAlertCounts(t, got) {
		if n > protocol.MaxWindowAlerts+1 {
			t.Errorf("mail %d lists %d alerts, want at most %d and the overflow alert", i, n, protocol.MaxWindowAlerts)
		}
	}
	if n := overflowMails(got); n != 1 {
		t.Errorf("%d mails list the overflow alert, want 1", n)
	}
}

// arpRow is what TestARPWatchFewAlertsAsBefore compares of an alert.
func arpRow(a models.ARPSpoofAlert) string {
	return fmt.Sprintf("%s %s %s old=%v/%v new=%s/%s n=%d %s..%s %s %q", a.AlertType, a.Severity, a.IP, a.OldMACs, a.OldVendors, a.NewMAC, a.NewVendor, a.Count, a.FirstSeen, a.Timestamp, a.Subnet, a.Message)
}

func ndpRow(a models.NDPSpoofAlert) string {
	return fmt.Sprintf("%s %s %s old=%v/%v new=%s/%s n=%d %s..%s %q", a.AlertType, a.Severity, a.IP, a.OldMACs, a.OldVendors, a.NewMAC, a.NewVendor, a.Count, a.FirstSeen, a.Timestamp, a.Message)
}

// A few alerts are listed, merged, mailed and turned into conflicts as they
// were before the bound: the bound changes nothing below it.
func TestARPWatchFewAlertsAsBefore(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s, mails := sshMailSetup(t)
	t.Cleanup(s.nameJobs.Wait)
	setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "nf-test0"} })
	s.arpResult = protocol.NewARPResult()
	spoof := models.ARPSpoofAlert{IP: "192.0.2.61", OldMACs: []string{"00:11:22:00:00:61"}, NewMAC: "00:11:22:00:01:61", AlertType: "spoof", Severity: "warning", Count: 3, FirstSeen: "2026-12-19 10:00:00", Timestamp: "2026-12-19 10:00:01"}
	mis1 := models.ARPSpoofAlert{IP: "192.0.2.62", OldMAC: "02:aa:aa:aa:aa:aa", NewMAC: "00:11:22:00:00:62", AlertType: "mac_mismatch", Severity: "critical", Message: "Ethernet src MAC (02:aa:aa:aa:aa:aa) != ARP sender MAC (00:11:22:00:00:62)", Count: 1, FirstSeen: "2026-12-19 10:00:02", Timestamp: "2026-12-19 10:00:02"}
	spoof2 := spoof
	spoof2.Count, spoof2.FirstSeen, spoof2.Timestamp = 2, "2026-12-19 10:00:06", "2026-12-19 10:00:07"
	flap := models.ARPSpoofAlert{IP: "192.0.2.61", OldMACs: []string{"00:11:22:00:00:61"}, NewMAC: "00:11:22:00:01:61", AlertType: "mac_flap", Severity: "critical", Message: "MAC changed 3 times in 30s for 192.0.2.61", Count: 3, FirstSeen: "2026-12-19 10:00:07", Timestamp: "2026-12-19 10:00:07"}
	mis2 := mis1
	mis2.IP, mis2.NewMAC = "192.0.2.63", "00:11:22:00:00:63"
	mis1again := mis1
	mis1again.Count, mis1again.Timestamp = 4, "2026-12-19 10:00:08"
	done := signalledARPWatch(t,
		arpWindow{alerts: []models.ARPSpoofAlert{spoof, mis1}},
		arpWindow{alerts: []models.ARPSpoofAlert{spoof2, flap, mis2, mis1again}},
	)
	floodWatch(t, s, s.backgroundARPMonitor, done)

	var rows []string
	for _, a := range s.GetARPAlerts() {
		rows = append(rows, arpRow(a))
	}
	want := []string{
		`spoof warning 192.0.2.61 old=[00:11:22:00:00:61]/[Vendor A] new=00:11:22:00:01:61/Vendor A n=5 2026-12-19 10:00:00..2026-12-19 10:00:07 192.0.2.0/24 ""`,
		`mac_mismatch critical 192.0.2.62 old=[]/[] new=00:11:22:00:00:62/Vendor A n=5 2026-12-19 10:00:02..2026-12-19 10:00:08 192.0.2.0/24 "Ethernet src MAC (02:aa:aa:aa:aa:aa) != ARP sender MAC (00:11:22:00:00:62)"`,
		`mac_flap critical 192.0.2.61 old=[00:11:22:00:00:61]/[Vendor A] new=00:11:22:00:01:61/Vendor A n=3 2026-12-19 10:00:07..2026-12-19 10:00:07 192.0.2.0/24 "MAC changed 3 times in 30s for 192.0.2.61"`,
		`mac_mismatch critical 192.0.2.63 old=[]/[] new=00:11:22:00:00:63/Vendor A n=1 2026-12-19 10:00:02..2026-12-19 10:00:02 192.0.2.0/24 "Ethernet src MAC (02:aa:aa:aa:aa:aa) != ARP sender MAC (00:11:22:00:00:62)"`,
	}
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Errorf("alerts:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	conflicts := s.GetConflicts()
	if len(conflicts) != 1 || conflicts[0].IP != "192.0.2.61" || strings.Join(conflicts[0].MACs, ",") != "00:11:22:00:00:61,00:11:22:00:01:61" {
		t.Errorf("conflicts = %+v, want 192.0.2.61 between 00:11:22:00:00:61 and 00:11:22:00:01:61", conflicts)
	}
	got := settledMails(mails)
	if len(got) != 2 {
		t.Fatalf("%d mails, want one a window", len(got))
	}
	// The mails of the windows are sent from goroutines of their own, so
	// they may come in either order.
	first, second := got[0], got[1]
	if strings.Contains(first, "192.0.2.63") {
		first, second = second, first
	}
	if n := mailAlertCounts(t, []string{first, second}); n[0] != 2 || n[1] != 2 {
		t.Errorf("mails list %v alerts, want 2 and 2", n)
	}
	if !strings.Contains(first, "192.0.2.61") || !strings.Contains(first, "192.0.2.62") || strings.Contains(first, "MAC Flap") {
		t.Errorf("the first mail does not name the spoofing of 192.0.2.61 and 192.0.2.62:\n%s", first)
	}
	if !strings.Contains(second, "MAC Flap") || !strings.Contains(second, "192.0.2.63") || strings.Contains(second, "192.0.2.62") {
		t.Errorf("the second mail does not name the flap and 192.0.2.63 alone:\n%s", second)
	}
}

// The NDP watch lists and mails a few alerts as before too.
func TestNDPWatchFewAlertsAsBefore(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s, mails := sshMailSetup(t)
	t.Cleanup(s.nameJobs.Wait)
	setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "nf-test0"} })
	s.ndpResult = protocol.NewNDPResult()
	spoof := models.NDPSpoofAlert{IP: "2001:db8::61", OldMACs: []string{"00:11:22:00:00:61"}, NewMAC: "00:11:22:00:01:61", AlertType: "spoof", Severity: "warning", Count: 3, FirstSeen: "2026-12-19 10:00:00", Timestamp: "2026-12-19 10:00:01"}
	mis1 := models.NDPSpoofAlert{IP: "2001:db8::62", OldMAC: "02:aa:aa:aa:aa:aa", NewMAC: "00:11:22:00:00:62", AlertType: "mac_mismatch", Severity: "critical", Message: "Ethernet src MAC (02:aa:aa:aa:aa:aa) != NA option MAC (00:11:22:00:00:62)", Count: 1, FirstSeen: "2026-12-19 10:00:02", Timestamp: "2026-12-19 10:00:02"}
	spoof2 := spoof
	spoof2.Count, spoof2.Timestamp = 2, "2026-12-19 10:00:07"
	mis2 := mis1
	mis2.IP, mis2.NewMAC = "2001:db8::63", "00:11:22:00:00:63"
	done := signalledNDPWatch(t,
		ndpWindow{alerts: []models.NDPSpoofAlert{spoof, mis1}},
		ndpWindow{alerts: []models.NDPSpoofAlert{spoof2, mis2}},
	)
	floodWatch(t, s, s.backgroundNDPMonitor, done)

	var rows []string
	for _, a := range s.GetNDPAlerts() {
		rows = append(rows, ndpRow(a))
	}
	want := []string{
		`spoof warning 2001:db8::61 old=[00:11:22:00:00:61]/[Vendor A] new=00:11:22:00:01:61/Vendor A n=5 2026-12-19 10:00:00..2026-12-19 10:00:07 ""`,
		`mac_mismatch critical 2001:db8::62 old=[]/[] new=00:11:22:00:00:62/Vendor A n=1 2026-12-19 10:00:02..2026-12-19 10:00:02 "Ethernet src MAC (02:aa:aa:aa:aa:aa) != NA option MAC (00:11:22:00:00:62)"`,
		`mac_mismatch critical 2001:db8::63 old=[]/[] new=00:11:22:00:00:63/Vendor A n=1 2026-12-19 10:00:02..2026-12-19 10:00:02 "Ethernet src MAC (02:aa:aa:aa:aa:aa) != NA option MAC (00:11:22:00:00:62)"`,
	}
	if strings.Join(rows, "\n") != strings.Join(want, "\n") {
		t.Errorf("alerts:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	got := settledMails(mails)
	if len(got) != 2 {
		t.Fatalf("%d mails, want one a window", len(got))
	}
	first, second := got[0], got[1]
	if strings.Contains(first, "2001:db8::63") {
		first, second = second, first
	}
	if n := mailAlertCounts(t, []string{first, second}); n[0] != 2 || n[1] != 1 {
		t.Errorf("mails list %v alerts, want 2 then 1", n)
	}
	if !strings.Contains(first, "2001:db8::61") || !strings.Contains(first, "2001:db8::62") {
		t.Errorf("the first mail does not name 2001:db8::61 and 2001:db8::62:\n%s", first)
	}
	if !strings.Contains(second, "2001:db8::63") || strings.Contains(second, "2001:db8::62") {
		t.Errorf("the second mail does not name 2001:db8::63 alone:\n%s", second)
	}
}

// mismatchWindows returns windows of per mac_mismatch alerts each, from
// addresses in prefix and a new sender MAC each, numbered from k.
func mismatchWindows(prefix string, windows, per, k int) []arpWindow {
	var ws []arpWindow
	for w := 0; w < windows; w++ {
		var as []models.ARPSpoofAlert
		for i := 0; i < per; i++ {
			k++
			as = append(as, models.ARPSpoofAlert{
				IP:        fmt.Sprintf("%s%d", prefix, k&0xff),
				OldMAC:    "02:aa:aa:aa:aa:aa",
				NewMAC:    fmt.Sprintf("02:00:%02x:%02x:%02x:01", (k>>16)&0xff, (k>>8)&0xff, k&0xff),
				AlertType: "mac_mismatch", Severity: "critical", Count: 1,
			})
		}
		ws = append(ws, arpWindow{alerts: as, observed: map[string]string{}})
	}
	return ws
}

// watchARPWindows runs the ARP watch over windows and stops it once it has
// merged them all.
func watchARPWindows(t *testing.T, s *Scanner, ws ...arpWindow) {
	t.Helper()
	done := signalledARPWatch(t, ws...)
	stop := startWatch(s.backgroundARPMonitor)
	select {
	case <-done:
	case <-time.After(90 * time.Second):
		t.Fatalf("the watch had not merged all windows after 90s")
	}
	stop()
}

// mailsSince waits for the mails after the first n to settle and returns
// them.
func mailsSince(mails func() []string, n int) []string {
	last, at := -1, time.Now()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if m := len(mails()); m != last {
			last, at = m, time.Now()
		} else if time.Since(at) > 1500*time.Millisecond {
			break
		}
	}
	return mails()[n:]
}

// The overflow alert had no subnet, so a mail setting watching some subnets
// dropped it, and a spoof of the gateway after the list was full was only
// counted in it: with such a setting neither was mailed, and the list did
// not show the spoof. The overflow alert now has the subnet of the alerts it
// counts, and the critical spoofs have a bound of their own apart from the
// mismatches.
func TestARPFloodUnderSubnetFilter(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s, mails := sshMailSetup(t)
	t.Cleanup(s.nameJobs.Wait)
	cfg := s.alertMgr.GetConfigs()[0]
	cfg.SubnetsV4 = []string{"192.0.2.0/24"}
	if err := s.alertMgr.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "nf-test0"} })
	s.arpResult = protocol.NewARPResult()

	watchARPWindows(t, s, mismatchWindows("192.0.2.", floodWindows, floodPerWindow, 0)...)
	flood := settledMails(mails)
	if n := overflowMails(flood); n != 1 {
		t.Errorf("%d mails list the overflow alert under the subnet setting, want 1", n)
	}

	gw := models.ARPSpoofAlert{IP: "192.0.2.1", OldMACs: []string{"00:11:22:00:00:01"}, NewMAC: "00:11:22:00:99:01", AlertType: "spoof", Severity: "critical", Count: 2, FirstSeen: "2026-12-19 10:00:00", Timestamp: "2026-12-19 10:00:01"}
	watchARPWindows(t, s, arpWindow{alerts: []models.ARPSpoofAlert{gw}})
	var found bool
	for _, a := range s.GetARPAlerts() {
		if a.AlertType == "spoof" {
			found = true
			if a.IP != gw.IP || a.NewMAC != gw.NewMAC || strings.Join(a.OldMACs, ",") != "00:11:22:00:00:01" || a.Subnet != "192.0.2.0/24" || a.Count != 2 {
				t.Errorf("spoof of the gateway listed as %+v, want %+v in 192.0.2.0/24", a, gw)
			}
		}
	}
	if !found {
		t.Errorf("the spoof of the gateway is not listed after the flood")
	}
	after := mailsSince(mails, len(flood))
	var mailed bool
	for _, m := range after {
		mailed = mailed || (strings.Contains(m, "192.0.2.1") && strings.Contains(m, "00:11:22:00:99:01"))
	}
	if !mailed {
		t.Errorf("the spoof of the gateway after the flood was not mailed (%d mails)", len(after))
	}
}

// Packets the overflow alert counts more than a day after its mail are
// mailed again, as a listed alert is.
func TestARPOverflowMailedAgainAfterADay(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s, mails := sshMailSetup(t)
	t.Cleanup(s.nameJobs.Wait)
	setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "nf-test0"} })
	s.arpResult = protocol.NewARPResult()

	watchARPWindows(t, s, mismatchWindows("192.0.2.", 2, floodPerWindow, 0)...)
	first := settledMails(mails)
	if n := overflowMails(first); n != 1 {
		t.Fatalf("%d mails list the overflow alert, want 1", n)
	}
	// Within the day the overflow alert is not mailed again.
	watchARPWindows(t, s, mismatchWindows("192.0.2.", 1, 100, 2*floodPerWindow)...)
	if got := mailsSince(mails, len(first)); overflowMails(got) != 0 {
		t.Errorf("the overflow alert was mailed again within the day")
	}
	n := len(mails())
	s.state.Mu.Lock()
	for k, at := range s.emailedARPKeys {
		s.emailedARPKeys[k] = at.Add(-25 * time.Hour)
	}
	s.state.Mu.Unlock()
	watchARPWindows(t, s, mismatchWindows("192.0.2.", 1, 100, 3*floodPerWindow)...)
	if got := mailsSince(mails, n); overflowMails(got) != 1 {
		t.Errorf("%d of %d mails after a day list the overflow alert, want 1", overflowMails(got), len(got))
	}
}

// The NDP list keeps a spoof of the gateway after a flood of mismatches too.
func TestNDPFloodKeepsGatewaySpoof(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s, mails := sshMailSetup(t)
	t.Cleanup(s.nameJobs.Wait)
	setSelf(s, func(me *identity) { me.iface = &net.Interface{Name: "nf-test0"} })
	s.ndpResult = protocol.NewNDPResult()
	var ws []ndpWindow
	k := 0
	for w := 0; w < floodWindows; w++ {
		var as []models.NDPSpoofAlert
		for i := 0; i < floodPerWindow; i++ {
			k++
			as = append(as, models.NDPSpoofAlert{IP: fmt.Sprintf("2001:db8::%x", k), OldMAC: "02:aa:aa:aa:aa:aa", NewMAC: fmt.Sprintf("02:00:%02x:%02x:%02x:01", (k>>16)&0xff, (k>>8)&0xff, k&0xff), AlertType: "mac_mismatch", Severity: "critical", Count: 1})
		}
		ws = append(ws, ndpWindow{alerts: as, observed: map[string]string{}})
	}
	gw := models.NDPSpoofAlert{IP: "2001:db8::1", OldMACs: []string{"00:11:22:00:00:01"}, NewMAC: "00:11:22:00:99:01", AlertType: "spoof", Severity: "critical", Count: 1, FirstSeen: "2026-12-19 10:00:00", Timestamp: "2026-12-19 10:00:00"}
	ws = append(ws, ndpWindow{alerts: []models.NDPSpoofAlert{gw}, observed: map[string]string{}})
	done := signalledNDPWatch(t, ws...)
	floodWatch(t, s, s.backgroundNDPMonitor, done)

	var found bool
	for _, a := range s.GetNDPAlerts() {
		if a.AlertType == "spoof" {
			found = true
			if a.IP != gw.IP || a.NewMAC != gw.NewMAC || strings.Join(a.OldMACs, ",") != "00:11:22:00:00:01" {
				t.Errorf("spoof of the gateway listed as %+v, want %+v", a, gw)
			}
		}
	}
	if !found {
		t.Errorf("the spoof of the gateway is not listed after the flood")
	}
	var mailed bool
	for _, m := range settledMails(mails) {
		mailed = mailed || strings.Contains(m, "00:11:22:00:99:01")
	}
	if !mailed {
		t.Errorf("the spoof of the gateway after the flood was not mailed")
	}
}
