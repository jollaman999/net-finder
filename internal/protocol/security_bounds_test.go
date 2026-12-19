package protocol

import (
	"fmt"
	"strings"
	"testing"

	"net-finder/internal/models"
)

func mismatchARP(ip, eth, sender, now string) func() models.ARPSpoofAlert {
	return func() models.ARPSpoofAlert {
		return models.ARPSpoofAlert{IP: ip, OldMAC: eth, NewMAC: sender, AlertType: "mac_mismatch", Severity: "critical", Count: 1, FirstSeen: now, Timestamp: now}
	}
}

func spoofARP(ip, known, sender, severity, now string) func() models.ARPSpoofAlert {
	return func() models.ARPSpoofAlert {
		return models.ARPSpoofAlert{IP: ip, OldMACs: []string{known}, NewMAC: sender, AlertType: "spoof", Severity: severity, Count: 1, FirstSeen: now, Timestamp: now}
	}
}

// testSubnetOf puts 198.51.100.x in 198.51.100.0/24 and 203.0.113.x in
// 203.0.113.0/24.
func testSubnetOf(ip string) string {
	for _, p := range []string{"198.51.100.", "203.0.113."} {
		if strings.HasPrefix(ip, p) {
			return p + "0/24"
		}
	}
	return ""
}

func mismatchFlood(l *arpAlertList, prefix string, frames int, now string) {
	for i := 0; i < frames; i++ {
		ip := fmt.Sprintf("%s%d", prefix, i&0xff)
		sender := fmt.Sprintf("02:00:00:%02x:%02x:01", i>>8&0xff, i&0xff)
		l.add("mismatch:"+ip+":02:aa:aa:aa:aa:aa:"+sender, now, mismatchARP(ip, "02:aa:aa:aa:aa:aa", sender, now))
	}
}

// A host sending ARP with an Ethernet source other than the sender, a new
// sender each time, made one alert per frame. A window now lists at most
// MaxWindowAlerts of them; the frames of the rest are counted in one
// overflow alert for each subnet, and the alerts listed before the bound are
// still counted.
func TestARPWindowAlertsBounded(t *testing.T) {
	l := newARPAlertList(testSubnetOf)
	const frames = 10000
	mismatchFlood(l, "198.51.100.", frames, "t1")
	// A frame of the first alert, past the bound, is counted in it.
	l.add("mismatch:198.51.100.0:02:aa:aa:aa:aa:aa:02:00:00:00:00:01", "t2", mismatchARP("198.51.100.0", "02:aa:aa:aa:aa:aa", "02:00:00:00:00:01", "t2"))
	// New alerts of another subnet go to an overflow alert of their own.
	mismatchFlood(l, "203.0.113.", 3, "t3")

	if len(l.alerts) != MaxWindowAlerts+2 {
		t.Fatalf("%d alerts listed, want %d and two overflow alerts", len(l.alerts), MaxWindowAlerts)
	}
	total := 0
	for i, a := range l.alerts {
		total += a.Count
		if i < MaxWindowAlerts && a.NewMAC != fmt.Sprintf("02:00:00:%02x:%02x:01", i>>8&0xff, i&0xff) {
			t.Errorf("alert %d is for %s, want the alerts in the order they came", i, a.NewMAC)
		}
	}
	if total != frames+1+3 {
		t.Errorf("the alerts count %d frames, want %d", total, frames+1+3)
	}
	if a := l.alerts[0]; a.Count != 2 || a.FirstSeen != "t1" || a.Timestamp != "t2" {
		t.Errorf("first alert = %+v, want 2 frames from t1 to t2", a)
	}
	want := models.ARPSpoofAlert{IP: OverflowIP, AlertType: "mac_mismatch", Severity: "critical", Message: OverflowMessage, Count: frames - MaxWindowAlerts, FirstSeen: "t1", Timestamp: "t1", Subnet: "198.51.100.0/24"}
	if got := l.alerts[MaxWindowAlerts]; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("overflow alert = %+v, want %+v", got, want)
	}
	want = models.ARPSpoofAlert{IP: OverflowIP, AlertType: "mac_mismatch", Severity: "critical", Message: OverflowMessage, Count: 3, FirstSeen: "t3", Timestamp: "t3", Subnet: "203.0.113.0/24"}
	if got := l.alerts[MaxWindowAlerts+1]; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("overflow alert of the second subnet = %+v, want %+v", got, want)
	}
}

// A flood of one kind does not push out the alerts of another: after the
// mismatch overflow, a spoof of the gateway (critical) and of a host
// (warning) are listed with their address and MACs, each kind up to its own
// bound.
func TestARPWindowFloodKeepsOtherAlerts(t *testing.T) {
	l := newARPAlertList(testSubnetOf)
	mismatchFlood(l, "198.51.100.", 10000, "t1")
	l.add("spoof:198.51.100.1:02:00:00:00:99:01", "t2", spoofARP("198.51.100.1", "02:00:00:00:00:01", "02:00:00:00:99:01", "critical", "t2"))
	l.add("spoof:198.51.100.7:02:00:00:00:99:07", "t2", spoofARP("198.51.100.7", "02:00:00:00:00:07", "02:00:00:00:99:07", "warning", "t2"))
	n := len(l.alerts)
	if n != MaxWindowAlerts+3 {
		t.Fatalf("%d alerts listed, want %d mismatches, their overflow alert and the two spoofs", n, MaxWindowAlerts)
	}
	want := []models.ARPSpoofAlert{
		{IP: "198.51.100.1", OldMACs: []string{"02:00:00:00:00:01"}, NewMAC: "02:00:00:00:99:01", AlertType: "spoof", Severity: "critical", Count: 1, FirstSeen: "t2", Timestamp: "t2"},
		{IP: "198.51.100.7", OldMACs: []string{"02:00:00:00:00:07"}, NewMAC: "02:00:00:00:99:07", AlertType: "spoof", Severity: "warning", Count: 1, FirstSeen: "t2", Timestamp: "t2"},
	}
	if got := l.alerts[n-2:]; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("last alerts = %+v, want %+v", got, want)
	}

	// Critical spoofs have their bound too, apart from the warning ones.
	for i := 0; i < MaxWindowAlerts+5; i++ {
		mac := fmt.Sprintf("02:00:00:01:%02x:%02x", i>>8&0xff, i&0xff)
		l.add("spoof:198.51.100.1:"+mac, "t3", spoofARP("198.51.100.1", "02:00:00:00:00:01", mac, "critical", "t3"))
	}
	l.add("spoof:198.51.100.8:02:00:00:00:99:08", "t4", spoofARP("198.51.100.8", "02:00:00:00:00:08", "02:00:00:00:99:08", "warning", "t4"))
	var critical, overflow int
	for _, a := range l.alerts {
		switch {
		case a.IP == OverflowIP && a.AlertType == "spoof":
			overflow++
			if a.Severity != "critical" || a.Count != 6 || a.Subnet != "198.51.100.0/24" {
				t.Errorf("spoof overflow alert = %+v, want a critical one counting 6 frames in 198.51.100.0/24", a)
			}
		case a.AlertType == "spoof" && a.Severity == "critical":
			critical++
		}
	}
	if critical != MaxWindowAlerts || overflow != 1 {
		t.Errorf("%d critical spoofs and %d spoof overflow alerts, want %d and 1", critical, overflow, MaxWindowAlerts)
	}
	if a := l.alerts[len(l.alerts)-1]; a.IP != "198.51.100.8" {
		t.Errorf("last alert = %+v, want the warning spoof of 198.51.100.8 listed", a)
	}
}

// Below the bound the list is what it was: one alert per key, counted.
func TestARPWindowAlertsFewAsBefore(t *testing.T) {
	l := newARPAlertList(testSubnetOf)
	l.add("mismatch:192.0.2.1:02:aa:aa:aa:aa:aa:02:00:00:00:00:01", "t1", mismatchARP("192.0.2.1", "02:aa:aa:aa:aa:aa", "02:00:00:00:00:01", "t1"))
	l.add("mismatch:192.0.2.2:02:aa:aa:aa:aa:aa:02:00:00:00:00:02", "t2", mismatchARP("192.0.2.2", "02:aa:aa:aa:aa:aa", "02:00:00:00:00:02", "t2"))
	l.add("mismatch:192.0.2.1:02:aa:aa:aa:aa:aa:02:00:00:00:00:01", "t3", mismatchARP("192.0.2.1", "02:aa:aa:aa:aa:aa", "02:00:00:00:00:01", "t3"))
	want := []models.ARPSpoofAlert{
		{IP: "192.0.2.1", OldMAC: "02:aa:aa:aa:aa:aa", NewMAC: "02:00:00:00:00:01", AlertType: "mac_mismatch", Severity: "critical", Count: 2, FirstSeen: "t1", Timestamp: "t3"},
		{IP: "192.0.2.2", OldMAC: "02:aa:aa:aa:aa:aa", NewMAC: "02:00:00:00:00:02", AlertType: "mac_mismatch", Severity: "critical", Count: 1, FirstSeen: "t2", Timestamp: "t2"},
	}
	if fmt.Sprint(l.alerts) != fmt.Sprint(want) {
		t.Errorf("alerts = %+v, want %+v", l.alerts, want)
	}
}

// The NDP window is bounded the same way, with one overflow alert for each
// type and severity, and a spoof of the gateway after a flood is listed.
func TestNDPWindowAlertsBounded(t *testing.T) {
	l := newNDPAlertList()
	const frames = 10000
	for i := 0; i < frames; i++ {
		ip := fmt.Sprintf("2001:db8::%x", i)
		opt := fmt.Sprintf("02:00:00:%02x:%02x:01", i>>8&0xff, i&0xff)
		l.add("mismatch:"+ip+":02:aa:aa:aa:aa:aa:"+opt, "t1", func() models.NDPSpoofAlert {
			return models.NDPSpoofAlert{IP: ip, OldMAC: "02:aa:aa:aa:aa:aa", NewMAC: opt, AlertType: "mac_mismatch", Severity: "critical", Count: 1, FirstSeen: "t1", Timestamp: "t1"}
		})
	}
	l.add("mismatch:2001:db8::1:02:aa:aa:aa:aa:aa:02:00:00:00:01:01", "t2", nil)
	gw := models.NDPSpoofAlert{IP: "2001:db8::1", OldMACs: []string{"02:00:00:00:00:01"}, NewMAC: "02:00:00:00:99:01", AlertType: "spoof", Severity: "critical", Count: 1, FirstSeen: "t3", Timestamp: "t3"}
	l.add("spoof:2001:db8::1:02:00:00:00:99:01", "t3", func() models.NDPSpoofAlert { return gw })
	if len(l.alerts) != MaxWindowAlerts+2 {
		t.Fatalf("%d alerts listed, want %d, the overflow alert and the spoof", len(l.alerts), MaxWindowAlerts)
	}
	total := 0
	for _, a := range l.alerts {
		total += a.Count
	}
	if total != frames+2 {
		t.Errorf("the alerts count %d frames, want %d", total, frames+2)
	}
	if a := l.alerts[1]; a.IP != "2001:db8::1" || a.Count != 2 || a.Timestamp != "t2" {
		t.Errorf("second alert = %+v, want 2001:db8::1 with 2 frames, last at t2", a)
	}
	want := models.NDPSpoofAlert{IP: OverflowIP, AlertType: "mac_mismatch", Severity: "critical", Message: OverflowMessage, Count: frames - MaxWindowAlerts, FirstSeen: "t1", Timestamp: "t1"}
	if got := l.alerts[MaxWindowAlerts]; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("overflow alert = %+v, want %+v", got, want)
	}
	if got := l.alerts[MaxWindowAlerts+1]; fmt.Sprint(got) != fmt.Sprint(gw) {
		t.Errorf("last alert = %+v, want the spoof of the gateway %+v", got, gw)
	}
}

// A window observes at most MaxWindowObserved addresses: those already
// observed are still updated, new ones past the bound are dropped.
func TestObservedBounded(t *testing.T) {
	observed := map[string]string{}
	for i := 0; i < 3*MaxWindowObserved; i++ {
		observe(observed, fmt.Sprintf("2001:db8::%x", i), "02:00:00:00:00:01")
	}
	observe(observed, "2001:db8::0", "02:00:00:00:00:02")
	if len(observed) != MaxWindowObserved {
		t.Errorf("%d addresses observed, want %d", len(observed), MaxWindowObserved)
	}
	if observed["2001:db8::0"] != "02:00:00:00:00:02" {
		t.Errorf("2001:db8::0 is at %q, want the MAC it was last seen at", observed["2001:db8::0"])
	}
	if _, ok := observed[fmt.Sprintf("2001:db8::%x", MaxWindowObserved)]; ok {
		t.Errorf("an address past the bound was observed")
	}
}
