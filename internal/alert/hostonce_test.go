package alert

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"net-finder/internal/models"
)

// dataCount is how many messages the fake server took.
func dataCount(cmds func() []string) int {
	n := 0
	for _, c := range cmds() {
		if c == "DATA" {
			n++
		}
	}
	return n
}

// hostRule is a rule that mails every event to the fake server at addr.
func hostRule(t *testing.T, id, addr string) models.AlertConfig {
	t.Helper()
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(p)
	return models.AlertConfig{ID: id, Type: "email", SmtpHost: host, SmtpPort: port, SmtpFrom: "nf@example.com", SmtpTo: "ops@example.com"}
}

var quietHost = models.HostEntry{IP: "192.0.2.41", MAC: "00:11:22:33:44:41", Subnet: "192.0.2.0/24", IPVersion: 4}

// A device that goes quiet and comes back is mailed as a new host once a
// day, not each time it comes back, and a restart does not reset that.
func TestNewHostMailedOncePerDay(t *testing.T) {
	addr, cmds := fakeSMTP(t)
	dir := t.TempDir()
	am := openManager(t, dir)
	if err := am.AddConfig(hostRule(t, "r1", addr)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		am.SendHostAlerts([]models.HostEntry{quietHost})
	}
	if n := dataCount(cmds); n != 1 {
		t.Fatalf("mails after the host came back 3 times = %d, want 1", n)
	}

	am2 := openManager(t, dir)
	am2.SendHostAlerts([]models.HostEntry{quietHost})
	if n := dataCount(cmds); n != 1 {
		t.Fatalf("mails after a restart within the day = %d, want 1", n)
	}
}

func hostMailRows(t *testing.T, am *AlertManager) []hostMail {
	t.Helper()
	var rows []hostMail
	if err := am.store.DB.Order("ip").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

// After a day the same host is mailed again, also by a manager started
// since, and the records older than a day are removed.
func TestNewHostMailedAgainAfterADay(t *testing.T) {
	addr, cmds := fakeSMTP(t)
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 14, 9, 0, 0, 500_000_000, time.UTC)
	am := openManager(t, dir)
	am.now = func() time.Time { return t0 }
	if err := am.AddConfig(hostRule(t, "r1", addr)); err != nil {
		t.Fatal(err)
	}
	other := models.HostEntry{IP: "192.0.2.42", MAC: "00:11:22:33:44:42", Subnet: "192.0.2.0/24", IPVersion: 4}
	am.SendHostAlerts([]models.HostEntry{quietHost, other})
	if n := dataCount(cmds); n != 1 {
		t.Fatalf("first mails = %d, want 1", n)
	}

	am.now = func() time.Time { return t0.Add(hostMailEvery - 100*time.Millisecond) }
	am.SendHostAlerts([]models.HostEntry{quietHost})
	if n := dataCount(cmds); n != 1 {
		t.Fatalf("mails 0.1s before a day = %d, want 1", n)
	}

	am2 := openManager(t, dir)
	am2.now = func() time.Time { return t0.Add(hostMailEvery + time.Second) }
	am2.SendHostAlerts([]models.HostEntry{quietHost})
	if n := dataCount(cmds); n != 2 {
		t.Fatalf("mails after a day = %d, want 2", n)
	}
	rows := hostMailRows(t, am2)
	if len(rows) != 1 || rows[0].IP != quietHost.IP || !rows[0].SentAt.Equal(t0.Add(hostMailEvery+time.Second)) {
		t.Fatalf("records after a day = %+v, want only %s at the new time", rows, quietHost.IP)
	}
}

// A mail that could not be sent leaves no record, so the host is mailed
// the next time it is new.
func TestNewHostMailNotRecordedWhenSendFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	am := openManager(t, t.TempDir())
	if err := am.AddConfig(hostRule(t, "r1", closed)); err != nil {
		t.Fatal(err)
	}
	am.SendHostAlerts([]models.HostEntry{quietHost})
	if rows := hostMailRows(t, am); len(rows) != 0 {
		t.Fatalf("records after a failed send = %+v, want none", rows)
	}
}

// Each rule mails a host once a day on its own, and the same IP with
// another MAC is another host. A MAC is the same in any case.
func TestNewHostMailKeyedByRuleIPAndMAC(t *testing.T) {
	addr, cmds := fakeSMTP(t)
	am := openManager(t, t.TempDir())
	for _, id := range []string{"r1", "r2"} {
		if err := am.AddConfig(hostRule(t, id, addr)); err != nil {
			t.Fatal(err)
		}
	}
	am.SendHostAlerts([]models.HostEntry{quietHost})
	if n := dataCount(cmds); n != 2 {
		t.Fatalf("mails for two rules = %d, want 2", n)
	}
	upper := quietHost
	upper.MAC = strings.ToUpper(quietHost.MAC)
	am.SendHostAlerts([]models.HostEntry{upper})
	if n := dataCount(cmds); n != 2 {
		t.Fatalf("mails after the MAC came back in upper case = %d, want 2", n)
	}
	moved := quietHost
	moved.MAC = "00:11:22:33:44:99"
	am.SendHostAlerts([]models.HostEntry{moved})
	if n := dataCount(cmds); n != 4 {
		t.Fatalf("mails after another MAC took the IP = %d, want 4", n)
	}
}

// Sends at once, as the scanner starts them, mail a host once.
func TestNewHostMailOnceWhenSentAtOnce(t *testing.T) {
	addr, cmds := fakeSMTP(t)
	am := openManager(t, t.TempDir())
	if err := am.AddConfig(hostRule(t, "r1", addr)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			am.SendHostAlerts([]models.HostEntry{quietHost})
		}()
	}
	wg.Wait()
	if n := dataCount(cmds); n != 1 {
		t.Fatalf("mails from 8 sends at once = %d, want 1", n)
	}
}
