package alert

import (
	"errors"
	"testing"

	"net-finder/internal/models"
)

// sendEverything calls every sender once, each with something a rule for all
// events mails.
func sendEverything(am *AlertManager) {
	am.SendConflictAlerts([]models.ConflictEntry{{IP: "192.0.2.7", MACs: []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}, Subnet: "192.0.2.0/24"}})
	am.SendConflictResolvedAlerts([]models.ConflictResolvedEntry{{IP: "192.0.2.7", Subnet: "192.0.2.0/24"}})
	am.SendSecurityAlerts([]models.ARPSpoofAlert{{IP: "192.0.2.1", Subnet: "192.0.2.0/24"}}, nil)
	am.SendHostAlerts([]models.HostEntry{quietHost})
	am.SendDHCPAlerts([]models.DHCPServerJSON{{ServerIP: "192.0.2.1"}})
	am.SendProtocolAlerts([]models.HSRPEntry{{VirtualIP: "192.0.2.254"}}, nil)
	am.SendDiscoveryAlerts([]models.LLDPNeighbor{{SysName: "sw-a"}}, nil)
	am.SendNDPAlerts([]models.NDPSpoofAlert{{IP: "fe80::1"}})
	am.SendDHCPv6Alerts([]models.DHCPv6ServerJSON{{ServerIP: "fe80::2"}})
}

const senders = 9

// A rule switched off mails nothing, also after a restart, and mails again
// once it is switched on. A rule saved without the switch is on.
func TestSwitchedOffRuleSendsNothing(t *testing.T) {
	addr, cmds := fakeSMTP(t)
	dir := t.TempDir()
	am := openManager(t, dir)
	if err := am.AddConfig(hostRule(t, "r1", addr)); err != nil {
		t.Fatal(err)
	}
	if err := am.SetEnabled("r1", false); err != nil {
		t.Fatal(err)
	}
	sendEverything(am)
	am = openManager(t, dir)
	sendEverything(am)
	if n := dataCount(cmds); n != 0 {
		t.Fatalf("a switched off rule sent %d mails, want none", n)
	}
	if err := am.SetEnabled("r1", true); err != nil {
		t.Fatal(err)
	}
	sendEverything(am)
	if n := dataCount(cmds); n != senders {
		t.Fatalf("mails after switching it on = %d, want %d", n, senders)
	}
}

func TestRuleWithoutSwitchIsOn(t *testing.T) {
	addr, cmds := fakeSMTP(t)
	am := newTestManager(t, hostRule(t, "r1", addr))
	if got := am.GetConfigs()[0]; got.Enabled != nil || !got.On() {
		t.Fatalf("Enabled = %v, On = %v, want left out and on", got.Enabled, got.On())
	}
	sendEverything(am)
	if n := dataCount(cmds); n != senders {
		t.Fatalf("mails = %d, want %d", n, senders)
	}
}

// Switching keeps the stored password, and saving the form, which does not
// send the switch, keeps the switch.
func TestSwitchAndFormKeepEachOther(t *testing.T) {
	dir := t.TempDir()
	am := openManager(t, dir)
	if err := am.AddConfig(savedRule); err != nil {
		t.Fatal(err)
	}
	if err := am.SetEnabled("r1", false); err != nil {
		t.Fatal(err)
	}
	form := savedRule
	form.SmtpPass, form.SmtpTo = "", "new@example.com"
	if err := am.UpdateConfig(form); err != nil {
		t.Fatal(err)
	}
	got := openManager(t, dir).GetConfigs()[0]
	if got.On() || got.SmtpPass != savedRule.SmtpPass || got.SmtpTo != "new@example.com" {
		t.Fatalf("after switching off and saving the form: on=%v, password kept=%v, to=%s", got.On(), got.SmtpPass == savedRule.SmtpPass, got.SmtpTo)
	}
}

// A rule whose password no longer opens can still be switched, and goes on
// asking for the password.
func TestSwitchKeepsALostPasswordLost(t *testing.T) {
	am := newTestManager(t, savedRule)
	am.lostPass["r1"] = true
	am.configs[0].SmtpPass = ""
	sealed := rawRow(t, am, "r1").SmtpPass
	if err := am.SetEnabled("r1", false); err != nil {
		t.Fatal(err)
	}
	if !am.lostPass["r1"] || rawRow(t, am, "r1").SmtpPass != sealed {
		t.Fatal("switching the rule touched its password")
	}
}

func TestSwitchUnknownRule(t *testing.T) {
	am := newTestManager(t)
	if err := am.SetEnabled("nope", false); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("err = %v, want ErrRuleNotFound", err)
	}
}
