package alert

import (
	"net"
	"strconv"
	"strings"
	"testing"

	"net-finder/internal/models"
)

func mailsSent(cmds []string) int {
	n := 0
	for _, c := range cmds {
		if strings.HasPrefix(strings.ToUpper(c), "MAIL") {
			n++
		}
	}
	return n
}

// A rule with IP conflicts chosen for IPv4 and nothing for IPv6 was saved
// with an empty IPv6 list, which stands for all, and mailed NDP, DHCPv6,
// HSRP/VRRP and LLDP/CDP alerts. Nothing chosen is now saved as AlertNone.
func TestNothingChosenForIPv6SendsNoIPv6Alert(t *testing.T) {
	addr, cmds := fakeSMTP(t)
	host, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	rule := models.AlertConfig{ID: "r1", Type: "email", SmtpFrom: "nf@example.com", SmtpTo: "ops@example.com", SmtpHost: host, SmtpPort: p,
		EventsV4: []string{"conflicts"}, EventsV6: []string{models.AlertNone}}
	if err := CheckRule(rule); err != nil {
		t.Fatalf("CheckRule: %v", err)
	}
	am := newTestManager(t, rule)

	am.SendNDPAlerts([]models.NDPSpoofAlert{{IP: "fe80::1", NewMAC: "02:00:00:00:00:01", Severity: "critical"}})
	am.SendDHCPv6Alerts([]models.DHCPv6ServerJSON{{ServerIP: "fe80::2"}})
	am.SendProtocolAlerts([]models.HSRPEntry{{VirtualIP: "host-a"}}, nil)
	am.SendDiscoveryAlerts([]models.LLDPNeighbor{{SysName: "sw-a"}}, nil)
	if n := mailsSent(cmds()); n != 0 {
		t.Fatalf("%d mails sent for events not chosen, want none (%v)", n, cmds())
	}
	v4 := net.IPv4(192, 0, 2, 7).String()
	am.SendConflictAlerts([]models.ConflictEntry{{IP: v4, MACs: []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}, Subnet: "192.0.2.0/24", Kind: "conflict"}})
	if n := mailsSent(cmds()); n != 1 {
		t.Fatalf("%d mails sent for the IPv4 conflict, want 1 (%v)", n, cmds())
	}
}

// A rule that leaves nothing to send is refused; one family off is fine, and
// the empty lists of the rules saved before still stand for all.
func TestCheckRuleRefusesARuleThatSendsNothing(t *testing.T) {
	base := models.AlertConfig{SmtpFrom: "nf@example.com", SmtpTo: "ops@example.com", SmtpHost: "mail.example.com"}
	none := []string{models.AlertNone}
	for name, c := range map[string]struct {
		ev4, ev6, sn4, sn6 []string
		ok                 bool
	}{
		"all, as saved before":      {ok: true},
		"IPv6 events none":          {ev6: none, ok: true},
		"both events none":          {ev4: none, ev6: none},
		"IPv4 subnets, IPv6 events": {sn4: none, ev6: none},
		"IPv4 subnets none only":    {sn4: none, ok: true},
	} {
		r := base
		r.EventsV4, r.EventsV6, r.SubnetsV4, r.SubnetsV6 = c.ev4, c.ev6, c.sn4, c.sn6
		if err := CheckRule(r); (err == nil) != c.ok {
			t.Errorf("%s: CheckRule = %v, want ok %v", name, err, c.ok)
		}
	}
	if !hasEventV6(base, "ndp_spoofing") || !matchesSubnetStr(base, "fd00::/64") {
		t.Error("an empty list no longer stands for all")
	}
}
