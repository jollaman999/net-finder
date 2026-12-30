package alert

import (
	"bufio"
	"encoding/base64"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"regexp"
	"strings"
	"sync"
	"testing"

	"net-finder/internal/models"
)

// maxMailLine is the longest line of a mail without its CRLF (RFC 5322
// 2.1.1). Servers cut or refuse a mail with a longer one.
const maxMailLine = 998

// rawSMTP is a mail server on 127.0.0.1 that keeps each message as the bytes
// it came in, the dots SMTP adds taken off.
func rawSMTP(t *testing.T) (addr string, msgs func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				io.WriteString(c, "220 fake ESMTP\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch strings.ToUpper(strings.Fields(line + " x")[0]) {
					case "DATA":
						io.WriteString(c, "354 go\r\n")
						var b strings.Builder
						for {
							line, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if line == ".\r\n" {
								break
							}
							b.WriteString(strings.TrimPrefix(line, "."))
						}
						mu.Lock()
						got = append(got, b.String())
						mu.Unlock()
						io.WriteString(c, "250 queued\r\n")
					case "QUIT":
						io.WriteString(c, "221 bye\r\n")
						return
					default:
						io.WriteString(c, "250 ok\r\n")
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// checkMailLines fails for a line of raw that is too long or does not end
// in CRLF.
func checkMailLines(t *testing.T, raw string) {
	t.Helper()
	for i, line := range strings.SplitAfter(raw, "\n") {
		if line == "" {
			continue
		}
		text, ok := strings.CutSuffix(line, "\r\n")
		if !ok || strings.Contains(text, "\r") {
			t.Errorf("line %d does not end in CRLF: %.80q", i+1, line)
		}
		if len(text) > maxMailLine {
			t.Errorf("line %d has %d bytes, more than %d: %.80q", i+1, len(text), maxMailLine, text)
		}
	}
}

// readMail parses raw as a mail program does and returns the subject and
// the HTML in it.
func readMail(t *testing.T, raw string) (subject, html string) {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("not a mail: %v: %.200q", err, raw)
	}
	kind, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || kind != "text/html" || !strings.EqualFold(params["charset"], "utf-8") {
		t.Fatalf("Content-Type %q: %v", m.Header.Get("Content-Type"), err)
	}
	if v := m.Header.Get("MIME-Version"); v != "1.0" {
		t.Fatalf("MIME-Version %q", v)
	}
	subject, err = new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	body := m.Body
	switch enc := strings.ToLower(m.Header.Get("Content-Transfer-Encoding")); enc {
	case "base64":
		body = base64.NewDecoder(base64.StdEncoding, body)
	case "quoted-printable":
		body = quotedprintable.NewReader(body)
	case "", "7bit", "8bit":
	default:
		t.Fatalf("Content-Transfer-Encoding %q", enc)
	}
	b, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("body does not decode: %v", err)
	}
	return subject, string(b)
}

// The HTML arrives byte for byte, whatever its lines look like, on lines
// every mail server takes.
func TestMailBodyLinesAndBytes(t *testing.T) {
	for name, html := range map[string]string{
		"empty":          "",
		"one byte":       "x",
		"one line":       "<p>" + strings.Repeat("0123456789", 5000) + "</p>",
		"one encoded":    strings.Repeat("a", 57),
		"one and a bit":  strings.Repeat("a", 58),
		"not ASCII":      "<p>" + strings.Repeat("장비 é ", 400) + "</p>",
		"leading dots":   ".\r\n..\r\n.a\r\n",
		"bare LF and CR": "a\nb\rc\r\nd\n\n",
		"looks encoded":  "=3D =\r\n=20 \t \r\n",
	} {
		t.Run(name, func(t *testing.T) {
			addr, msgs := rawSMTP(t)
			if err := sendEmailHTML(hostRule(t, "r1", addr), "[Net Finder] Test (1)", html); err != nil {
				t.Fatal(err)
			}
			got := msgs()
			if len(got) != 1 {
				t.Fatalf("%d mails, want 1", len(got))
			}
			checkMailLines(t, got[0])
			subject, body := readMail(t, got[0])
			if subject != "[Net Finder] Test (1)" {
				t.Errorf("subject %q", subject)
			}
			if body != html {
				t.Errorf("body of %d bytes differs from the %d bytes sent: %.80q", len(body), len(html), body)
			}
		})
	}
}

// Every mail there is, those of a rule's test and those of real events,
// goes out on lines a mail server takes and reads back as the report made
// for it.
func TestEveryMailKeepsLineLimit(t *testing.T) {
	conflicts := []models.ConflictEntry{{IP: "2001:db8::50", MACs: []string{"00:11:22:33:44:50", "00:11:22:33:44:51"}, Vendors: []string{"Vendor A", "장비 회사"}, Subnet: "2001:db8:ffff:ffff:ffff:ffff:ffff:fff0/124"}}
	resolved := []models.ConflictResolvedEntry{{IP: "192.0.2.50", PrevMACs: []string{"00:11:22:33:44:50", "00:11:22:33:44:51"}, CurrentMAC: "00:11:22:33:44:50", Subnet: "192.0.2.0/24"}}
	arp := []models.ARPSpoofAlert{{IP: "192.0.2.1", OldMACs: []string{"00:11:22:33:44:50"}, NewMAC: "00:11:22:33:44:51", Severity: "critical", Subnet: "192.0.2.0/24"}}
	dns := []models.DNSSpoofAlert{{Domain: "example.com", Server1: "192.0.2.1", Server2: "192.0.2.2", Severity: "critical"}}
	hosts := []models.HostEntry{quietHost}
	dhcp := []models.DHCPServerJSON{{ServerIP: "192.0.2.1", ServerMAC: "00:11:22:33:44:50"}}
	hsrp := []models.HSRPEntry{{SourceIP: "192.0.2.2", VirtualIP: "192.0.2.1"}}
	vrrp := []models.VRRPEntry{{SourceIP: "192.0.2.3"}}
	lldp := []models.LLDPNeighbor{{SysName: "switch.example"}}
	cdp := []models.CDPNeighbor{{DeviceID: "router.example"}}
	ndp := []models.NDPSpoofAlert{{IP: "2001:db8::1", NewMAC: "00:11:22:33:44:51", Severity: "critical"}}
	dhcpv6 := []models.DHCPv6ServerJSON{{ServerIP: "2001:db8::1", ServerMAC: "00:11:22:33:44:50"}}

	clock := regexp.MustCompile(`\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}`)
	for _, tc := range []struct {
		name    string
		send    func(am *AlertManager)
		subject string
		html    string
	}{
		{"conflict", func(am *AlertManager) { am.SendConflictAlerts(conflicts) },
			"[Net Finder] IP Conflict - 2001:db8:ffff:ffff:ffff:ffff:ffff:fff0/124 (1)", buildHTMLReport(conflicts[0].Subnet, conflicts)},
		{"conflict resolved", func(am *AlertManager) { am.SendConflictResolvedAlerts(resolved) },
			"[Net Finder] IP Conflict Resolved - 192.0.2.0/24 (1)", buildConflictResolvedHTMLReport("192.0.2.0/24", resolved)},
		{"security", func(am *AlertManager) { am.SendSecurityAlerts(arp, dns) },
			"[Net Finder] Security Alert - ARP Spoofing (1), DNS Spoofing (1)", buildSecurityHTMLReport(arp, dns)},
		{"host", func(am *AlertManager) { am.SendHostAlerts(hosts) },
			"[Net Finder] Host Discovery - 192.0.2.0/24 (1 hosts)", buildHostHTMLReport("192.0.2.0/24", hosts)},
		{"dhcp", func(am *AlertManager) { am.SendDHCPAlerts(dhcp) },
			"[Net Finder] DHCP Servers Detected (1)", buildDHCPHTMLReport(dhcp)},
		{"hsrp and vrrp", func(am *AlertManager) { am.SendProtocolAlerts(hsrp, vrrp) },
			"[Net Finder] HSRP(1) / VRRP(1) Detected", buildProtocolHTMLReport(hsrp, vrrp)},
		{"lldp and cdp", func(am *AlertManager) { am.SendDiscoveryAlerts(lldp, cdp) },
			"[Net Finder] LLDP(1) / CDP(1) Neighbors Detected", buildDiscoveryHTMLReport(lldp, cdp)},
		{"ndp", func(am *AlertManager) { am.SendNDPAlerts(ndp) },
			"[Net Finder] NDP Spoofing Alert (1)", buildNDPSecurityHTMLReport(ndp)},
		{"dhcpv6", func(am *AlertManager) { am.SendDHCPv6Alerts(dhcpv6) },
			"[Net Finder] DHCPv6 Servers Detected (1)", buildDHCPv6HTMLReport(dhcpv6)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, msgs := rawSMTP(t)
			am := openManager(t, t.TempDir())
			if err := am.AddConfig(hostRule(t, "r1", addr)); err != nil {
				t.Fatal(err)
			}
			tc.send(am)
			got := msgs()
			if len(got) != 1 {
				t.Fatalf("%d mails, want 1", len(got))
			}
			checkMailLines(t, got[0])
			subject, html := readMail(t, got[0])
			if subject != tc.subject {
				t.Errorf("subject %q, want %q", subject, tc.subject)
			}
			if clock.ReplaceAllString(html, "TIME") != clock.ReplaceAllString(tc.html, "TIME") {
				t.Errorf("body differs from the report:\n got %q\nwant %q", html, tc.html)
			}
		})
	}

	t.Run("test alert", func(t *testing.T) {
		addr, msgs := rawSMTP(t)
		rule := hostRule(t, "r1", addr)
		if err := openManager(t, t.TempDir()).TestAlert(rule); err != nil {
			t.Fatal(err)
		}
		rule.EventsV4, rule.EventsV6 = []string{models.AlertNone}, []string{models.AlertNone}
		if err := openManager(t, t.TempDir()).TestAlert(rule); err != nil {
			t.Fatal(err)
		}
		got := msgs()
		if len(got) != 10 {
			t.Fatalf("%d mails, want one for each of the 9 events and the default one", len(got))
		}
		for _, m := range got {
			checkMailLines(t, m)
			subject, html := readMail(t, m)
			if !strings.HasPrefix(subject, "[Net Finder] ") || !strings.HasPrefix(html, "<!DOCTYPE html>") || !strings.HasSuffix(html, "</html>") {
				t.Errorf("mail %q is not a whole report: %.80q", subject, html)
			}
		}
	})
}

// An address with a line break in it, which would add a header or a
// recipient, is refused before any of the mail is sent.
func TestMailAddressLineBreakRefused(t *testing.T) {
	for _, tc := range []struct{ from, to string }{
		{"nf@example.com\r\nBcc: x@example.com", "ops@example.com"},
		{"nf@example.com\nBcc: x@example.com", "ops@example.com"},
		{"nf@example.com", "ops@example.com\r\nBcc: x@example.com"},
		{"nf@example.com", "ops@example.com\rBcc: x@example.com"},
	} {
		addr, msgs := rawSMTP(t)
		cfg := hostRule(t, "r1", addr)
		cfg.SmtpFrom, cfg.SmtpTo = tc.from, tc.to
		if err := sendEmailHTML(cfg, "s", "b"); err == nil {
			t.Errorf("from %q to %q: sent", tc.from, tc.to)
		}
		if got := msgs(); len(got) != 0 {
			t.Errorf("from %q to %q: %d mails reached the server", tc.from, tc.to, len(got))
		}
	}
}
