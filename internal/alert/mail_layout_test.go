package alert

import (
	"strings"
	"testing"

	"net-finder/internal/models"
)

// A table wider than the 800px card was cut off on the right with no way to
// see the rest: the card clipped what overflowed it. Every table now sits in
// a box that scrolls sideways, and the card no longer clips, so a mail client
// that drops the scrolling still shows the whole table.
func TestMailTablesScrollInsteadOfClipping(t *testing.T) {
	mails := map[string]string{
		"conflict":  buildHTMLReport("net-a", []models.ConflictEntry{{IP: "host-a", MACs: []string{"mac-1", "mac-2"}, Vendors: []string{"v1", "v2"}}}),
		"ndp":       buildNDPSecurityHTMLReport([]models.NDPSpoofAlert{{IP: "host-a", OldMACs: []string{"mac-1"}, OldVendors: []string{"v1"}, NewMAC: "mac-2", Severity: "critical"}}),
		"dhcpv6":    buildDHCPv6HTMLReport([]models.DHCPv6ServerJSON{{ServerIP: "host-a"}}),
		"security":  buildSecurityHTMLReport([]models.ARPSpoofAlert{{IP: "host-a", OldMACs: []string{"mac-1"}, NewMAC: "mac-2", Severity: "critical"}}, []models.DNSSpoofAlert{{Domain: "name-a", Severity: "high"}}),
		"host":      buildHostHTMLReport("net-a", []models.HostEntry{{IP: "host-a"}}),
		"dhcp":      buildDHCPHTMLReport([]models.DHCPServerJSON{{ServerIP: "host-a"}}),
		"protocol":  buildProtocolHTMLReport([]models.HSRPEntry{{VirtualIP: "host-a"}}, []models.VRRPEntry{{SourceIP: "host-b"}}),
		"discovery": buildDiscoveryHTMLReport([]models.LLDPNeighbor{{SysName: "sw-a"}}, []models.CDPNeighbor{{DeviceID: "sw-b"}}),
		"resolved":  buildConflictResolvedHTMLReport("net-a", []models.ConflictResolvedEntry{{IP: "host-a", PrevMACs: []string{"mac-1"}, CurrentMAC: "mac-1"}}),
	}
	const wrap = `<div style="overflow-x:auto"><table `
	for name, html := range mails {
		if strings.Contains(html, "overflow:hidden") {
			t.Errorf("%s: the mail clips what overflows it", name)
		}
		tables := strings.Count(html, "<table ")
		if tables == 0 {
			t.Errorf("%s: no table in the mail", name)
		}
		if got := strings.Count(html, wrap); got != tables {
			t.Errorf("%s: %d of %d tables scroll sideways", name, got, tables)
		}
		if got := strings.Count(html, "</table></div>"); got != tables {
			t.Errorf("%s: %d of %d scrolling boxes are closed after the table", name, got, tables)
		}
	}
}
