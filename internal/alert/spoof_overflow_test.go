package alert

import (
	"strings"
	"testing"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// An overflow alert, which counts the alerts of its type past the limit of
// the list, showed a bare * as its address and empty MAC cells. Its row now
// says what it is, with its subnet; the other rows are as they were.
func TestSpoofMailsNameTheOverflowAlert(t *testing.T) {
	arp := buildSecurityHTMLReport([]models.ARPSpoofAlert{
		{IP: "192.0.2.9", OldMACs: []string{"00:11:22:00:00:09"}, OldVendors: []string{"Vendor A"}, NewMAC: "00:11:22:00:99:09", AlertType: "spoof", Severity: "critical", Count: 1},
		{IP: protocol.OverflowIP, AlertType: "mac_mismatch", Severity: "critical", Count: 9744, Subnet: "192.0.2.0/24"},
	}, nil)
	ndp := buildNDPSecurityHTMLReport([]models.NDPSpoofAlert{
		{IP: "2001:db8::9", OldMACs: []string{"00:11:22:00:00:09"}, OldVendors: []string{"Vendor A"}, NewMAC: "00:11:22:00:99:09", AlertType: "spoof", Severity: "critical", Count: 1},
		{IP: protocol.OverflowIP, AlertType: "mac_mismatch", Severity: "critical", Count: 9744},
	})
	for name, c := range map[string]struct{ html, ip, label string }{
		"arp": {arp, "192.0.2.9", overflowLabel + "<br>192.0.2.0/24"},
		"ndp": {ndp, "2001:db8::9", overflowLabel},
	} {
		if strings.Contains(c.html, ">"+protocol.OverflowIP+"</td>") {
			t.Errorf("%s: the overflow row shows a bare %s", name, protocol.OverflowIP)
		}
		if !strings.Contains(c.html, `white-space:nowrap">`+c.label+`</td>`) {
			t.Errorf("%s: the overflow row does not name itself %q", name, c.label)
		}
		if !strings.Contains(c.html, overflowNote) {
			t.Errorf("%s: the overflow row does not say what it counts", name)
		}
		if !strings.Contains(c.html, `white-space:nowrap">`+c.ip+`</td>`) || !strings.Contains(c.html, "00:11:22:00:00:09</td>") {
			t.Errorf("%s: the listed alert lost its address or known MAC", name)
		}
		if !strings.Contains(c.html, ">9744</td>") {
			t.Errorf("%s: the overflow row does not show the packets it counted", name)
		}
	}
}
