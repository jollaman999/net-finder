package alert

import (
	"strings"
	"testing"

	"net-finder/internal/models"
)

// VRRPv3 intervals can be below a second. The mail showed whole seconds only,
// so an interval of 0.1 seconds read 0s.
func TestProtocolMailShowsVRRPInterval(t *testing.T) {
	for ms, want := range map[int64]string{100: "0.1s", 1000: "1s", 1500: "1.5s", 40950: "40.95s", 255000: "255s"} {
		html := buildProtocolHTMLReport(nil, []models.VRRPEntry{{Version: 3, RouterID: 1, AdverInt: int(ms / 1000), AdverIntMs: ms}})
		if !strings.Contains(html, `">`+want+`</td>`) {
			t.Errorf("%d ms: the mail does not show %q", ms, want)
		}
	}
}
