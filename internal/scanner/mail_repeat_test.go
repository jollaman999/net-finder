package scanner

import (
	"testing"
	"time"

	"net-finder/internal/models"
)

func TestMailDueOncePerWindow(t *testing.T) {
	m := make(map[string]time.Time)
	t0 := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	if !mailDue(m, "192.0.2.50:aa", t0) {
		t.Fatal("first alert not mailed")
	}
	// The IP flips back and forth: flagged, resolved, flagged again.
	for _, d := range []time.Duration{30 * time.Second, time.Hour, 23 * time.Hour} {
		if mailDue(m, "192.0.2.50:aa", t0.Add(d)) {
			t.Fatalf("mailed again after %v", d)
		}
	}
	if !mailDue(m, "192.0.2.50:bb", t0.Add(time.Minute)) {
		t.Fatal("a different new MAC was not mailed")
	}
	if !mailDue(m, "192.0.2.50:aa", t0.Add(24*time.Hour)) {
		t.Fatal("not mailed again after the window")
	}
	pruneMailed(m, t0.Add(49*time.Hour))
	if len(m) != 0 {
		t.Fatalf("prune left %v", m)
	}
}

func TestResolvedMailKeyIgnoresMACOrderAndCase(t *testing.T) {
	a := models.ConflictResolvedEntry{IP: "192.0.2.50", PrevMACs: []string{"AA:00:00:00:00:01", "aa:00:00:00:00:02"}, CurrentMAC: "aa:00:00:00:00:02"}
	b := models.ConflictResolvedEntry{IP: "192.0.2.50", PrevMACs: []string{"aa:00:00:00:00:02", "aa:00:00:00:00:01"}, CurrentMAC: "AA:00:00:00:00:02"}
	if resolvedMailKey(a) != resolvedMailKey(b) {
		t.Fatalf("%q != %q", resolvedMailKey(a), resolvedMailKey(b))
	}
}
