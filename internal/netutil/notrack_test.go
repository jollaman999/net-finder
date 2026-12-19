package netutil

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// writeProc writes a fake /proc value and returns its path; a negative value
// leaves the file out.
func writeProc(t *testing.T, dir, name string, v int) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if v >= 0 {
		if err := os.WriteFile(p, []byte(strconv.Itoa(v)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func TestConntrackSafeRate(t *testing.T) {
	for _, tc := range []struct {
		name         string
		max, synSent int
		want         int
	}{
		{"kernel defaults", 262144, 120, 546},
		{"shorter SYN_SENT timeout", 262144, 30, 2184},
		{"small table holds at the floor", 1000, 120, minSafeSYNRate},
		{"no timeout file means 120s", 65536, -1, 136},
		{"no conntrack table", -1, 120, 0},
		{"zero table", 0, 120, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			got, _ := conntrackSafeRate(writeProc(t, dir, "max", tc.max), writeProc(t, dir, "syn_sent", tc.synSent))
			if got != tc.want {
				t.Errorf("max %d, SYN_SENT %d: rate %d, want %d", tc.max, tc.synSent, got, tc.want)
			}
		})
	}
}

func withProbeRateLimit(t *testing.T, max, synSent int) {
	t.Helper()
	dir := t.TempDir()
	maxFile, synFile := writeProc(t, dir, "max", max), writeProc(t, dir, "syn_sent", synSent)
	old := probeRateLimit
	probeRateLimit = func() (int, string) { return conntrackSafeRate(maxFile, synFile) }
	t.Cleanup(func() { probeRateLimit = old })
}

func TestCapProbeRate(t *testing.T) {
	for _, tc := range []struct {
		name         string
		max, synSent int
		rate, want   int
	}{
		{"highest setting is lowered", 262144, 120, 10000, 546},
		{"default setting is kept", 262144, 120, 300, 300},
		{"setting at the limit is kept", 262144, 120, 546, 546},
		{"one above the limit is lowered", 262144, 120, 547, 546},
		{"small table", 65536, 120, 300, 136},
		{"no conntrack keeps the setting", -1, 120, 10000, 10000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withProbeRateLimit(t, tc.max, tc.synSent)
			if got := capProbeRate(tc.rate); got != tc.want {
				t.Errorf("max %d, SYN_SENT %d, rate %d: got %d, want %d", tc.max, tc.synSent, tc.rate, got, tc.want)
			}
		})
	}
}

// The limiter SetProbeRate builds lets through the lowered rate, not the
// setting.
func TestSetProbeRateLimiterUsesConntrackCap(t *testing.T) {
	withProbeRateLimit(t, 24000, 120) // 50 a second
	SetProbeRate(10000)
	t.Cleanup(func() { SetProbeRate(0) })

	n := 0
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		ProbeAcquire()
		n++
	}
	if n > 200 {
		t.Fatalf("%d probes in a second went through, want about 50", n)
	}
	if n < 10 {
		t.Fatalf("only %d probes in a second went through, want about 50", n)
	}
}
