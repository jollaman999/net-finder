package collect

import (
	"net/netip"
	"testing"
	"time"

	"net-finder/internal/models"
)

// A target that names addresses without end does not grow the count of its
// hosts without end, and the ones counted stay fresh.
func TestCountRecentIsBounded(t *testing.T) {
	recent := map[string]time.Time{}
	now := time.Now()
	obs := make([]models.SSHObservation, 0, maxRecent+1000)
	ip := netip.MustParseAddr("2001:db8::1")
	for range cap(obs) {
		obs = append(obs, models.SSHObservation{IP: ip.String()})
		ip = ip.Next()
	}
	if n := countRecent(recent, obs, now, time.Minute); n != maxRecent {
		t.Fatalf("%d addresses kept, want %d", n, maxRecent)
	}
	if n := countRecent(recent, obs[:10], now.Add(2*time.Minute), time.Minute); n != 10 {
		t.Fatalf("%d addresses left, want the 10 seen again", n)
	}
}
