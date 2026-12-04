package scanner

import (
	"encoding/json"
	"fmt"
	"testing"

	"net-finder/internal/models"
)

// The API encodes what GetHosts returns after the lock is released while the
// scanner rewrites hostnames and re-sorts the list in place. Run with -race.
func TestGetHostsIsACopy(t *testing.T) {
	s := NewScanner(nil, nil, nil, nil, nil, nil, nil, models.IPModeIPv4, nil)
	for i := 1; i <= 50; i++ {
		s.state.Hosts = append(s.state.Hosts, models.HostEntry{IP: fmt.Sprintf("192.0.2.%d", i), IPVersion: 4})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			_, _ = json.Marshal(s.GetHosts())
		}
	}()
	for i := 0; i < 200; i++ {
		s.state.Mu.Lock()
		for j := range s.state.Hosts {
			s.state.Hosts[j].Hostname = fmt.Sprintf("h%d", i)
		}
		s.state.Mu.Unlock()
	}
	<-done

	got := s.GetHosts()
	got[0].Hostname = "changed"
	if s.GetHosts()[0].Hostname == "changed" {
		t.Fatal("GetHosts returned the scanner's own slice")
	}
}
