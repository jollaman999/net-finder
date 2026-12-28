package scanner

import (
	"fmt"
	"testing"
	"time"

	"net-finder/internal/models"
)

// openSSHConflicts lists n conflicts one SSH target opened, 750 at most.
func openSSHConflicts(s *Scanner, n int) {
	var all []models.SSHObservation
	nets := []string{"192.0.2.%d", "198.51.100.%d", "203.0.113.%d"}
	for i := range n {
		ip := fmt.Sprintf(nets[i/250], i%250+1)
		all = append(all, obs(ip, fmt.Sprintf("00:11:22:00:%02x:%02x", i>>8, i&255), ""), obs(ip, fmt.Sprintf("00:aa:bb:00:%02x:%02x", i>>8, i&255), ""))
	}
	s.ObserveSSH("t", all)
}

// Conflicts that end together all leave the list, and the others stay.
func TestSSHConflictsEndTogether(t *testing.T) {
	s, clk := sshScanner(t, nil, nil)
	openSSHConflicts(s, 500)
	if n := len(s.GetConflicts()); n != 500 {
		t.Fatalf("%d conflicts open, want 500", n)
	}
	clk.add(sshAge - time.Second)
	keep := []models.SSHObservation{obs("192.0.2.7", "00:11:22:00:00:06", ""), obs("192.0.2.7", "00:aa:bb:00:00:06", "")}
	s.ObserveSSH("t", keep)
	clk.add(2 * time.Second)
	s.ageSSH()
	if c := s.GetConflicts(); len(c) != 1 || c[0].IP != "192.0.2.7" {
		t.Errorf("%d conflicts left, want the one still seen", len(c))
	}
}

func BenchmarkObserveSSHWithConflicts(b *testing.B) {
	s, clk := sshScanner(b, nil, nil)
	openSSHConflicts(s, 750)
	clk.add(2 * time.Second)
	for b.Loop() {
		s.ObserveSSH("t", []models.SSHObservation{obs("192.0.2.254", "00:11:22:09:09:09", "")})
	}
}
