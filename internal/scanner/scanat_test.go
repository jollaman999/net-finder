package scanner

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// A re-check records the answers of the listed addresses only: forged ARP
// from others does not pile up.
func TestReverifyRecordsListedAddressesOnly(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	t.Cleanup(s.nameJobs.Wait)
	s.state.Hosts = []models.HostEntry{{IP: "192.0.2.10", MAC: "00:11:22:00:01:09", IPVersion: 4}}
	s.state.Conflicts = []models.ConflictEntry{{IP: "192.0.2.11", MACs: []string{"00:11:22:00:00:02", "00:11:22:00:00:03"}}}
	oldProbe, oldL3 := probeIPsFn, l3ProbeIPsFn
	t.Cleanup(func() { probeIPsFn, l3ProbeIPsFn = oldProbe, oldL3 })
	l3ProbeIPsFn = func(context.Context, []net.IP, time.Duration) map[string]bool { return nil }
	probeIPsFn = func(context.Context, *net.Interface, net.IP, net.HardwareAddr, []*net.IPNet, []net.IP, time.Duration) (*protocol.ARPResult, error) {
		r := protocol.NewARPResult()
		for i := range 250 {
			r.Entries[fmt.Sprintf("192.0.2.%d", i+1)] = []net.HardwareAddr{{0, 0x11, 0x22, 0, 1, byte(i)}}
		}
		return r, nil
	}
	s.reverifyIPv4(context.Background(), s.dataGen, s.me())
	if len(s.ssh.scanAt) != 2 || s.ssh.scanAt["192.0.2.10"] == nil || s.ssh.scanAt["192.0.2.11"] == nil {
		t.Errorf("answers recorded for %d addresses, want the host and the conflict", len(s.ssh.scanAt))
	}
}
