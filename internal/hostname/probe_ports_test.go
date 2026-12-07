package hostname

import (
	"slices"
	"testing"
)

// A device that answers every SYN shows every port open; only the well-known
// ones are probed then, not 65535 ports at some 3.5 s each.
func TestProbeablePortsBounded(t *testing.T) {
	few := []int{22, 80, 31337}
	if got := probeablePorts(few); !slices.Equal(got, few) {
		t.Errorf("few ports = %v, want all of %v", got, few)
	}
	var all []int
	for p := 1; p <= 65535; p++ {
		all = append(all, p)
	}
	got := probeablePorts(all)
	if len(got) != len(topPorts) || !slices.Contains(got, 443) || slices.Contains(got, 31337) {
		t.Errorf("all ports: %d probed, want the %d well-known ones", len(got), len(topPorts))
	}
}
