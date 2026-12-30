package scanner

import (
	"fmt"
	"slices"
	"testing"

	"net-finder/internal/protocol"
)

// Naming the same servers over and over does not change the order.
func TestDNSToCompareCountsEachOnce(t *testing.T) {
	var named [][]string
	for range protocol.MaxDNSCompared {
		named = append(named, []string{"a", "b", "c"})
	}
	if got := dnsToCompare(named); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("got %v", got)
	}
}

// A DHCP server that names many DNS servers does not keep those of another
// one out of the comparison; a few are left in the order they were named.
func TestDNSToCompare(t *testing.T) {
	few := dnsToCompare([][]string{{"a1", "a2"}, nil, {"b1", "a1"}})
	if !slices.Equal(few, []string{"a1", "a2", "b1"}) {
		t.Fatalf("got %v", few)
	}
	var many []string
	for i := range 4 * protocol.MaxDNSCompared {
		many = append(many, fmt.Sprintf("a%d", i))
	}
	got := dnsToCompare([][]string{many, {"b0", "b1"}})
	if len(got) != len(many)+2 {
		t.Fatalf("%d servers, want %d", len(got), len(many)+2)
	}
	if first := got[:protocol.MaxDNSCompared]; !slices.Contains(first, "b0") || !slices.Contains(first, "b1") {
		t.Fatalf("the second DHCP server's DNS servers are not among the compared: %v", first)
	}
}
