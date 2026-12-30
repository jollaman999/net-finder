package protocol

import "testing"

// SetMaxStartSubnets sets how many subnets heard at the start are kept.
func TestStartSubnetsLimitSet(t *testing.T) {
	if maxStartSubnets != 64 {
		t.Fatalf("maxStartSubnets is %d unless set, want 64", maxStartSubnets)
	}
	t.Cleanup(func() { SetMaxStartSubnets(64) })
	for _, limit := range []int{1, 3, 200} {
		SetMaxStartSubnets(limit)
		var h subnetsHeard
		for i := range 250 {
			h.add([]byte{10, 77, byte(i), 9})
		}
		if len(h.list) != limit || !h.over {
			t.Errorf("limit %d: %d subnets, over %v", limit, len(h.list), h.over)
		}
	}
}
