package scanner

import (
	"context"
	"testing"

	"net-finder/internal/models"
)

// Names a lookup cut short did not ask for are asked again by the next scan.
func TestNameLookupCutShortRecordsNoMiss(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	s.state.Hosts = []models.HostEntry{{IP: "192.0.2.10", IPVersion: 4}}
	ctx, cancel := context.WithCancel(context.Background())
	resolveHostnamesFn = func(context.Context, []string) []models.HostnameEntry { cancel(); return nil }
	s.resolveHostnames(ctx)
	if _, ok := s.hostnameMiss["192.0.2.10"]; ok {
		t.Error("an address the lookup may not have asked is recorded as having no name")
	}
}
