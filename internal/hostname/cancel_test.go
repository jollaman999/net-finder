package hostname

import (
	"context"
	"sync/atomic"
	"testing"
)

// Once ctx is done, no other address and no other method is asked.
func TestResolveHostnamesStopsWithContext(t *testing.T) {
	old := nameMethods
	t.Cleanup(func() { nameMethods = old })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var first, second atomic.Int32
	nameMethods = []func(context.Context, string) string{
		func(context.Context, string) string { first.Add(1); cancel(); return "" },
		func(context.Context, string) string { second.Add(1); return "late" },
	}
	ips := make([]string, 200)
	for i := range ips {
		ips[i] = "192.0.2.1"
	}
	if got := ResolveHostnames(ctx, ips); len(got) != 0 {
		t.Errorf("names found after the stop: %v", got)
	}
	if n := first.Load(); n > 20 { // one for each worker at most
		t.Errorf("%d addresses asked", n)
	}
	if n := second.Load(); n != 0 {
		t.Errorf("the next method was asked %d times after the stop", n)
	}
}
