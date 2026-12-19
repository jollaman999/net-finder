package netutil

import (
	"context"
	"errors"
	"testing"
	"time"
)

// bucket returns a limiter with no refill goroutine holding n tokens of its
// capacity, so a test sees exactly which tokens are taken.
func bucket(capacity, n int) *Limiter {
	l := &Limiter{tokens: make(chan struct{}, capacity), stop: make(chan struct{})}
	for i := 0; i < n; i++ {
		l.tokens <- struct{}{}
	}
	return l
}

func TestAcquireContextTakesAToken(t *testing.T) {
	l := bucket(2, 2)
	if err := l.AcquireContext(context.Background()); err != nil {
		t.Fatalf("AcquireContext = %v, want nil", err)
	}
	if got := len(l.tokens); got != 1 {
		t.Fatalf("tokens left = %d, want 1", got)
	}
}

func TestAcquireContextDoneTakesNoToken(t *testing.T) {
	l := bucket(1, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := l.AcquireContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("AcquireContext = %v, want context.Canceled", err)
	}
	if got := len(l.tokens); got != 1 {
		t.Fatalf("tokens left = %d, want the token kept", got)
	}
}

// A caller waiting on an empty bucket leaves when ctx ends, and a token that
// comes later stays for the next caller.
func TestAcquireContextWaiterLeavesOnCancel(t *testing.T) {
	l := bucket(1, 0)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.AcquireContext(ctx) }()
	select {
	case err := <-done:
		t.Fatalf("AcquireContext returned %v on an empty bucket", err)
	case <-time.After(20 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("AcquireContext = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AcquireContext still waiting after cancel")
	}
	l.tokens <- struct{}{}
	if got := len(l.tokens); got != 1 {
		t.Fatalf("tokens left = %d, want the late token kept", got)
	}
}

func TestAcquireContextNilAndStopped(t *testing.T) {
	var none *Limiter
	if err := none.AcquireContext(context.Background()); err != nil {
		t.Fatalf("nil limiter AcquireContext = %v, want nil", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := none.AcquireContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("nil limiter with done ctx = %v, want context.Canceled", err)
	}
	l := bucket(1, 0)
	l.Stop()
	if err := l.AcquireContext(context.Background()); err != nil {
		t.Fatalf("stopped limiter AcquireContext = %v, want nil", err)
	}
}
