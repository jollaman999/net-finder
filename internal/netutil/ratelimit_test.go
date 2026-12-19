package netutil

import (
	"context"
	"errors"
	"sort"
	"strconv"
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

// The global ARP limit gives up a wait once ctx ends, and takes no token
// from a done ctx, so a stopped scan neither waits for nor uses up the next
// scan's tokens.
func TestARPAcquireContextLeavesOnCancel(t *testing.T) {
	SetARPRate(2)
	t.Cleanup(func() { SetARPRate(0) })
	if err := ARPAcquireContext(context.Background()); err != nil {
		t.Fatalf("ARPAcquireContext = %v, want nil", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ARPAcquireContext(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	cancelledAt := time.Now()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ARPAcquireContext = %v, want context.Canceled", err)
		}
		if took := time.Since(cancelledAt); took > 300*time.Millisecond {
			t.Fatalf("ARPAcquireContext returned %v after the cancel, want at once", took)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ARPAcquireContext still waiting 3s after the cancel")
	}

	limiterMu.RLock()
	l := arpLimiter
	limiterMu.RUnlock()
	deadline := time.Now().Add(3 * time.Second)
	for len(l.tokens) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(l.tokens) != 1 {
		t.Fatal("the limiter refilled no token")
	}
	if err := ARPAcquireContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ARPAcquireContext on a done ctx = %v, want context.Canceled", err)
	}
	if got := len(l.tokens); got != 1 {
		t.Fatalf("tokens left = %d, want the token kept for a live caller", got)
	}
}

// measureRate takes rate tokens (one second's worth) from a fresh limiter
// created at created a second and set to rate, and returns the rate it
// delivered them at.
func measureRate(created, rate int) float64 {
	l := NewLimiter(created)
	defer l.Stop()
	if rate != created {
		l.SetRate(rate)
	}
	start := time.Now()
	for i := 0; i < rate; i++ {
		l.Acquire()
	}
	return float64(rate) / time.Since(start).Seconds()
}

// The limiter delivers its configured rate, including rates that are not a
// multiple of 1000 a second and so do not divide into whole tokens per 1ms
// tick, and a rate set with SetRate after creation.
func TestLimiterDeliversConfiguredRate(t *testing.T) {
	if testing.Short() {
		t.Skip("takes a few seconds")
	}
	const reps = 3
	cases := []struct{ created, rate int }{
		{10, 10}, {100, 100}, {300, 300}, {1500, 1500}, {1999, 1999},
		{2500, 2500}, {20000, 20000}, {50000, 50000},
		{20000, 1500}, {1500, 10},
	}
	for _, c := range cases {
		created, rate := c.created, c.rate
		t.Run(strconv.Itoa(created)+"-to-"+strconv.Itoa(rate), func(t *testing.T) {
			t.Parallel()
			got := make([]float64, reps)
			for i := range got {
				got[i] = measureRate(created, rate)
			}
			sort.Float64s(got)
			median := got[reps/2]
			t.Logf("rate %d: median %.0f/s, runs %.0f", rate, median, got)
			if ratio := median / float64(rate); ratio < 0.95 || ratio > 1.05 {
				t.Errorf("rate %d: median %.0f/s (%.1f%%), runs %.0f", rate, median, ratio*100, got)
			}
		})
	}
}

// A second of refills owes exactly the rate in tokens, whether the ticks come
// on time or late, and a rate that is not a multiple of 1000 keeps its fraction.
func TestRefillCreditsElapsedTime(t *testing.T) {
	cases := []struct {
		name  string
		rate  int
		tick  time.Duration
		ticks int
		want  int
	}{
		{"1500 on 1ms ticks", 1500, time.Millisecond, 1000, 1500},
		{"1999 on 1ms ticks", 1999, time.Millisecond, 1000, 1999},
		{"2500 on 1ms ticks", 2500, time.Millisecond, 1000, 2500},
		{"20000 on 1ms ticks", 20000, time.Millisecond, 1000, 20000},
		{"1500 on ticks late to 3ms", 1500, 3 * time.Millisecond, 333, 1498},
		{"300 on its own interval", 300, time.Second / 300, 300, 299},
		{"10 on its own interval", 10, 100 * time.Millisecond, 10, 10},
	}
	for _, c := range cases {
		var r refill
		got := 0
		for i := 0; i < c.ticks; i++ {
			got += r.add(c.tick, c.rate, 1<<30)
		}
		if got != c.want {
			t.Errorf("%s: %d tokens, want %d", c.name, got, c.want)
		}
	}
}

// One refill never owes more than the bucket holds, however late it is, and
// carries no backlog into the next one.
func TestRefillCapsAtBucketSize(t *testing.T) {
	var r refill
	if got := r.add(5*time.Second, 1000, 200); got != 200 {
		t.Fatalf("late refill = %d tokens, want the bucket size 200", got)
	}
	if got := r.add(time.Millisecond, 1000, 200); got != 1 {
		t.Fatalf("next refill = %d tokens, want 1", got)
	}
	if got := r.add(-time.Millisecond, 1000, 200); got != 0 {
		t.Fatalf("refill over negative time = %d tokens, want 0", got)
	}
}
