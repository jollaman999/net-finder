package protocol

import (
	"context"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/netutil"
)

// loopbackTargets lists n addresses of the loopback range, which refuse every
// probe port without a packet leaving the host.
func loopbackTargets(n int) []net.IP {
	var ips []net.IP
	for i := 1; i <= n; i++ {
		ips = append(ips, net.IPv4(127, 0, 1, byte(i)))
	}
	return ips
}

// countARPTokens slows the global ARP limit so a sweep takes seconds, and
// counts the tokens the sends take.
func countARPTokens(t *testing.T) *atomic.Int64 {
	t.Helper()
	netutil.SetARPRate(20)
	t.Cleanup(func() { netutil.SetARPRate(0) })
	var n atomic.Int64
	orig := arpAcquire
	arpAcquire = func(ctx context.Context) error {
		err := orig(ctx)
		if err == nil {
			n.Add(1)
		}
		return err
	}
	t.Cleanup(func() { arpAcquire = orig })
	return &n
}

// The routed probe of a stopped scan used to go on through every address of
// its subnets. Once its context is done it takes no more tokens and returns.
func TestL3ProbeStopsOnceCancelled(t *testing.T) {
	tokens := countProbeTokens(t)
	netutil.SetProbeRate(50)
	targets := loopbackTargets(200)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan map[string]bool, 1)
	go func() { done <- l3Probe(ctx, targets, 50*time.Millisecond, nil) }()

	time.Sleep(300 * time.Millisecond)
	cancel()
	atCancel := tokens.Load()
	cancelledAt := time.Now()
	var alive map[string]bool
	select {
	case alive = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the probe did not return within 3s of being cancelled")
	}
	took := time.Since(cancelledAt)
	after := tokens.Load()
	t.Logf("tokens at cancel %d, after %d; returned %v after cancel; %d alive", atCancel, after, took, len(alive))
	if atCancel == 0 {
		t.Fatal("no token was taken before the cancel; the test proves nothing")
	}
	if after-atCancel > 1 {
		t.Errorf("%d tokens taken after the cancel, want at most 1", after-atCancel)
	}
	if took > time.Second {
		t.Errorf("returned %v after the cancel, want well under a second", took)
	}
	if len(alive) >= len(targets) {
		t.Errorf("%d of %d addresses probed, want the probe cut short", len(alive), len(targets))
	}
}

// sendEach sends nothing once its context is done.
func TestSendEachStopsOnceCancelled(t *testing.T) {
	countARPTokens(t)
	ctx, cancel := context.WithCancel(context.Background())
	var sent int
	all := sendEach(ctx, loopbackTargets(10), func(net.IP) {
		sent++
		if sent == 3 {
			cancel()
		}
	})
	if all || sent != 3 {
		t.Fatalf("sendEach = %v after %d sends, want false after 3", all, sent)
	}

	sent = 0
	if sendEach(ctx, loopbackTargets(10), func(net.IP) { sent++ }) || sent != 0 {
		t.Fatalf("a done context still let %d sends through", sent)
	}
}

// A done context takes no ARP token, so the next scan's requests are not held
// back by a stopped one.
func TestARPAcquireDoneTakesNoToken(t *testing.T) {
	tokens := countARPTokens(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 50; i++ {
		if arpAcquire(ctx) == nil {
			t.Fatal("arpAcquire returned nil on a done context")
		}
	}
	if got := tokens.Load(); got != 0 {
		t.Fatalf("%d tokens taken on a done context, want 0", got)
	}
}

// sleepContext ends with its context.
func TestSleepContextEndsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(20*time.Millisecond, cancel)
	start := time.Now()
	if sleepContext(ctx, 5*time.Second) {
		t.Fatal("sleepContext reported a full wait on a cancelled context")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("sleepContext took %v after the cancel", took)
	}
	if !sleepContext(context.Background(), time.Millisecond) {
		t.Fatal("sleepContext reported a cut wait on a live context")
	}
}

// loopbackForRawSocket returns the loopback interface for the tests that send
// ARP through a raw socket: as root only, and on the loopback so no frame
// leaves the host.
func loopbackForRawSocket(t *testing.T) *net.Interface {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("a raw socket needs root")
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip("no loopback interface")
	}
	return lo
}

// stopAfter cancels a context after d and reports the tokens taken by then.
func stopAfter(d time.Duration, tokens *atomic.Int64) (context.Context, func() (int64, time.Time)) {
	ctx, cancel := context.WithCancel(context.Background())
	var atCancel atomic.Int64
	var cancelledAt atomic.Int64
	time.AfterFunc(d, func() {
		cancel()
		atCancel.Store(tokens.Load())
		cancelledAt.Store(time.Now().UnixNano())
	})
	return ctx, func() (int64, time.Time) { return atCancel.Load(), time.Unix(0, cancelledAt.Load()) }
}

// The ARP sweep of a stopped scan used to go on through every address and
// both retry rounds. Once its context is done it sends nothing more.
func TestARPScanStopsOnceCancelled(t *testing.T) {
	lo := loopbackForRawSocket(t)
	tokens := countARPTokens(t)
	_, own, _ := net.ParseCIDR("127.0.0.0/24")
	ctx, at := stopAfter(500*time.Millisecond, tokens)
	res, err := ARPScan(ctx, lo, net.IPv4(127, 0, 0, 1), net.HardwareAddr{2, 0, 0, 0, 0, 1}, []*net.IPNet{own}, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	atCancel, cancelledAt := at()
	took, after := time.Since(cancelledAt), tokens.Load()
	t.Logf("tokens at cancel %d, after %d; returned %v after cancel; %d entries", atCancel, after, took, len(res.Entries))
	if atCancel == 0 {
		t.Fatal("no request was sent before the cancel; the test proves nothing")
	}
	if after-atCancel > 1 {
		t.Errorf("%d requests sent after the cancel, want at most 1", after-atCancel)
	}
	if took > 1500*time.Millisecond {
		t.Errorf("returned %v after the cancel, want about the 500ms read timeout at most", took)
	}
}

// The MAC harvest of a stopped scan used to go on through every address of
// every subnet. Once its context is done it sends nothing more, and an address
// it had no time to check is not kept as the subnet's source.
func TestHarvestRemoteMACsStopsOnceCancelled(t *testing.T) {
	lo := loopbackForRawSocket(t)
	_, remote, _ := net.ParseCIDR("198.51.100.0/24")
	for _, tc := range []struct {
		name    string
		after   time.Duration
		keepSrc bool
	}{
		{"while picking the source", 250 * time.Millisecond, false},
		{"while sweeping", 1500 * time.Millisecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tokens := countARPTokens(t)
			store := NewSubnetIdentityStore()
			ctx, at := stopAfter(tc.after, tokens)
			HarvestRemoteMACs(ctx, lo, []*net.IPNet{remote}, net.IPv4(127, 0, 0, 1), store, 300*time.Millisecond)
			atCancel, cancelledAt := at()
			took, after := time.Since(cancelledAt), tokens.Load()
			t.Logf("tokens at cancel %d, after %d; returned %v after cancel; source %v", atCancel, after, took, store.SrcIP(remote.String()))
			if atCancel == 0 {
				t.Fatal("no request was sent before the cancel; the test proves nothing")
			}
			if after-atCancel > 1 {
				t.Errorf("%d requests sent after the cancel, want at most 1", after-atCancel)
			}
			if took > 1500*time.Millisecond {
				t.Errorf("returned %v after the cancel, want about the 500ms read timeout at most", took)
			}
			if got := store.SrcIP(remote.String()) != nil; got != tc.keepSrc {
				t.Errorf("source kept = %v, want %v", got, tc.keepSrc)
			}
		})
	}
}
