package protocol

import (
	"bytes"
	"context"
	"maps"
	"net"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"net-finder/internal/netutil"

	"golang.org/x/net/ipv4"
)

// onAlive hears of each live address once, as it answers: the loopback
// refuses the probe ports, and a refusal proves a host is there.
func TestL3ProbeCallsOnAliveOncePerHost(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	lo := net.IPv4(127, 0, 0, 1)
	alive := l3Probe(context.Background(), []net.IP{lo, lo}, 100*time.Millisecond, func(ip string) {
		mu.Lock()
		calls[ip]++
		mu.Unlock()
	})
	if !alive[lo.String()] {
		t.Fatalf("alive = %v, want the loopback", alive)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls[lo.String()] != 1 {
		t.Fatalf("onAlive calls = %v, want one for the loopback", calls)
	}
}

// An address that answers nothing used to cost the connect timeout once per
// probe port, fifteen seconds, since the ports were tried one after another.
// They are tried at once now, so it costs the timeout once.
func TestL3ProbeTriesThePortsOfAnAddressAtOnce(t *testing.T) {
	quiet := net.IPv4(127, 0, 0, 2)
	dial, ping := l3Dial, icmpStart
	t.Cleanup(func() { l3Dial, icmpStart = dial, ping })
	l3Dial = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		select {
		case <-time.After(timeout):
			return nil, os.ErrDeadlineExceeded
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	icmpStart = noPing
	start := time.Now()
	alive := l3Probe(context.Background(), []net.IP{quiet}, 10*time.Millisecond, nil)
	if took := time.Since(start); took > 4*time.Second {
		t.Fatalf("probing one quiet address took %v, want about the 1s connect timeout", took)
	}
	if alive[quiet.String()] {
		t.Fatalf("alive = %v, want nothing", alive)
	}
}

// An address on the scan exclusion list gets no probe: the loopback, which
// refuses every probe port and so always counts as alive, is not reached.
func TestL3ProbeSkipsExcludedAddresses(t *testing.T) {
	r, err := netutil.ParseExcludeRules([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	netutil.SetExcludeRules(r)
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })
	called := false
	alive := l3Probe(context.Background(), []net.IP{net.IPv4(127, 0, 0, 1)}, 10*time.Millisecond, func(string) { called = true })
	if len(alive) != 0 || called {
		t.Fatalf("alive = %v, onAlive called %v; want the excluded loopback left alone", alive, called)
	}
}

// countProbeTokens slows the global probe limit so the port goroutines of an
// address queue for tokens, and counts the tokens the TCP probes take.
func countProbeTokens(t *testing.T) *atomic.Int64 {
	t.Helper()
	netutil.SetProbeRate(10)
	t.Cleanup(func() { netutil.SetProbeRate(0) })
	var n atomic.Int64
	orig := probeAcquire
	probeAcquire = func(ctx context.Context) error {
		err := orig(ctx)
		if err == nil {
			n.Add(1)
		}
		return err
	}
	t.Cleanup(func() { probeAcquire = orig })
	return &n
}

// Once one port of an address answers, the port goroutines still waiting for
// a token give up without one. They used to take a token each and only then
// see the address was done, so a live address cost all fifteen. As root the
// loopback is pinged too, and the token may be the ping's.
func TestL3ProbeLiveAddressTakesNoTokensAfterAnswer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	open := ln.Addr().(*net.TCPAddr).Port
	origPorts := l3ProbePorts
	l3ProbePorts = append([]int{open}, origPorts[1:]...)
	t.Cleanup(func() { l3ProbePorts = origPorts })
	tokens := countProbeTokens(t)

	lo := net.IPv4(127, 0, 0, 1)
	alive := l3Probe(context.Background(), []net.IP{lo}, 10*time.Millisecond, nil)
	if !alive[lo.String()] {
		t.Fatalf("alive = %v, want the loopback", alive)
	}
	got := tokens.Load()
	t.Logf("a live address took %d probe tokens", got)
	if got < 1 || got > 2 {
		t.Fatalf("a live address took %d probe tokens, want 1 to 2", got)
	}
}

// An address that answers nothing still gets every probe port, one token each.
// The limited broadcast address fails each connect at once without a packet
// leaving the host, and the pings are stubbed so root sends none.
func TestL3ProbeQuietAddressTakesATokenPerPort(t *testing.T) {
	stubICMP(t, noPing)
	tokens := countProbeTokens(t)
	quiet := net.IPv4(255, 255, 255, 255)
	alive := l3Probe(context.Background(), []net.IP{quiet}, 10*time.Millisecond, nil)
	if alive[quiet.String()] {
		t.Fatalf("alive = %v, want nothing", alive)
	}
	if got, want := tokens.Load(), int64(len(l3ProbePorts)); got != want {
		t.Fatalf("a quiet address took %d probe tokens, want %d", got, want)
	}
}

type (
	pingFunc = func(context.Context, net.IP)
	stopFunc = func(context.Context, time.Duration)
)

// stubICMP puts start in place of the raw-socket pings.
func stubICMP(t *testing.T, start func(map[string]bool, func(string)) (pingFunc, stopFunc)) {
	t.Helper()
	orig := icmpStart
	icmpStart = start
	t.Cleanup(func() { icmpStart = orig })
}

// noPing is startICMP without raw-socket privilege.
func noPing(map[string]bool, func(string)) (pingFunc, stopFunc) {
	return nil, func(context.Context, time.Duration) {}
}

// An ICMP echo reply stops the port goroutines of that address that are still
// waiting for a token, as a TCP answer does. They used to wait on until each
// took a token, so as root (where the ping answers first) a live address cost
// all fifteen. Here every port goroutine is held waiting, then the stubbed
// ping marks the address alive, then the hold is let go: only a goroutine
// that missed the answer takes a token.
func TestL3ProbeICMPAnswerStopsWaitingPortProbes(t *testing.T) {
	var entered, taken atomic.Int64
	allWaiting := make(chan struct{})
	release := make(chan struct{})
	orig := probeAcquire
	probeAcquire = func(ctx context.Context) error {
		// Like the real limiter, a done ctx wins over a token that is ready.
		if entered.Add(1) == int64(len(l3ProbePorts)) {
			close(allWaiting)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		taken.Add(1)
		return nil
	}
	t.Cleanup(func() { probeAcquire = orig })

	quiet := net.IPv4(192, 0, 2, 1) // TEST-NET-1; no goroutine gets to dial it
	stubICMP(t, func(_ map[string]bool, markAlive func(string)) (pingFunc, stopFunc) {
		answered := make(chan struct{})
		go func() {
			defer close(answered)
			select {
			case <-allWaiting:
			case <-time.After(10 * time.Second):
				t.Error("the port goroutines never all waited for a token")
			}
			markAlive(quiet.String())
			close(release)
		}()
		return nil, func(context.Context, time.Duration) { <-answered }
	})

	alive := l3Probe(context.Background(), []net.IP{quiet}, 10*time.Millisecond, nil)
	if !alive[quiet.String()] {
		t.Fatalf("alive = %v, want the address the ping answered", alive)
	}
	if got := taken.Load(); got != 0 {
		t.Fatalf("an address the ping answered took %d probe tokens, want 0", got)
	}
}

// fakeRoutes stands in for the kernel's routing: each address goes out of
// the interface routes names, and one not named cannot be told.
func fakeRoutes(t *testing.T, scanIface string, routes map[string]string) {
	t.Helper()
	netutil.SetScanInterface(scanIface)
	t.Cleanup(func() { netutil.SetScanInterface("") })
	t.Cleanup(netutil.SetEgressLookup(func(ips []net.IP) []string {
		out := make([]string, len(ips))
		for i, ip := range ips {
			out[i] = routes[ip.String()]
		}
		return out
	}))
}

// recordICMPTargets stubs the pings and returns the addresses they went to. A
// port of an address is connected to only once it was pinged, or its refusal
// could make the ping needless.
func recordICMPTargets(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var got []string
	pinged := func(ip string) bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.Contains(got, ip)
	}
	_, stop := noPing(nil, nil)
	stubICMP(t, func(map[string]bool, func(string)) (pingFunc, stopFunc) {
		return func(_ context.Context, ip net.IP) {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, ip.String())
		}, stop
	})
	dial := l3Dial
	t.Cleanup(func() { l3Dial = dial })
	l3Dial = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		for i := 0; i < 600 && !pinged(host); i++ {
			time.Sleep(5 * time.Millisecond)
		}
		return dial(ctx, addr, timeout)
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Sorted(slices.Values(got))
	}
}

// An address routed out of another interface gets neither the TCP probes nor
// the ping; one on the scan interface and one whose route cannot be told get
// both. The loopback refuses the probe ports, so a probed address is alive.
func TestL3ProbeSkipsAddressesRoutedOffTheScanInterface(t *testing.T) {
	fakeRoutes(t, "lo", map[string]string{"127.0.0.1": "wg0", "127.0.0.2": "lo"})
	pinged := recordICMPTargets(t)
	in := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 2), net.IPv4(127, 0, 0, 3)}

	alive := L3ProbeIPs(context.Background(), in, 10*time.Millisecond)
	if want := map[string]bool{"127.0.0.2": true, "127.0.0.3": true}; !reflect.DeepEqual(alive, want) {
		t.Errorf("L3ProbeIPs alive = %v, want %v", alive, want)
	}
	if got, want := pinged(), []string{"127.0.0.2", "127.0.0.3"}; !reflect.DeepEqual(got, want) {
		t.Errorf("pinged = %v, want %v", got, want)
	}

	_, sn, _ := net.ParseCIDR("127.0.0.0/30")
	alive = L3ProbeScanStream(context.Background(), []*net.IPNet{sn}, nil, 10*time.Millisecond, nil)
	if want := map[string]bool{"127.0.0.2": true}; !reflect.DeepEqual(alive, want) {
		t.Errorf("L3ProbeScanStream alive = %v, want %v", alive, want)
	}
}

// With no scan interface set every address is probed.
func TestL3ProbeKeepsAllWithoutScanInterface(t *testing.T) {
	fakeRoutes(t, "", map[string]string{"127.0.0.1": "wg0", "127.0.0.2": "wg0"})
	pinged := recordICMPTargets(t)
	alive := L3ProbeIPs(context.Background(), []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 2)}, 10*time.Millisecond)
	if want := map[string]bool{"127.0.0.1": true, "127.0.0.2": true}; !reflect.DeepEqual(alive, want) {
		t.Errorf("alive = %v, want %v", alive, want)
	}
	if got := pinged(); len(got) != 2 {
		t.Errorf("pinged = %v, want both", got)
	}
}

// The re-check goes through L3ProbeIPs. Stop used to leave it probing until
// it was through every host; now nothing is sent once ctx is done, and what
// answered before is still returned.
func TestL3ProbeIPsStopsWithItsContext(t *testing.T) {
	stubICMP(t, func(_ map[string]bool, markAlive func(string)) (pingFunc, stopFunc) {
		markAlive("192.0.2.1")
		return noPing(nil, nil)
	})
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	// Tokens are handed out and the stop is made under one lock, so granted
	// is final once stopped: a probe with a token by then may still go out.
	var mu sync.Mutex
	granted, late, stopped := 0, 0, false
	var dials atomic.Int64
	dial := l3Dial
	t.Cleanup(func() { l3Dial = dial })
	l3Dial = func(context.Context, string, time.Duration) (net.Conn, error) {
		if dials.Add(1) == 10 {
			mu.Lock()
			defer mu.Unlock()
			stop()
			stopped = true
		}
		return nil, os.ErrDeadlineExceeded
	}
	acquire := probeAcquire
	t.Cleanup(func() { probeAcquire = acquire })
	probeAcquire = func(ctx context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		if stopped {
			late++
			return nil
		}
		granted++
		return nil
	}
	var ips []net.IP
	for i := range 200 {
		ips = append(ips, net.IPv4(192, 0, 2, byte(1+i)))
	}
	alive := L3ProbeIPs(ctx, ips, 10*time.Millisecond)
	if late != 0 {
		t.Errorf("%d probes got a token after the stop", late)
	}
	if n := dials.Load(); n < 10 || n > int64(granted) {
		t.Errorf("%d connects, want 10 up to the %d with a token at the stop", n, granted)
	}
	if !alive["192.0.2.1"] {
		t.Errorf("alive = %v, want the host that answered before the stop", alive)
	}
}

// fullConn stands in for the raw socket of the pings. As the kernel does,
// it holds the pings to addresses nobody has for a while and refuses any
// further one with ENOBUFS once it holds room of them; the others are
// answered.
type fullConn struct {
	net.PacketConn
	mu      sync.Mutex
	silent  func(ip string) bool
	room    int
	held    int
	refused int
	pinged  map[string]int
	replies chan []byte
	from    chan net.Addr
}

func (c *fullConn) WriteTo(b []byte, to net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.held >= c.room {
		c.refused++
		return 0, &net.OpError{Op: "write", Err: os.NewSyscallError("sendto", syscall.ENOBUFS)}
	}
	ip := to.String()
	c.pinged[ip]++
	if c.silent(ip) {
		c.held++
		time.AfterFunc(60*time.Millisecond, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.held--
		})
		return len(b), nil
	}
	r := bytes.Clone(b)
	r[0] = byte(ipv4.ICMPTypeEchoReply)
	c.replies <- r
	c.from <- to
	return len(b), nil
}

func (c *fullConn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case r := <-c.replies:
		return copy(b, r), <-c.from, nil
	case <-time.After(10 * time.Millisecond):
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *fullConn) SetReadDeadline(time.Time) error { return nil }
func (c *fullConn) Close() error                    { return nil }

// A host that answers only pings is found also when the pings before its own,
// to addresses nobody has, fill the socket's send buffer. Every address is
// pinged once, and a full buffer does not hold a ping up after its context.
func TestPingWaitsForTheSendBuffer(t *testing.T) {
	conn := &fullConn{room: 20, pinged: map[string]int{}, replies: make(chan []byte, 200), from: make(chan net.Addr, 200),
		silent: func(ip string) bool { return !strings.HasSuffix(ip, "0") }}
	old := icmpListen
	icmpListen = func() (net.PacketConn, error) { return conn, nil }
	t.Cleanup(func() { icmpListen = old })
	var targets []net.IP
	set := map[string]bool{}
	var want []string
	for i := 1; i <= 100; i++ {
		ip := net.IPv4(192, 0, 2, byte(i))
		targets = append(targets, ip)
		set[ip.String()] = true
		if i%10 == 0 {
			want = append(want, ip.String())
		}
	}
	var mu sync.Mutex
	var alive []string
	ping, stop := startICMP(set, func(ip string) {
		mu.Lock()
		defer mu.Unlock()
		alive = append(alive, ip)
	})
	for _, ip := range targets {
		ping(context.Background(), ip)
	}
	stop(context.Background(), 100*time.Millisecond)
	if !slices.Equal(alive, want) {
		t.Errorf("answered: %v, want %v", alive, want)
	}
	if conn.refused == 0 {
		t.Error("the buffer was never full; the test proves nothing")
	}
	var wrong []string
	for _, ip := range targets {
		if conn.pinged[ip.String()] != 1 {
			wrong = append(wrong, ip.String())
		}
	}
	if len(wrong) > 0 {
		t.Errorf("%d addresses not pinged exactly once, the first %s", len(wrong), wrong[0])
	}

	conn.mu.Lock()
	conn.room = 0
	conn.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	begin := time.Now()
	ping, stop = startICMP(set, func(string) {})
	ping(ctx, targets[0])
	stop(ctx, time.Minute)
	if took := time.Since(begin); took > 2*time.Second {
		t.Errorf("the ping ended %v after its context, want at once", took)
	}
}

// quietL3 stands in for a network where nothing answers: each connect lasts
// until release is closed. It returns the addresses pinged or connected to.
func quietL3(t *testing.T, release <-chan struct{}) (seen func() map[string]bool) {
	t.Helper()
	var mu sync.Mutex
	got := map[string]bool{}
	note := func(ip string) {
		mu.Lock()
		defer mu.Unlock()
		got[ip] = true
	}
	_, stop := noPing(nil, nil)
	stubICMP(t, func(map[string]bool, func(string)) (pingFunc, stopFunc) {
		return func(_ context.Context, ip net.IP) { note(ip.String()) }, stop
	})
	acquire, dial := probeAcquire, l3Dial
	t.Cleanup(func() { probeAcquire, l3Dial = acquire, dial })
	probeAcquire = func(ctx context.Context) error { return ctx.Err() }
	l3Dial = func(ctx context.Context, addr string, _ time.Duration) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		note(host)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, os.ErrDeadlineExceeded
	}
	return func() map[string]bool {
		mu.Lock()
		defer mu.Unlock()
		return maps.Clone(got)
	}
}

// An address is pinged while its ports are probed, not in a sweep ahead of
// them: on this link each address takes room in the kernel's neighbour table,
// so no more are asked for at once than there are workers.
func TestL3ProbePingsAnAddressWithItsPorts(t *testing.T) {
	release := make(chan struct{})
	seen := quietL3(t, release)
	var ips []net.IP
	for i := range 200 {
		ips = append(ips, net.IPv4(192, 0, 2, byte(1+i)))
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		L3ProbeIPs(context.Background(), ips, 10*time.Millisecond)
	}()
	for i := 0; i < 100 && len(seen()) < 64; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(seen()); n != 64 {
		t.Errorf("%d addresses asked for at once, want the 64 of the workers", n)
	}
	close(release)
	<-done
	if n := len(seen()); n != len(ips) {
		t.Errorf("%d addresses asked for in all, want %d", n, len(ips))
	}
}

// The L3 probe goes on to the next addresses only once there is room for them
// in the kernel's neighbour table beside those being probed, and a stop while
// it waits probes no further one.
func TestL3ProbeWaitsForNeighborRoom(t *testing.T) {
	wait := l3Wait
	t.Cleanup(func() { l3Wait = wait })
	var ips []net.IP
	for i := range 200 {
		ips = append(ips, net.IPv4(198, 51, 100, byte(1+i)))
	}
	run := func(ctx context.Context) chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			L3ProbeIPs(ctx, ips, 10*time.Millisecond)
		}()
		return done
	}
	ended := func(t *testing.T, done chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("the probe did not end")
		}
	}

	t.Run("beside those being probed", func(t *testing.T) {
		held := make(chan struct{})
		seen := quietL3(t, held)
		var asked atomic.Int64
		counted := make(chan struct{})
		l3Wait = func(_ *netutil.NeighborWait, _ context.Context, next []net.IP, others func() []net.IP) {
			at := asked.Add(int64(len(next)))
			if at != 80 {
				return
			}
			for i := 0; i < 300 && len(others()) != 64; i++ {
				time.Sleep(5 * time.Millisecond)
			}
			if n := len(others()); n != 64 {
				t.Errorf("%d addresses named as being probed, want the 64 of the workers", n)
			}
			close(counted)
		}
		done := run(context.Background())
		select {
		case <-counted:
		case <-time.After(3 * time.Second):
			t.Error("room was not asked for the 65th address on")
		}
		time.Sleep(50 * time.Millisecond)
		if n, at := len(seen()), asked.Load(); n != 64 || at != 80 {
			t.Errorf("%d addresses probed and room asked for %d, want 64 and 80 while the workers are busy", n, at)
		}
		close(held)
		ended(t, done)
		if n, at := len(seen()), asked.Load(); n != len(ips) || at != int64(len(ips)) {
			t.Errorf("%d addresses probed and room asked for %d in all, want %d", n, at, len(ips))
		}
	})
	t.Run("stopped", func(t *testing.T) {
		free := make(chan struct{})
		close(free)
		seen := quietL3(t, free)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		calls := 0
		l3Wait = func(_ *netutil.NeighborWait, ctx context.Context, _ []net.IP, _ func() []net.IP) {
			if calls++; calls > 1 {
				<-ctx.Done()
			}
		}
		done := run(ctx)
		for i := 0; i < 200 && len(seen()) < 16; i++ {
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
		ended(t, done)
		if n := len(seen()); n != 16 {
			t.Errorf("%d addresses probed, want the 16 there was room for", n)
		}
	})
}
