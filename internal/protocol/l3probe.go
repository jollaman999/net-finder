package protocol

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/netutil"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// l3ProbePorts are common TCP ports used for routed liveness detection. A host
// is considered alive if any of these accepts the connection OR actively
// refuses it (both prove the host's TCP stack is reachable). This catches
// Windows hosts that drop ICMP echo but keep 445/139/135/3389 reachable.
var l3ProbePorts = []int{445, 139, 135, 3389, 22, 80, 443, 3306, 5432, 1433, 1521, 6379, 27017, 8080, 23}

// probeAcquire takes a token of the global probe limit for one TCP probe. A
// variable so tests can count the tokens taken.
var probeAcquire = netutil.ProbeAcquireContext

// l3Dial opens the connection of one port probe. A variable so tests can stand
// in for the network.
var l3Dial = func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", addr)
}

// icmpStart is startICMP. A variable so tests can stand in for the pings.
var icmpStart = startICMP

// icmpListen opens the raw socket of the pings. A variable so tests can stand
// in for it.
var icmpListen = func() (net.PacketConn, error) {
	return icmp.ListenPacket("ip4:icmp", "0.0.0.0")
}

// pingRetryWait is how long a ping the full send buffer refused waits before
// it is tried again.
const pingRetryWait = 20 * time.Millisecond

// l3Chunk is how many addresses the L3 probe goes on to at a time.
const l3Chunk = 16

// l3Wait holds the L3 probe back until there is room for next in the kernel's
// neighbour table. A variable so tests can stand in for the table.
var l3Wait = (*netutil.NeighborWait).Wait

// addrProbe is the port probing of one address: the ctx its port goroutines
// wait and dial with, and how many workers share it (an address listed twice
// may be on two workers at once).
type addrProbe struct {
	ctx    context.Context
	cancel context.CancelFunc
	refs   int
}

// L3ProbeScanStream discovers live hosts in routed (non-attached) subnets
// using normal L3 traffic from our real source IP - TCP connects plus a
// best-effort ICMP echo each. It never forges a source address, so it is
// indistinguishable from ordinary client traffic and does not trip
// DAI/port-security. All sends are globally rate-limited, and so are the ARP
// requests that subnets on this link take (askOnLink). Returns the set of
// alive IPs (MAC is unknowable across a router), and calls onAlive (when not
// nil) with each live IP as soon as it answers, once per IP, so the caller can
// list hosts while the rest of the subnets are still being probed. onAlive is
// called from several goroutines at once and must not block. Once ctx is done
// no further probe is sent and it returns what has answered so far.
func L3ProbeScanStream(ctx context.Context, subnets []*net.IPNet, localIP net.IP, timeout time.Duration, onAlive func(ip string)) map[string]bool {
	// Collect targets from remote subnets only (defensive: skip attached ones).
	var targets []net.IP
	for _, sn := range subnets {
		if localIP != nil && sn.Contains(localIP) {
			continue
		}
		targets = append(targets, netutil.ExpandCIDR(sn)...)
	}
	return probeL3(ctx, targets, timeout, onAlive, true)
}

// L3ProbeIPs probes a specific set of IPs for liveness via routed TCP connects
// and a best-effort ICMP echo each, from our real source IP. Used both for
// initial remote discovery and for cheap re-verification of known remote hosts.
// Once ctx is done no further probe is sent and it returns what has answered
// so far.
func L3ProbeIPs(ctx context.Context, targets []net.IP, timeout time.Duration) map[string]bool {
	return l3Probe(ctx, targets, timeout, nil)
}

func l3Probe(ctx context.Context, targets []net.IP, timeout time.Duration, onAlive func(ip string)) map[string]bool {
	return probeL3(ctx, targets, timeout, onAlive, false)
}

// probeL3 probes targets, leaving out the excluded addresses and those routed
// out of an interface other than the scan's. sweep is set for whole subnets,
// where most addresses are nobody's; it logs how many of the latter there were.
func probeL3(ctx context.Context, targets []net.IP, timeout time.Duration, onAlive func(ip string), sweep bool) map[string]bool {
	targets = netutil.FilterExcluded(targets)
	targets, off, via := netutil.FilterOffInterface(targets)
	if sweep && len(off) > 0 {
		logx.Infof("L3 probe skips %d addresses routed out of %s, not %s", len(off), via, netutil.ScanInterface())
	}
	alive := make(map[string]bool)
	if len(targets) == 0 {
		return alive
	}
	// Only replies to our own probes count: the raw ICMP socket also gets
	// the echo replies of every other ping on this host (monitoring agents,
	// health checks), which would otherwise become hosts.
	targetSet := make(map[string]bool, len(targets))
	for _, ip := range targets {
		targetSet[ip.String()] = true
	}
	var mu sync.Mutex
	// probing holds the cancel of the port probes running on each address, so
	// an answer from any source, ICMP or TCP, stops the port goroutines of
	// that address still waiting for a token.
	probing := make(map[string]*addrProbe)
	markAlive := func(ip string) {
		mu.Lock()
		first := !alive[ip]
		alive[ip] = true
		p := probing[ip]
		mu.Unlock()
		if p != nil {
			p.cancel()
		}
		if first && onAlive != nil {
			onAlive(ip)
		}
	}

	ping, stopICMP := icmpStart(targetSet, markAlive)

	// A worker pool over the addresses, and on each address the ping and all
	// the TCP ports at once. Most addresses of a routed subnet are empty and
	// answer nothing, so trying the ports one after another spent the timeout
	// fifteen times an address and kept the probe well under the rate it may
	// use. Every probe still takes a token of the global limit, and once a
	// port or the ping answers the rest are given up.
	//
	// The ping goes along with the ports of its address, not in a sweep of
	// its own: on this link the kernel keeps an entry in its neighbour table,
	// which has room for about a thousand, for every address being tried, and
	// a sweep adds hundreds to those of the workers.
	tcpTimeout := 1 * time.Second
	type job struct {
		ip   net.IP
		done func() // lets go of its neighbour entry
	}
	jobs := make(chan job)
	var wg sync.WaitGroup
	workers := 64
	isAlive := func(ip string) bool {
		mu.Lock()
		defer mu.Unlock()
		return alive[ip]
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				ip := j.ip
				ipStr := ip.String()
				mu.Lock()
				if alive[ipStr] || ctx.Err() != nil || netutil.LeftScan(ip) {
					mu.Unlock()
					j.done()
					continue
				}
				p := probing[ipStr]
				if p == nil {
					p = &addrProbe{}
					p.ctx, p.cancel = context.WithCancel(ctx)
					probing[ipStr] = p
				}
				p.refs++
				mu.Unlock()
				var ports sync.WaitGroup
				if ping != nil {
					ports.Add(1)
					go func() {
						defer ports.Done()
						if probeAcquire(p.ctx) == nil && !isAlive(ipStr) && !netutil.Excluded(ip) {
							ping(p.ctx, ip)
						}
					}()
				}
				for _, port := range l3ProbePorts {
					ports.Add(1)
					go func(port int) {
						defer ports.Done()
						if probeAcquire(p.ctx) != nil || isAlive(ipStr) || netutil.Excluded(ip) {
							return
						}
						conn, err := l3Dial(p.ctx, net.JoinHostPort(ipStr, strconv.Itoa(port)), tcpTimeout)
						if err == nil {
							conn.Close()
							markAlive(ipStr)
							return
						}
						// A refused connection still proves the host is alive.
						if strings.Contains(err.Error(), "refused") {
							markAlive(ipStr)
						}
					}(port)
				}
				ports.Wait()
				j.done()
				mu.Lock()
				p.refs--
				last := p.refs == 0
				if last {
					delete(probing, ipStr)
				}
				mu.Unlock()
				if last {
					p.cancel()
				}
			}
		}()
	}
	probed := func() []net.IP {
		mu.Lock()
		defer mu.Unlock()
		ips := make([]net.IP, 0, len(probing)+l3Chunk)
		for ip := range probing {
			ips = append(ips, net.ParseIP(ip))
		}
		return ips
	}
	room := netutil.NeighborWait{What: "L3 probe"}
	feed := func(ips []net.IP, before func(net.IP)) bool {
		for i, ip := range ips {
			if i%l3Chunk == 0 {
				l3Wait(&room, ctx, ips[i:min(i+l3Chunk, len(ips))], probed)
			}
			done := netutil.HoldNeighbors(ip)
			before(ip)
			select {
			case jobs <- job{ip, done}:
			case <-ctx.Done():
				done()
				return false
			}
		}
		return true
	}
	// Those on this link are asked for over ARP while the others are probed.
	dev := netutil.ScanInterface()
	var onLink, srcs, others []net.IP
	if dev == "" {
		others = targets
	} else {
		for i, src := range onLinkSources(targets, dev) {
			if src != nil {
				onLink, srcs = append(onLink, targets[i]), append(srcs, src)
			} else {
				others = append(others, targets[i])
			}
		}
	}
	found := make(chan net.IP, len(onLink))
	go func() {
		defer close(found)
		askOnLink(ctx, dev, onLink, srcs, sweep, func(ip net.IP) { found <- ip })
	}()
	going := feed(others, func(net.IP) {})
	for ip := range found {
		next := []net.IP{ip}
		for len(next) < l3Chunk && len(found) > 0 {
			next = append(next, <-found)
		}
		going = going && feed(next, func(ip net.IP) { paceKernelARP(ip, dev) })
	}
	close(jobs)
	if room.Waited > time.Second {
		logx.Infof("L3 probe waited %v in all for room in the kernel's neighbour table", room.Waited.Round(time.Millisecond))
	}
	wg.Wait()
	stopICMP(ctx, timeout)

	return alive
}

// startICMP opens the raw socket for pings and marks the addresses of
// targetSet that reply alive. ping sends one to ip, and stop returns once the
// replies had timeout to arrive or ctx is done. Without raw-socket privilege
// ping is nil.
func startICMP(targetSet map[string]bool, markAlive func(ip string)) (ping func(ctx context.Context, ip net.IP), stop func(ctx context.Context, timeout time.Duration)) {
	c, err := icmpListen()
	if err != nil {
		return nil, func(context.Context, time.Duration) {}
	}
	id := os.Getpid() & 0xffff

	// Reader: mark echo-reply sources alive until icmpDone.
	icmpDone := make(chan struct{})
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		buf := make([]byte, 1500)
		for {
			select {
			case <-icmpDone:
				return
			default:
			}
			c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			n, peer, err := c.ReadFrom(buf)
			if err != nil {
				continue
			}
			m, err := icmp.ParseMessage(1, buf[:n]) // 1 = ICMPv4
			if err != nil {
				continue
			}
			if m.Type != ipv4.ICMPTypeEchoReply {
				continue
			}
			if echo, ok := m.Body.(*icmp.Echo); !ok || echo.ID != id {
				continue
			}
			if ipAddr, ok := peer.(*net.IPAddr); ok && targetSet[ipAddr.IP.String()] {
				markAlive(ipAddr.IP.String())
			}
		}
	}()

	var seq atomic.Uint32
	ping = func(ctx context.Context, ip net.IP) {
		wm := icmp.Message{
			Type: ipv4.ICMPTypeEcho, Code: 0,
			Body: &icmp.Echo{ID: id, Seq: int(seq.Add(1)-1) & 0xffff, Data: []byte("net-finder")},
		}
		b, err := wm.Marshal(nil)
		if err != nil {
			return
		}
		// A ping to an address on this link that nobody has stays in the
		// socket's send buffer until the kernel gives up resolving it, three
		// seconds. A few hundred of them fill the buffer, and the kernel
		// refuses the next ping rather than make it wait.
		for {
			_, err := c.WriteTo(b, &net.IPAddr{IP: ip})
			if !errors.Is(err, syscall.ENOBUFS) || !sleepContext(ctx, pingRetryWait) {
				return
			}
		}
	}
	return ping, func(ctx context.Context, timeout time.Duration) {
		sleepContext(ctx, timeout)
		close(icmpDone)
		<-readerDone
		c.Close()
	}
}
