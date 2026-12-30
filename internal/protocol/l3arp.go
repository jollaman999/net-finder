package protocol

import (
	"context"
	"net"
	"sync"
	"time"

	"net-finder/internal/netutil"
)

// onLinkRounds is how often the L3 probe asks an address over ARP, as often
// as the kernel does.
const onLinkRounds = 3

// onLinkWait is how long an answer of a round is waited for. The kernel waits
// as long. A variable so tests need not wait.
var onLinkWait = time.Second

// Replaced in tests.
var (
	onLinkSources = netutil.OnLinkSources
	onLinkHeard   = netutil.Heard
	paceKernelARP = netutil.PaceKernelARP
	openOnLink    = openOnLinkARP
)

// openOnLinkARP opens the ARP of askOnLink on dev. What is heard ends up in
// netutil.Heard.
func openOnLinkARP(dev string) (ask func(src, ip net.IP), stop func(), err error) {
	iface, err := net.InterfaceByName(dev)
	if err != nil {
		return nil, nil, err
	}
	sock, err := netutil.NewRawSocket(dev)
	if err != nil {
		return nil, nil, err
	}
	if err := sock.SetBPFFilter(netutil.BPFFilterARP()); err != nil {
		sock.Close()
		return nil, nil, err
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		readARPResponses(sock, NewARPResult(), done)
	}()
	ask = func(src, ip net.IP) { _ = sendARPRequest(sock, iface, src, iface.HardwareAddr, ip) }
	return ask, func() { close(done); wg.Wait(); sock.Close() }, nil
}

// askOnLink passes to found those of ips, addresses reached over dev without
// a gateway, that are there to be probed. The kernel would ask for each of
// them over ARP as the first probe goes out, three times where nobody
// answers, and with 64 addresses probed at a time that is far beyond
// -arp-rate. So they are asked here, a token each, from the same address
// (srcs), and one that does not answer is not probed: the kernel could not
// have sent to it either. An address heard a short while ago, by the MAC
// harvest for one, is not asked again.
//
// With sweep set, ips are whole subnets: an address is then asked again only
// where another one of its /24 answered, as the harvest does it.
func askOnLink(ctx context.Context, dev string, ips, srcs []net.IP, sweep bool, found func(net.IP)) {
	type target struct{ ip, src net.IP }
	var quiet []target
	for i, ip := range ips {
		if onLinkHeard(ip) {
			found(ip)
		} else {
			quiet = append(quiet, target{ip, srcs[i]})
		}
	}
	if len(quiet) == 0 {
		return
	}
	ask, stop, err := openOnLink(dev)
	if err != nil {
		for _, t := range quiet {
			found(t.ip)
		}
		return
	}
	defer stop()
	net24 := func(ip net.IP) [3]byte { return [3]byte(ip.To4()) }
	answered := make(map[[3]byte]bool)
	for round := 0; round < onLinkRounds && len(quiet) > 0; round++ {
		if round > 0 && sweep {
			var again []target
			for _, t := range quiet {
				if answered[net24(t.ip)] {
					again = append(again, t)
				}
			}
			quiet = again
		}
		take := func(asked int) {
			kept := quiet[:0:0]
			for i, t := range quiet {
				if i < asked && onLinkHeard(t.ip) {
					answered[net24(t.ip)] = true
					found(t.ip)
				} else {
					kept = append(kept, t)
				}
			}
			quiet = kept
		}
		// Those that answer are taken from the front, so what is left to
		// ask in this round is the last part of quiet.
		for left := len(quiet); left > 0; {
			from := len(quiet) - left
			next := quiet[from : from+min(l3Chunk, left)]
			for _, t := range next {
				if !sendEach(ctx, []net.IP{t.ip}, func(ip net.IP) { ask(t.src, ip) }) {
					return
				}
			}
			left -= len(next)
			take(from + len(next))
		}
		if len(quiet) == 0 || !sleepContext(ctx, onLinkWait) {
			return
		}
		take(len(quiet))
	}
}
