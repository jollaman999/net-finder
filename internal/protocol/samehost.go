package protocol

import (
	"fmt"
	"net"

	"net-finder/internal/netutil"
	"net-finder/internal/samehost"
)

// Same-host check: when several MACs answer ARP for one IPv4 address, tell
// whether they are NICs of one machine or different machines by asking each
// MAC directly. The check itself is internal/samehost, which nf-agent runs on
// the links of an SSH target as well; this file runs it on the scan
// interface, under the global exclusion list and SYN-scan rate limit.

// Verdicts of the same-host check.
const (
	SameHostSame      = samehost.Same
	SameHostDifferent = samehost.Different
	SameHostUnknown   = samehost.Unknown
)

// SameHostPorts are the ports tried, in order, after the known open ports.
var SameHostPorts = samehost.Ports

// TSSample is one SYN-ACK's TCP timestamp and when it was read.
type TSSample samehost.Sample

// SameHostResult is the outcome of CheckSameHost.
type SameHostResult = samehost.Result

// JudgeSameHost decides from the timestamps each MAC answered with whether
// the MACs in macs are one machine (samehost.Judge).
func JudgeSameHost(macs []string, samples map[string][]TSSample) (verdict, note string) {
	in := make(map[string][]samehost.Sample, len(samples))
	for m, ss := range samples {
		for _, s := range ss {
			in[m] = append(in[m], samehost.Sample(s))
		}
	}
	return samehost.Judge(macs, in)
}

// sameHostSocket is the socket a check sends its frames on and reads the
// replies from.
type sameHostSocket = samehost.Socket

// openSameHostSocket opens an AF_PACKET socket on the interface that reads
// only TCP segments from dst. Tests replace it.
var openSameHostSocket = func(ifname string, dst net.IP) (sameHostSocket, error) {
	sock, err := netutil.NewRawSocket(ifname)
	if err != nil {
		return nil, fmt.Errorf("raw socket: %w", err)
	}
	if err := sock.SetBPFFilter(samehost.FilterFrom(dst)); err != nil {
		sock.Close()
		return nil, fmt.Errorf("packet filter: %w", err)
	}
	return sock, nil
}

func excludedHost(ip net.IP, mac net.HardwareAddr) bool {
	return netutil.ExcludedHost(ip.String(), mac.String()) || netutil.LeftScan(ip)
}

// SameHostSkip says why no probe may be sent to mac for ip, or returns ""
// when one may: mac is not a unicast address (the group bit is set, or it is
// all zeros), or the address or the MAC is on the scan exclusion list.
func SameHostSkip(ip net.IP, mac net.HardwareAddr) string {
	return samehost.Skip(ip, mac, excludedHost)
}

// SameHostSendable returns the indexes of the MACs in macs a probe may be
// sent to (SameHostSkip), and why the check cannot be made when fewer than
// two are left, or "".
func SameHostSendable(ip net.IP, macs []net.HardwareAddr) (send []int, why string) {
	return samehost.Sendable(ip, macs, excludedHost)
}

// CheckSameHost asks each MAC in macs, all of which answered ARP for dst on
// the link of iface, for a SYN-ACK on an open port and judges from their TCP
// timestamps whether they are one machine (samehost.Prober.Check).
// knownPorts are tried before SameHostPorts. srcIP and srcMAC are the
// interface's own. Every SYN waits for the SYN-scan rate limit.
func CheckSameHost(iface *net.Interface, srcIP net.IP, srcMAC net.HardwareAddr, dst net.IP, macs []net.HardwareAddr, knownPorts []int, stop <-chan struct{}) SameHostResult {
	p := samehost.Prober{
		SrcIP:    srcIP,
		SrcMAC:   srcMAC,
		Excluded: excludedHost,
		Acquire: func() bool {
			netutil.SYNScanAcquire()
			return netutil.WaitSends(stop) && !netutil.SourceGone(srcIP)
		},
		AvoidPort: SYNScanSrcPort(),
	}
	if iface != nil {
		name := iface.Name
		p.Open = func(dst net.IP) (samehost.Socket, error) { return openSameHostSocket(name, dst) }
	}
	return p.Check(dst, macs, knownPorts, stop)
}
