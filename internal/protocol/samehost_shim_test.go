package protocol

import (
	"net"

	"net-finder/internal/samehost"
)

// The frame helpers the same-host tests build their frames with, which
// moved to internal/samehost.

type tcpReply struct {
	srcMAC  net.HardwareAddr
	src     net.IP
	srcPort uint16
	dstPort uint16
	ack     uint32
	flags   byte
	tsval   uint32
	hasTS   bool
}

func parseTCPReply(data []byte) (tcpReply, bool) {
	r, ok := samehost.ParseReply(data)
	return tcpReply{
		srcMAC: r.SrcMAC, src: r.Src, srcPort: r.SrcPort, dstPort: r.DstPort,
		ack: r.Ack, flags: r.Flags, tsval: r.TSval, hasTS: r.HasTS,
	}, ok
}

func buildSYNTS(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, tsval uint32, buf []byte) []byte {
	return samehost.BuildSYNTS(srcIP, dstIP, srcPort, dstPort, seq, tsval, buf)
}

func buildRST(srcIP, dstIP net.IP, srcPort, dstPort uint16, seq uint32, buf []byte) []byte {
	return samehost.BuildRST(srcIP, dstIP, srcPort, dstPort, seq, buf)
}

func ipv4Frame(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, tcp []byte) []byte {
	return samehost.Frame(srcMAC, dstMAC, srcIP, dstIP, tcp)
}

func sameHostCandidates(known []int) []int { return samehost.Candidates(known) }
