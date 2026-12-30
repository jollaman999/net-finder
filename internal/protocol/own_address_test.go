package protocol

import (
	"net"
	"testing"
)

// The request for our own address is a probe without a sender address, which
// another device using it answers.
func TestAskingForOurOwnAddress(t *testing.T) {
	own, other := net.IPv4(192, 0, 2, 5).To4(), net.IPv4(192, 0, 2, 9)
	if got := askingFrom(own, net.IPv4(192, 0, 2, 5)); !got.Equal(net.IPv4zero) {
		t.Errorf("asked from %v for our own address", got)
	}
	if got := askingFrom(own, other); !got.Equal(own) {
		t.Errorf("asked from %v for another", got)
	}
}

// The ARP our own kernel sends from the address does not stand for the answer
// of another device: it was then not asked, and the conflict was taken for
// resolved.
func TestOwnARPIsNoAnswer(t *testing.T) {
	ours, synthetic, other := net.HardwareAddr{2, 0, 0, 0, 0, 1}, net.HardwareAddr{2, 0, 0, 0, 0, 2}, net.HardwareAddr{2, 0, 0, 0, 0, 3}
	ip := net.IPv4(192, 0, 2, 5)
	res := NewARPResult()
	check := func(when string, want bool) {
		t.Helper()
		if got := res.heardFromOther(ip, synthetic, ours); got != want {
			t.Errorf("%s: heard from another device: %v, want %v", when, got, want)
		}
	}
	check("nothing", false)
	res.Add(ip, ours)
	res.Add(ip, synthetic)
	check("only ourselves", false)
	res.Add(net.IPv4(192, 0, 2, 6), other)
	check("another at another address", false)
	res.Add(ip, other)
	check("another there too", true)
}
