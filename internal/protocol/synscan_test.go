package protocol

import (
	"net"
	"reflect"
	"testing"

	"net-finder/internal/netutil"
)

type synSend struct{ host, port int }

// The hosts of a batch take turns, one port each, so no single target gets
// the whole send rate while its 65535 ports go out.
func TestSendSYNRoundsTakesTurnsAcrossHosts(t *testing.T) {
	hosts := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.1"), net.ParseIP("2001:db8::1")}
	var got []synSend
	sendSYNRounds(hosts, []int{22, 80, 443}, nil, func(host, port int) {
		got = append(got, synSend{host, port})
	})
	want := []synSend{
		{0, 22}, {1, 22}, {2, 22},
		{0, 80}, {1, 80}, {2, 80},
		{0, 443}, {1, 443}, {2, 443},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sends = %v, want %v", got, want)
	}
}

// A host put on the exclusion list mid-scan gets no more SYNs; the others
// still get every port.
func TestSendSYNRoundsDropsAHostExcludedMidScan(t *testing.T) {
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })
	rules, err := netutil.ParseExcludeRules([]string{"198.51.100.1"})
	if err != nil {
		t.Fatal(err)
	}
	hosts := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.1")}
	ports := []int{1, 2, 3, 4}
	sent := map[int][]int{}
	sendSYNRounds(hosts, ports, nil, func(host, port int) {
		sent[host] = append(sent[host], port)
		if host == 1 && port == 2 {
			netutil.SetExcludeRules(rules)
		}
	})
	if want := []int{1, 2, 3, 4}; !reflect.DeepEqual(sent[0], want) {
		t.Errorf("first host got %v, want %v", sent[0], want)
	}
	if want := []int{1, 2}; !reflect.DeepEqual(sent[1], want) {
		t.Errorf("excluded host got %v, want %v", sent[1], want)
	}
}

// Closing stopCh ends the sending before the next SYN.
func TestSendSYNRoundsStopsWhenAsked(t *testing.T) {
	hosts := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")}
	stop := make(chan struct{})
	n := 0
	sendSYNRounds(hosts, []int{1, 2, 3}, stop, func(host, port int) {
		n++
		if n == 3 {
			close(stop)
		}
	})
	if n != 3 {
		t.Fatalf("sent %d SYNs after the stop at 3", n)
	}
}
