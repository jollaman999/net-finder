package protocol

import (
	"errors"
	"net"
	"os"
	"reflect"
	"syscall"
	"testing"
	"time"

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

// Without a raw socket (not root, no CAP_NET_RAW) the scan cannot run: it
// says so with an error naming every target, rather than an empty result
// that reads as no open port anywhere.
func TestSYNScanWithoutRawSocketReturnsError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the raw socket has to fail: run as a user other than root")
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Skip(err)
	}
	stop := make(chan struct{})
	close(stop)

	v4 := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")}
	open, err := SYNScanIPv4(lo, net.ParseIP("127.0.0.1"), v4, []int{22}, time.Millisecond, stop)
	var se *SYNScanError
	if !errors.As(err, &se) {
		t.Fatalf("IPv4: err = %v, want a *SYNScanError", err)
	}
	if want := []string{"192.0.2.1", "192.0.2.2"}; !reflect.DeepEqual(se.Hosts, want) {
		t.Errorf("IPv4: failed hosts %v, want %v", se.Hosts, want)
	}
	if len(open) != 0 {
		t.Errorf("IPv4: open ports %v, want none", open)
	}

	v6 := []net.IP{net.ParseIP("2001:db8::1"), net.ParseIP("fe80::1")}
	open, err = SYNScanIPv6(lo, net.ParseIP("2001:db8::ff"), net.ParseIP("fe80::ff"), v6, []int{22}, time.Millisecond, stop)
	if !errors.As(err, &se) {
		t.Fatalf("IPv6: err = %v, want a *SYNScanError", err)
	}
	if want := []string{"2001:db8::1", "fe80::1"}; !reflect.DeepEqual(se.Hosts, want) {
		t.Errorf("IPv6: failed hosts %v, want %v", se.Hosts, want)
	}
	if len(open) != 0 {
		t.Errorf("IPv6: open ports %v, want none", open)
	}
}

// fakeRawSend replaces the send socket with /dev/null, refused for the
// sources in refuse. It is restored when the test ends.
func fakeRawSend(t *testing.T, refuse ...net.IP) {
	t.Helper()
	old := openRawSendFn
	openRawSendFn = func(_ int, src syscall.Sockaddr) (int, error) {
		if sa, ok := src.(*syscall.SockaddrInet6); ok {
			for _, ip := range refuse {
				if net.IP(sa.Addr[:]).Equal(ip) {
					return -1, syscall.EADDRNOTAVAIL
				}
			}
		}
		return syscall.Open(os.DevNull, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	}
	t.Cleanup(func() { openRawSendFn = old })
}

// When the socket of one source address cannot be opened, the targets of
// the other are still sent to, and the error names only the left-out ones.
func TestOpenSYNv6LeavesOutAFailedGroup(t *testing.T) {
	linkLocalSrc := net.ParseIP("fe80::ff")
	fakeRawSend(t, linkLocalSrc)
	addr := func(s string) (a [16]byte) {
		copy(a[:], net.ParseIP(s).To16())
		return a
	}
	linkLocal := &v6SendGroup{src: linkLocalSrc, zone: 1, hosts: [][16]byte{addr("fe80::1"), addr("fe80::2")}}
	global := &v6SendGroup{src: net.ParseIP("2001:db8::ff"), hosts: [][16]byte{addr("2001:db8::1")}}

	snd, err := openSYNv6([]*v6SendGroup{linkLocal, global})
	defer snd.close()
	var se *SYNScanError
	if !errors.As(err, &se) {
		t.Fatalf("err = %v, want a *SYNScanError", err)
	}
	if want := []string{"fe80::1", "fe80::2"}; !reflect.DeepEqual(se.Hosts, want) {
		t.Errorf("failed hosts %v, want %v", se.Hosts, want)
	}
	if !errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Errorf("err = %v, want it to wrap EADDRNOTAVAIL", err)
	}
	var sending []string
	for _, ip := range snd.hosts {
		sending = append(sending, ip.String())
	}
	if want := []string{"2001:db8::1"}; !reflect.DeepEqual(sending, want) {
		t.Errorf("sending to %v, want %v", sending, want)
	}

	snd2, err := openSYNv6([]*v6SendGroup{global})
	defer snd2.close()
	if err != nil || len(snd2.hosts) != 1 {
		t.Errorf("with every socket open: err = %v, %d targets, want nil and 1", err, len(snd2.hosts))
	}
}
