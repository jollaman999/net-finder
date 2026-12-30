package protocol

import (
	"net"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"

	"net-finder/internal/netutil"
)

// Without IP_RECVERR a SYN the interface's queue dropped counts as sent.
func TestIPv4SendSocketReportsDrops(t *testing.T) {
	fd, err := openRawSend(syscall.AF_INET, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
	if err != nil {
		t.Skipf("no raw socket: %v", err)
	}
	defer syscall.Close(fd)
	if v, err := syscall.GetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_RECVERR); err != nil || v != 1 {
		t.Errorf("IP_RECVERR = %d, %v, want 1", v, err)
	}
}

// SYNs to hosts that do not answer ARP do not keep those to another host
// from going out. It needs root and the ip command, and runs in a network
// namespace of its own or a container without a network.
func TestSilentHostsDoNotBlockOthers(t *testing.T) {
	// Never unlocked: the thread is in the other namespace and ends with
	// the test.
	runtime.LockOSThread()
	if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
		// A container without a network will do as it is.
		if ifis, _ := net.Interfaces(); len(ifis) != 1 {
			t.Skipf("no network namespace: %v", err)
		}
	}
	for _, args := range []string{
		"link add v0 type veth peer name v1",
		"link set v1 up",
		"link set v0 up",
		"addr add 192.0.2.1/24 dev v0",
		"-6 addr add 2001:db8::1/64 dev v0 nodad",
		"neigh replace 192.0.2.100 lladdr 02:00:00:00:00:01 nud permanent dev v0",
		"-6 neigh replace 2001:db8::100 lladdr 02:00:00:00:00:01 nud permanent dev v0",
		"route add 198.51.100.0/24 via 192.0.2.100",
		"-6 route add 2001:db8:1::/64 via 2001:db8::100",
	} {
		if out, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput(); err != nil {
			t.Skipf("ip %s: %v %s", args, err, out)
		}
	}
	for _, c := range []struct{ src, routed, link, gateway string }{
		{"192.0.2.1", "198.51.100.7", "192.0.2.11", "192.0.2.100"},
		{"2001:db8::1", "2001:db8:1::7", "2001:db8::11", "2001:db8::100"},
	} {
		got := netutil.NextHops([]net.IP{net.ParseIP(c.routed), net.ParseIP(c.link)}, net.ParseIP(c.src), 0)
		if want := []string{c.gateway, c.link}; !slices.Equal(got, want) {
			t.Errorf("next hops from %s: %v, want %v", c.src, got, want)
		}
	}
	netutil.SetSYNScanRate(0)
	ports := make([]int, 2000)
	for i := range ports {
		ports[i] = i + 1
	}
	for _, c := range []struct {
		family      int
		src, prefix string
	}{{syscall.AF_INET, "192.0.2.1", "192.0.2."}, {syscall.AF_INET6, "2001:db8::1", "2001:db8::"}} {
		sent := 0
		old := sendtoFn
		sendtoFn = func(fd int, seg []byte, flags int, to syscall.Sockaddr) error {
			err := syscall.Sendto(fd, seg, flags, to)
			if err == nil {
				sent++
			}
			return err
		}
		var hosts []net.IP
		for _, h := range []string{"11", "12", "13", "14", "15", "100"} {
			hosts = append(hosts, net.ParseIP(c.prefix+h))
		}
		if c.family == syscall.AF_INET {
			src := net.ParseIP(c.src).To4()
			fd, err := openRawSend(c.family, &syscall.SockaddrInet4{Addr: [4]byte(src)})
			if err != nil {
				t.Errorf("send socket: %v", err)
				return
			}
			sendSYNv4(fd, src, hosts, ports, nil)
			syscall.Close(fd)
		} else {
			g := &v6SendGroup{src: net.ParseIP(c.src)}
			for _, h := range hosts {
				g.hosts = append(g.hosts, [16]byte(h))
			}
			snd, err := openSYNv6([]*v6SendGroup{g})
			if err != nil {
				t.Errorf("send socket: %v", err)
				return
			}
			snd.send(ports, nil)
			snd.close()
		}
		sendtoFn = old
		if want := len(hosts) * len(ports); sent != want {
			t.Errorf("%s: %d of %d SYNs sent with 5 of %d hosts silent, want all", c.src, sent, want, len(hosts))
		}
	}
}
