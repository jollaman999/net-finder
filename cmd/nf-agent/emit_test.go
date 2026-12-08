package main

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"net-finder/internal/agentproto"
)

func readEvents(t *testing.T, buf *bytes.Buffer) []agentproto.Event {
	t.Helper()
	var out []agentproto.Event
	sc := agentproto.NewScanner(buf)
	for sc.Scan() {
		e, err := agentproto.ParseEvent(sc.Bytes())
		if err != nil {
			t.Fatalf("%q: %v", sc.Text(), err)
		}
		out = append(out, e)
	}
	return out
}

func types(evs []agentproto.Event) string {
	var s []string
	for _, e := range evs {
		s = append(s, e.Type)
	}
	return strings.Join(s, ",")
}

// Before the Config only the hello goes out; errors wait for it and
// anything else is dropped. Nothing follows done.
func TestEmitterWaitsForConfig(t *testing.T) {
	var buf bytes.Buffer
	e := newEmitter(&buf)
	e.send(agentproto.Event{Type: agentproto.TypeHello, Hello: &agentproto.Hello{Version: agentproto.Version}})
	e.errorf("removing the program file: %s", "denied")
	e.send(agentproto.Event{Type: agentproto.TypeIface, Iface: &agentproto.Iface{Name: "eth0"}})
	if e.host(agentproto.Host{IP: "192.0.2.5", Via: agentproto.ViaNeigh}) {
		t.Fatal("host written before the Config")
	}
	if got := types(readEvents(t, &buf)); got != "hello" {
		t.Fatalf("before the Config: %s", got)
	}
	e.start()
	e.host(agentproto.Host{IP: "192.0.2.5", Via: agentproto.ViaNeigh})
	e.finish()
	e.errorf("late")
	evs := readEvents(t, &buf)
	if got := types(evs); got != "error,host,done" {
		t.Fatalf("after the Config: %s", got)
	}
	if evs[0].Message != "removing the program file: denied" {
		t.Fatalf("held error: %q", evs[0].Message)
	}
}

// The alive event goes out only between the Config and done.
func TestEmitterAlive(t *testing.T) {
	var buf bytes.Buffer
	e := newEmitter(&buf)
	e.alive()
	if got := types(readEvents(t, &buf)); got != "" {
		t.Fatalf("before the Config: %s", got)
	}
	e.start()
	e.alive()
	e.alive()
	e.finish()
	e.alive()
	evs := readEvents(t, &buf)
	if got := types(evs); got != "alive,alive,done" {
		t.Fatalf("events: %s", got)
	}
	if evs[0].Hello != nil || evs[0].Host != nil || evs[0].Iface != nil || evs[0].Message != "" {
		t.Fatalf("alive carries something: %+v", evs[0])
	}
}

func TestEmitterHostRepeats(t *testing.T) {
	var buf bytes.Buffer
	e := newEmitter(&buf)
	now := time.Unix(1000, 0)
	e.now = func() time.Time { return now }
	e.start()
	h := agentproto.Host{IP: "192.0.2.5", MAC: "02:00:00:00:00:0a", Iface: "eth0", Via: agentproto.ViaNeigh, OnLink: true}
	if !e.host(h) {
		t.Fatal("first sighting not written")
	}
	h.Via = agentproto.ViaARP
	if e.host(h) {
		t.Fatal("the same host by another way written again")
	}
	named := h
	named.Name = "pc"
	if !e.host(named) {
		t.Fatal("a name learned not written")
	}
	now = now.Add(resendAfter - time.Second)
	e.prune()
	if e.host(h) {
		t.Fatal("written again before resendAfter")
	}
	now = now.Add(time.Second)
	if !e.host(h) {
		t.Fatal("not written again after resendAfter")
	}
	if n := len(readEvents(t, &buf)); n != 3 {
		t.Fatalf("%d events", n)
	}
}

func TestParseProcARP(t *testing.T) {
	text := `IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         02:00:00:00:00:01     *        eth0
192.0.2.9        0x1         0x0         00:00:00:00:00:00     *        eth0
198.51.100.7     0x1         0x6         02:00:00:00:00:07     *        br0
`
	got := parseProcARP(strings.NewReader(text))
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if got[0].IP.String() != "192.0.2.1" || got[0].MAC.String() != "02:00:00:00:00:01" || got[0].Dev != "eth0" {
		t.Fatalf("first: %+v", got[0])
	}
	if got[1].IP.String() != "198.51.100.7" || got[1].Dev != "br0" {
		t.Fatalf("second: %+v", got[1])
	}
}

func TestIfaceSetOnLink(t *testing.T) {
	_, n4, _ := net.ParseCIDR("192.0.2.0/24")
	n4.IP = net.ParseIP("192.0.2.10").To4()
	_, n6, _ := net.ParseCIDR("2001:db8::/64")
	n6.IP = net.ParseIP("2001:db8::10")
	_, other, _ := net.ParseCIDR("198.51.100.0/24")
	other.IP = net.ParseIP("198.51.100.1").To4()
	s := newIfaceSet([]ifaceInfo{
		{Name: "eth0", Index: 2, MAC: macA, Nets: []*net.IPNet{n4, n6}},
		{Name: "eth1", Index: 3, MAC: macB, Nets: []*net.IPNet{other}},
	})
	for _, c := range []struct {
		ip, dev string
		on      bool
	}{
		{"192.0.2.77", "eth0", true},
		{"203.0.113.5", "eth0", false},
		{"198.51.100.9", "eth0", false}, // another interface's subnet
		{"198.51.100.9", "", true},      // no interface given: any of them
		{"2001:db8::77", "eth0", true},
		{"fe80::77", "eth0", true},
		{"fe80::77", "", false},
	} {
		if got := s.onLink(net.ParseIP(c.ip), c.dev); got != c.on {
			t.Errorf("onLink(%s, %q) = %v", c.ip, c.dev, got)
		}
	}
	if !s.own["192.0.2.10"] || s.own["192.0.2.77"] {
		t.Fatalf("own: %v", s.own)
	}
	evs := s.events()
	if len(evs) != 2 || evs[0].Iface.Addrs[0] != "192.0.2.10/24" || evs[0].Iface.MAC != macA.String() {
		t.Fatalf("events: %+v", evs[0].Iface)
	}
}
