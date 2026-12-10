package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"net-finder/internal/agentproto"
)

// testAgent is an agent that does not start its background work, with
// one interface, eth0, at 192.0.2.10/24.
func testAgent(t *testing.T, root bool) (*agent, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	a := newAgent(newEmitter(&buf), root)
	a.started = true
	_, n, _ := net.ParseCIDR("192.0.2.0/24")
	n.IP = net.ParseIP("192.0.2.10").To4()
	a.ifs.Store(newIfaceSet([]ifaceInfo{{Name: "eth0", Index: 2, MAC: macA, Nets: []*net.IPNet{n}}}))
	t.Cleanup(func() {
		select {
		case <-a.done:
		default:
			close(a.done)
		}
	})
	return a, &buf
}

func TestExcludedFollowsConfig(t *testing.T) {
	a, buf := testAgent(t, true)
	target := net.ParseIP("192.0.2.20")
	if !a.excluded(target) {
		t.Fatal("something may be sent before any Config")
	}
	a.apply(agentproto.Config{Sweep: true, ARPRate: 10, Exclude: []string{"192.0.2.30", "02:00:00:00:00:0b"}})
	if a.excluded(target) {
		t.Fatal("an address no rule covers is excluded")
	}
	if !a.excluded(net.ParseIP("192.0.2.30")) {
		t.Fatal("an address rule is not kept")
	}
	byMAC := net.ParseIP("192.0.2.40")
	a.report(sighting{IP: byMAC, MAC: macB, Via: agentproto.ViaARP}, "eth0")
	if !a.excluded(byMAC) {
		t.Fatal("a MAC rule is not kept for the address it was seen at")
	}
	if !a.canSweep(a.cfg.Load()) {
		t.Fatal("cannot sweep with root, Sweep and a rate")
	}

	// A list that does not read stops all sending until one that does.
	a.apply(agentproto.Config{Sweep: true, ARPRate: 10, Exclude: []string{"not a rule"}})
	if !a.excluded(target) || a.canSweep(a.cfg.Load()) {
		t.Fatal("something may be sent under a list that does not read")
	}
	if !strings.Contains(buf.String(), `"type":"error"`) {
		t.Fatalf("no error for the bad list: %s", buf.String())
	}
	a.apply(agentproto.Config{Sweep: true, ARPRate: 10})
	if a.excluded(target) {
		t.Fatal("still excluded after a list that reads")
	}

	// A version from elsewhere is refused and changes nothing.
	a.apply(agentproto.Config{Version: agentproto.Version + 1, Exclude: []string{"192.0.2.20"}})
	if a.excluded(target) {
		t.Fatal("a Config of another version took effect")
	}
}

func TestCanSweepNeedsRootRateAndSweep(t *testing.T) {
	a, _ := testAgent(t, false)
	a.apply(agentproto.Config{Sweep: true, ARPRate: 10})
	if a.canSweep(a.cfg.Load()) {
		t.Fatal("sweeps without root")
	}
	r, _ := testAgent(t, true)
	r.apply(agentproto.Config{Sweep: true, ARPRate: 0})
	if r.canSweep(r.cfg.Load()) {
		t.Fatal("sweeps at rate 0")
	}
	r.apply(agentproto.Config{Sweep: false, ARPRate: 10})
	if r.canSweep(r.cfg.Load()) {
		t.Fatal("sweeps with Sweep off")
	}
}

func TestReport(t *testing.T) {
	a, buf := testAgent(t, true)
	a.apply(agentproto.Config{NameQueries: true})

	a.report(sighting{IP: net.ParseIP("192.0.2.10").To4(), MAC: macA, Via: agentproto.ViaARP}, "eth0")
	a.swept.Store("192.0.2.21", time.Now())
	a.report(sighting{IP: net.ParseIP("192.0.2.21").To4(), MAC: macB, Via: agentproto.ViaARP, Reply: true}, "eth0")
	a.report(sighting{IP: net.ParseIP("203.0.113.5").To4(), MAC: macB, Via: agentproto.ViaARP}, "eth0")

	evs := readEvents(t, buf)
	var hosts []agentproto.Host
	for _, e := range evs {
		if e.Type == agentproto.TypeHost {
			hosts = append(hosts, *e.Host)
		}
	}
	exp := []agentproto.Host{
		{IP: "192.0.2.21", MAC: macB.String(), Iface: "eth0", Via: agentproto.ViaSweep, OnLink: true},
		{IP: "203.0.113.5", MAC: macB.String(), Iface: "eth0", Via: agentproto.ViaARP, OnLink: false},
	}
	if len(hosts) != len(exp) || hosts[0] != exp[0] || hosts[1] != exp[1] {
		t.Fatalf("hosts:\n got  %+v\n want %+v", hosts, exp)
	}
	// The host on the subnet is queued for a name query, the one off it
	// is not, and asking again soon after queues nothing.
	if len(a.names) != 1 {
		t.Fatalf("%d name queries queued", len(a.names))
	}
	if q := <-a.names; q.ip.String() != "192.0.2.21" || q.dev != "eth0" {
		t.Fatalf("queued %v", q)
	}
	a.askName(net.ParseIP("192.0.2.21"), "eth0")
	if len(a.names) != 0 {
		t.Fatal("asked again within askAgain")
	}
}

// A host seen on an interface that only leads inside the target is not
// sent, whichever way it was seen.
func TestReportSkipsInternal(t *testing.T) {
	a, buf := testAgent(t, false)
	a.apply(agentproto.Config{})
	s := newIfaceSet(a.ifs.Load().list)
	s.internal["br-test"] = true
	a.ifs.Store(s)
	a.report(sighting{IP: net.ParseIP("203.0.113.2").To4(), MAC: macB, Via: agentproto.ViaNeigh}, "br-test")
	a.report(sighting{IP: net.ParseIP("2001:db8::2"), MAC: macB, Via: agentproto.ViaNDP}, "br-test")
	a.report(sighting{IP: net.ParseIP("192.0.2.20").To4(), MAC: macB, Via: agentproto.ViaNeigh}, "eth0")
	var got []string
	for _, e := range readEvents(t, buf) {
		if e.Type == agentproto.TypeHost {
			got = append(got, e.Host.IP+"@"+e.Host.Iface)
		}
	}
	if strings.Join(got, ",") != "192.0.2.20@eth0" {
		t.Fatalf("hosts sent: %v", got)
	}
}

// readIfaces leaves out an interface sysfs shows as a bridge with no port
// that leads out, and a port of such a bridge, and names the bridge in
// internal with its port. The test makes the first interface that is up here such a
// bridge and the second one its port.
func TestReadIfacesSkipsInternal(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var up []string
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagLoopback == 0 && ifi.Flags&net.FlagUp != 0 {
			up = append(up, ifi.Name)
		}
	}
	if len(up) < 2 {
		t.Skip("fewer than two interfaces up here")
	}
	br, port := up[0], up[1]
	root := t.TempDir()
	for _, d := range []string{br + "/bridge", br + "/brif/" + port, port + "/brport"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../"+br, filepath.Join(root, port, "master")); err != nil {
		t.Fatal(err)
	}
	old := sysNet
	sysNet = root
	t.Cleanup(func() { sysNet = old })

	s, err := readIfaces()
	if err != nil {
		t.Fatal(err)
	}
	// The port is named too, so that a neighbour entry on it is not sent.
	if !s.internal[br] || !s.internal[port] {
		t.Fatalf("internal: %v", s.internal)
	}
	for _, e := range s.events() {
		if e.Iface.Name == br || e.Iface.Name == port {
			t.Fatalf("%s told as an interface", e.Iface.Name)
		}
	}
}

// The first Config line starts the work; a line that does not read is an
// error, and done ends the output.
func TestRunReadsConfigLines(t *testing.T) {
	a, buf := testAgent(t, false)
	a.run(strings.NewReader("{\"ARPRate\":0,\"Sweep\":false}\n\nnot json\n"))
	a.out.finish()
	evs := readEvents(t, buf)
	if got := types(evs); got != "error,done" {
		t.Fatalf("events: %s", got)
	}
	if a.cfg.Load() == nil {
		t.Fatal("no Config in effect")
	}
	select {
	case <-a.done:
	default:
		t.Fatal("not ended when the input closed")
	}
}

func rtattr(typ uint16, v []byte) []byte {
	l := unix.SizeofRtAttr + len(v)
	b := make([]byte, 4)
	binary.NativeEndian.PutUint16(b[0:2], uint16(l))
	binary.NativeEndian.PutUint16(b[2:4], typ)
	b = append(b, v...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func ndmsg(family byte, index int32, state uint16, attrs ...[]byte) []byte {
	b := make([]byte, unix.SizeofNdMsg)
	b[0] = family
	binary.NativeEndian.PutUint32(b[4:8], uint32(index))
	binary.NativeEndian.PutUint16(b[8:10], state)
	for _, a := range attrs {
		b = append(b, a...)
	}
	return b
}

func TestParseNeighMsg(t *testing.T) {
	dst := net.ParseIP("2001:db8::7").To16()
	e, ok := parseNeighMsg(ndmsg(unix.AF_INET6, 2, unix.NUD_REACHABLE, rtattr(unix.NDA_DST, dst), rtattr(unix.NDA_LLADDR, macB)))
	if !ok || e.IP.String() != "2001:db8::7" || e.MAC.String() != macB.String() || e.Index != 2 {
		t.Fatalf("reachable: %+v %v", e, ok)
	}
	if _, ok := parseNeighMsg(ndmsg(unix.AF_INET6, 2, unix.NUD_FAILED, rtattr(unix.NDA_DST, dst), rtattr(unix.NDA_LLADDR, macB))); ok {
		t.Fatal("failed entry taken")
	}
	if _, ok := parseNeighMsg(ndmsg(unix.AF_INET6, 2, unix.NUD_STALE, rtattr(unix.NDA_DST, dst))); ok {
		t.Fatal("entry with no MAC taken")
	}
	if _, ok := parseNeighMsg(ndmsg(unix.AF_INET6, 2, unix.NUD_STALE, rtattr(unix.NDA_DST, net.ParseIP("ff02::1")), rtattr(unix.NDA_LLADDR, macB))); ok {
		t.Fatal("multicast entry taken")
	}
	if _, ok := parseNeighMsg([]byte{1, 2, 3}); ok {
		t.Fatal("short message taken")
	}
}
