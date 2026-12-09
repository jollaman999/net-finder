package main

import (
	"net"
	"strings"
	"testing"

	"net-finder/internal/agentproto"
	"net-finder/internal/samehost"
	"net-finder/internal/samehost/samehosttest"
)

const shA, shB, shC = "0a:00:00:00:00:01", "0a:00:00:00:00:02", "0e:00:00:00:00:03"

// sameHostAgent is a test agent whose same-host checks go to a fake wire
// with shA and shB one host and shC another, all with port 22 open.
func sameHostAgent(t *testing.T, root bool) (*agent, *samehosttest.Wire, *[]int) {
	t.Helper()
	a, _ := testAgent(t, root)
	one := &samehosttest.Target{Offset: 5000, Open: map[uint16]bool{22: true}}
	w := samehosttest.New(map[string]*samehosttest.Target{shA: one, shB: one, shC: {Offset: 90000000, Open: map[uint16]bool{22: true}}})
	var opened []int
	a.openSameHost = func(ifindex int, dst net.IP) (samehost.Socket, error) {
		opened = append(opened, ifindex)
		return w, nil
	}
	return a, w, &opened
}

func shReq(ip string, macs ...string) agentproto.SameHostRequest {
	return agentproto.SameHostRequest{Type: agentproto.TypeSameHost, ID: 1, IP: ip, MACs: macs}
}

// A request is checked from the interface whose subnet holds the address:
// two NICs of one host are the same, two hosts are different.
func TestCheckSameHostVerdicts(t *testing.T) {
	a, w, opened := sameHostAgent(t, true)
	a.apply(agentproto.Config{ARPRate: 1000})
	v, note := a.checkSameHost(shReq("192.0.2.50", shA, shB))
	if v != samehost.Same || !strings.HasPrefix(note, "eth0: tcp/22: ") {
		t.Fatalf("one host: %q (%s)", v, note)
	}
	if len(*opened) != 1 || (*opened)[0] != 2 {
		t.Fatalf("opened on %v, want eth0 (2)", *opened)
	}
	if v, note := a.checkSameHost(shReq("192.0.2.50", shA, shC)); v != samehost.Different {
		t.Fatalf("two hosts: %q (%s)", v, note)
	}
	if w.SYNs() != 8 {
		t.Fatalf("%d SYNs, want 4 a check", w.SYNs())
	}
}

// Whatever cannot be checked here is unknown with the reason, and sends
// nothing: no root, an address off every subnet of the target, one of its
// own, no exclusion list yet, an excluded address, and MACs left fewer than
// two by the exclusion list.
func TestCheckSameHostUnknown(t *testing.T) {
	a, w, _ := sameHostAgent(t, true)
	if v, note := a.checkSameHost(shReq("192.0.2.50", shA, shB)); v != samehost.Unknown || note != "no exclusion list that reads yet" {
		t.Fatalf("before a Config: %q (%s)", v, note)
	}
	a.apply(agentproto.Config{Exclude: []string{"192.0.2.60", "0e:00:00"}})
	for _, tc := range []struct {
		req  agentproto.SameHostRequest
		note string
	}{
		{shReq("198.51.100.50", shA, shB), "not in a subnet of this target's interfaces"},
		{shReq("192.0.2.10", shA, shB), "an address of this target itself"},
		{shReq("2001:db8::1", shA, shB), "not an IPv4 address"},
		{shReq("192.0.2.60", shA, shB), "eth0: " + samehost.SkipExcluded},
		{shReq("192.0.2.50", shA, shC), "eth0: " + samehost.SkipExcluded + " (" + shC + " " + samehost.SkipExcluded + ")"},
	} {
		if v, note := a.checkSameHost(tc.req); v != samehost.Unknown || !strings.HasPrefix(note, tc.note) {
			t.Errorf("%s %v: %q (%s), want unknown (%s)", tc.req.IP, tc.req.MACs, v, note, tc.note)
		}
	}
	if n := w.Frames(); n != 0 {
		t.Fatalf("%d frames sent", n)
	}

	na, nw, _ := sameHostAgent(t, false)
	na.apply(agentproto.Config{})
	if v, note := na.checkSameHost(shReq("192.0.2.50", shA, shB)); v != samehost.Unknown || !strings.Contains(note, "root") {
		t.Fatalf("no root: %q (%s)", v, note)
	}
	if nw.Frames() != 0 {
		t.Fatal("frames sent without root")
	}
}

// The input lines: a Config, a same-host request, a line of a later type.
// The request is queued for the check; without root it is answered at
// once; the line of a later type changes nothing.
func TestRunTakesSameHostRequests(t *testing.T) {
	lines := `{"version":1,"arpRate":9}` + "\n" +
		`{"type":"samehost","id":4,"ip":"192.0.2.50","macs":["` + shA + `","` + shB + `"],"ports":[8080]}` + "\n" +
		`{"type":"later","arpRate":1}` + "\n"

	a, _ := testAgent(t, true)
	a.run(strings.NewReader(lines))
	if c := a.cfg.Load(); c == nil || c.ARPRate != 9 {
		t.Fatalf("config %+v", c)
	}
	select {
	case req := <-a.sameHost:
		if req.ID != 4 || req.IP != "192.0.2.50" || len(req.MACs) != 2 || len(req.Ports) != 1 || req.Ports[0] != 8080 {
			t.Fatalf("queued %+v", req)
		}
	default:
		t.Fatal("the request was not queued")
	}

	na, buf := testAgent(t, false)
	na.run(strings.NewReader(lines))
	out := buf.String()
	if !strings.Contains(out, `"type":"samehost","samehost":{"id":4,"ip":"192.0.2.50","verdict":"unknown","note":"the collector does not run as root on this target"}`) {
		t.Fatalf("no unknown answer without root: %s", out)
	}
	if len(na.sameHost) != 0 {
		t.Fatal("queued without root")
	}
}
