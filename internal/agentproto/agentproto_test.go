package agentproto

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// Each message comes back from its line as it went in, one line each.
func TestRoundTrip(t *testing.T) {
	cfg := Config{
		Version:        Version,
		ARPRate:        50,
		Sweep:          true,
		NameQueries:    true,
		Exclude:        []string{"192.0.2.10", "198.51.100.0/24 # lab", "02:00:00:aa:bb:cc"},
		MaxSweepPrefix: 20,
	}
	events := []Event{
		{Type: TypeHello, Hello: &Hello{Version: Version, Arch: "arm64", Root: true, Kernel: "6.8.0"}},
		{Type: TypeIface, Iface: &Iface{Name: "eth0", MAC: "02:00:00:00:00:01", Addrs: []string{"192.0.2.10/24", "2001:db8::10/64"}}},
		{Type: TypeHost, Host: &Host{IP: "192.0.2.20", MAC: "02:00:00:00:00:02", Iface: "eth0", Via: ViaMDNS, Name: "printer", OnLink: true}},
		{Type: TypeHost, Host: &Host{IP: "203.0.113.5", MAC: "02:00:00:00:00:03", Iface: "eth0", Via: ViaARP}},
		{Type: TypeError, Message: "listen: operation not permitted"},
		{Type: TypeAlive},
		{Type: TypeDone},
	}

	var buf bytes.Buffer
	if err := Write(&buf, cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(buf.String(), "}\n") || strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("config is not one line: %q", buf.String())
	}
	got, err := ParseConfig(bytes.TrimSpace(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, cfg) {
		t.Fatalf("config: got %+v, want %+v", got, cfg)
	}

	buf.Reset()
	for _, e := range events {
		if err := Write(&buf, e); err != nil {
			t.Fatal(err)
		}
	}
	sc := NewScanner(&buf)
	i := 0
	for sc.Scan() {
		e, err := ParseEvent(sc.Bytes())
		if err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if i >= len(events) {
			t.Fatalf("more lines than events: %s", sc.Text())
		}
		if !reflect.DeepEqual(e, events[i]) {
			t.Fatalf("event %d: got %+v, want %+v", i, e, events[i])
		}
		i++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if i != len(events) {
		t.Fatalf("read %d events, wrote %d", i, len(events))
	}
}

// The alive event is the type alone, and a line of a type this side does
// not know reads without an error.
func TestAliveAndUnknownType(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, Event{Type: TypeAlive}); err != nil {
		t.Fatal(err)
	}
	if got := buf.String(); got != `{"type":"alive"}`+"\n" {
		t.Fatalf("alive: %q", got)
	}
	e, err := ParseEvent([]byte(`{"type":"later","later":{"n":1}}`))
	if err != nil {
		t.Fatalf("unknown type: %v", err)
	}
	if e.Type != "later" || e.Hello != nil || e.Host != nil || e.Iface != nil {
		t.Fatalf("unknown type: %+v", e)
	}
}

// A host off the subnet says so: onLink is written out as false.
func TestHostOnLinkFalseIsWritten(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, Event{Type: TypeHost, Host: &Host{IP: "203.0.113.5", Via: ViaARP}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"onLink":false`) {
		t.Fatalf("onLink missing: %s", buf.String())
	}
}

// A long exclusion list fits in a line the scanner reads.
func TestScannerTakesLongLine(t *testing.T) {
	cfg := Config{Version: Version}
	for i := 0; i < 1024; i++ {
		cfg.Exclude = append(cfg.Exclude, "2001:db8:ffff:ffff:ffff:ffff:ffff:ff00/120 # a long note")
	}
	var buf bytes.Buffer
	if err := Write(&buf, cfg); err != nil {
		t.Fatal(err)
	}
	sc := NewScanner(&buf)
	if !sc.Scan() {
		t.Fatalf("no line: %v", sc.Err())
	}
	got, err := ParseConfig(sc.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Exclude) != 1024 {
		t.Fatalf("got %d rules", len(got.Exclude))
	}
}

// A same-host request and its answer come back from their lines as they
// went in. A Config line, with no type field as an earlier net-finder wrote
// it, reads as a Config; a line of a type this side does not know reads
// without an error and carries nothing.
func TestInputLines(t *testing.T) {
	req := SameHostRequest{Type: TypeSameHost, ID: 7, IP: "203.0.113.50", MACs: []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}, Ports: []int{8080, 22}}
	var buf bytes.Buffer
	if err := Write(&buf, req); err != nil {
		t.Fatal(err)
	}
	in, err := ParseInput(bytes.TrimSpace(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if in.Type != TypeSameHost || !reflect.DeepEqual(in.SameHost, req) || !reflect.DeepEqual(in.Config, Config{}) {
		t.Fatalf("request: %+v", in)
	}

	cfg := Config{Version: Version, ARPRate: 5, Sweep: true, Exclude: []string{"192.0.2.10"}}
	buf.Reset()
	if err := Write(&buf, cfg); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), `"type"`) {
		t.Fatalf("a Config line carries a type: %s", buf.String())
	}
	in, err = ParseInput(bytes.TrimSpace(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if in.Type != "" || !reflect.DeepEqual(in.Config, cfg) {
		t.Fatalf("config: %+v", in)
	}
	in, err = ParseInput([]byte(`{"version":1,"arpRate":3,"sweep":true,"nameQueries":false}`))
	if err != nil || in.Type != "" || in.Config.ARPRate != 3 || !in.Config.Sweep {
		t.Fatalf("an earlier Config line: %+v %v", in, err)
	}

	in, err = ParseInput([]byte(`{"type":"later","arpRate":99,"ip":"192.0.2.1"}`))
	if err != nil {
		t.Fatalf("unknown type: %v", err)
	}
	if in.Type != "later" || !reflect.DeepEqual(in.Config, Config{}) || !reflect.DeepEqual(in.SameHost, SameHostRequest{}) {
		t.Fatalf("unknown type: %+v", in)
	}
	if _, err := ParseInput([]byte(`{"type":`)); err == nil {
		t.Fatal("a cut line read")
	}

	ev := Event{Type: TypeSameHost, SameHost: &SameHostAnswer{ID: 7, IP: "203.0.113.50", Verdict: VerdictDifferent, Note: "tcp/22: clocks apart"}}
	buf.Reset()
	if err := Write(&buf, ev); err != nil {
		t.Fatal(err)
	}
	got, err := ParseEvent(bytes.TrimSpace(buf.Bytes()))
	if err != nil || !reflect.DeepEqual(got, ev) {
		t.Fatalf("answer: %+v %v", got, err)
	}
	h := Event{Type: TypeHello, Hello: &Hello{Version: Version, Root: true, SameHost: true}}
	buf.Reset()
	_ = Write(&buf, h)
	if got, _ := ParseEvent(bytes.TrimSpace(buf.Bytes())); !got.Hello.SameHost {
		t.Fatalf("hello lost sameHost: %s", buf.String())
	}
}
