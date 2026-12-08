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
