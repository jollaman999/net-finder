package netutil

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func setRules(t *testing.T, lines ...string) {
	t.Helper()
	r, err := ParseExcludeRules(lines)
	if err != nil {
		t.Fatal(err)
	}
	SetExcludeRules(r)
	t.Cleanup(func() { SetExcludeRules(nil) })
}

// Each kind of rule covers what it names and nothing more.
func TestExcludedByEachKindOfRule(t *testing.T) {
	setRules(t,
		"  # a note line",
		"192.0.2.10   # a printer",
		"198.51.100.64/28",
		"2001:db8:1::/64",
		"2001:db8:9::5",
		"02:00:00:aa:bb:cc",
		"0a-00-00",
		"",
	)
	learned := net.IPv4(192, 0, 2, 50)
	NoteMAC(learned, net.HardwareAddr{0x0a, 0, 0, 1, 2, 3}) // vendor prefix 0a:00:00
	exact := net.IPv4(192, 0, 2, 51)
	NoteMAC(exact, net.HardwareAddr{2, 0, 0, 0xaa, 0xbb, 0xcc})
	other := net.IPv4(192, 0, 2, 52)
	NoteMAC(other, net.HardwareAddr{2, 0, 0, 0xaa, 0xbb, 0xcd})

	for ip, want := range map[string]bool{
		"192.0.2.10":       true,
		"192.0.2.11":       false,
		"198.51.100.64":    true,
		"198.51.100.79":    true,
		"198.51.100.80":    false,
		"2001:db8:1::abcd": true,
		"2001:db8:2::1":    false,
		"2001:db8:9::5":    true,
		"2001:db8:9::6":    false,
		learned.String():   true,
		exact.String():     true,
		other.String():     false,
		"192.0.2.53":       false, // no MAC known yet
	} {
		if got := ExcludedString(ip); got != want {
			t.Errorf("Excluded(%s) = %v, want %v", ip, got, want)
		}
	}
	if got := FilterExcluded([]net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.11")}); len(got) != 1 || got[0].String() != "192.0.2.11" {
		t.Errorf("FilterExcluded = %v, want only 192.0.2.11", got)
	}
	if !ExcludedHost("192.0.2.99", "0a:00:00:09:09:09") || ExcludedHost("192.0.2.99", "0b:00:00:09:09:09") {
		t.Error("ExcludedHost does not follow the vendor prefix of the MAC it is given")
	}
}

// A line that is none of the kinds names its line number; an empty list
// excludes nothing.
func TestParseExcludeRulesRejectsWithTheLine(t *testing.T) {
	for _, bad := range []string{"192.0.2.300", "192.0.2.0/33", "aa:bb", "aa:bb:cc:dd", "gg:00:00", "host.example.com", "0a:0:00"} {
		_, err := ParseExcludeRules([]string{"192.0.2.1", "# note", bad})
		var le *ExcludeLineError
		if !errors.As(err, &le) || le.Line != 3 || le.Text != bad {
			t.Errorf("ParseExcludeRules(%q) error = %v, want line 3", bad, err)
		}
	}
	r, err := ParseExcludeRules([]string{"", "  # only notes"})
	if err != nil || !r.Empty() {
		t.Fatalf("a list of notes: %v, %v; want an empty list", r, err)
	}
	SetExcludeRules(r)
	if ExcludedString("192.0.2.1") {
		t.Fatal("an empty list excluded an address")
	}
	too := strings.Split(strings.Repeat("192.0.2.1\n", MaxExcludeRules+1), "\n")
	if _, err := ParseExcludeRules(too); err == nil {
		t.Fatalf("a list of %d rules was taken", MaxExcludeRules+1)
	}
}
