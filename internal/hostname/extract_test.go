package hostname

import (
	"strings"
	"testing"
)

// A body whose bytes are not valid UTF-8 grows under strings.ToLower, so an
// offset taken from the lowered copy used to slice past the end of the body
// and panic the whole process. Any host on the LAN can send such a body.
func TestExtractTitleInvalidUTF8(t *testing.T) {
	body := strings.Repeat("\xff", 20) + "<TITLE>Router Admin</Title>"
	if got := extractTitle(body, "192.0.2.1"); got != "Router Admin" {
		t.Fatalf("extractTitle = %q, want %q", got, "Router Admin")
	}
}

func TestExtractFromJSONInvalidUTF8(t *testing.T) {
	body := `{` + strings.Repeat("\xff", 20) + `"NAME": "grafana"}`
	_ = extractFromJSON(body) // must not panic
}

func TestIndexFoldASCII(t *testing.T) {
	cases := []struct {
		s, sub string
		want   int
	}{
		{"abc<TiTlE>", "<title>", 3},
		{"", "<title>", -1},
		{"<titl", "<title>", -1},
		{"\xff\xff<title>", "<title>", 2},
	}
	for _, c := range cases {
		if got := indexFoldASCII(c.s, c.sub); got != c.want {
			t.Errorf("indexFoldASCII(%q, %q) = %d, want %d", c.s, c.sub, got, c.want)
		}
	}
}
