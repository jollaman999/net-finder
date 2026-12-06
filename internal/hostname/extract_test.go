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

// "404" in the skip list used to match inside model names, so a printer whose
// page is titled "HP LaserJet Pro M404dn" lost its title. Status codes are
// skipped only as a whole token.
func TestExtractTitleStatusCodeToken(t *testing.T) {
	cases := []struct {
		title string
		keep  bool
	}{
		{"HP LaserJet Pro M404dn", true},
		{"Model 4040 Switch", true},
		{"SW-1404", true},
		{"404", false},
		{"404 Not Found", false},
		{"Error 404", false},
		{"HTTP/1.1 404", false},
		{"(404)", false},
		{"Not Found", false},
		{"Router Admin", true},
	}
	for _, c := range cases {
		got := extractTitle("<title>"+c.title+"</title>", "192.0.2.1")
		if (got != "") != c.keep {
			t.Errorf("extractTitle(%q) = %q, keep %v", c.title, got, c.keep)
		}
	}
}
