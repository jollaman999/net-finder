package install

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestIsNewerReadsThreeNumbers(t *testing.T) {
	cases := []struct {
		current, tag      string
		newer, comparable bool
	}{
		{"v4.1.5", "v5.0.0", true, true},
		{"4.1.5", "v4.1.6", true, true},
		{"v4.1.5", "v4.1.5", false, true},
		{"v5.0.0", "v4.9.9", false, true},
		{"v4.10.0", "v4.9.0", false, true},
		{"v4.9.0", "v4.10.0", true, true},
		{"v4.1.5-3-gabcdef", "v5.0.0", false, false},
		{"v4.1.5-dirty", "v5.0.0", false, false},
		{"dev", "v5.0.0", false, false},
		{"", "v5.0.0", false, false},
		{"v4.1.5", "v5.0.0-rc1", false, false},
		{"v4.1.5", "v5.0", false, false},
		{"v4.1.5", "v" + strings.Join([]string{"5", "0", "0", "1"}, "."), false, false}, // four numbers
		{"v4.1.5", "v-1.0.0", false, false},
		{"v4.1.5", "v+5.0.0", false, false},
	}

	for _, c := range cases {
		newer, comparable := isNewer(c.current, c.tag)
		if newer != c.newer || comparable != c.comparable {
			t.Errorf("isNewer(%q, %q) = %v, %v, want %v, %v", c.current, c.tag, newer, comparable, c.newer, c.comparable)
		}
	}
}

// notesServer answers the latest release and the release list, and counts how
// often each was asked for.
func notesServer(t *testing.T, latest string, list string) (*httptest.Server, map[string]int) {
	t.Helper()

	var mu sync.Mutex

	asked := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("/latest", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		asked["latest"]++
		mu.Unlock()
		_, _ = w.Write([]byte(latest))
	})
	mux.HandleFunc("/list", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		asked["list"]++
		mu.Unlock()

		if list == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		_, _ = w.Write([]byte(list))
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return server, asked
}

func releaseEntry(tag string, body string, draft bool, prerelease bool) string {
	return fmt.Sprintf(`{"tag_name":%q,"draft":%v,"prerelease":%v,"published_at":"2026-12-01T00:00:00Z","body":%q,"html_url":"https://github.com/jollaman999/net-finder/releases/tag/%s"}`,
		tag, draft, prerelease, body, tag)
}

func noteTags(notes []ReleaseNote) []string {
	tags := []string{}
	for _, n := range notes {
		tags = append(tags, n.Tag)
	}

	return tags
}

func TestCheckReadsTheNotesOfEveryReleaseItSkips(t *testing.T) {
	list := "[" + strings.Join([]string{
		releaseEntry("v5.1.0", "five one", false, false),
		releaseEntry("v5.2.0-rc1", "rc", false, true),
		releaseEntry("v5.0.0", "five", false, false),
		releaseEntry("v5.3.0", "draft", true, false),
		releaseEntry("v4.1.6", "four", false, false),
		releaseEntry("v4.1.5", "running", false, false),
		releaseEntry("v4.1.4", "older", false, false),
	}, ",") + "]"

	server, asked := notesServer(t, `{"tag_name":"v5.1.0"}`, list)

	latest, err := checkFrom(context.Background(), "v4.1.5", server.URL+"/latest", server.URL+"/list")
	if err != nil {
		t.Fatalf("check: %v", err)
	}

	if latest.Tag != "v5.1.0" || !latest.Newer || !latest.Comparable || latest.NotesErr != nil {
		t.Fatalf("latest %+v", latest)
	}

	if got, want := noteTags(latest.Notes), []string{"v5.1.0", "v5.0.0", "v4.1.6"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("notes %v, want %v", got, want)
	}

	if latest.Notes[0].Body != "five one" || latest.Notes[0].URL != "https://github.com/jollaman999/net-finder/releases/tag/v5.1.0" ||
		latest.Notes[0].Published.IsZero() {
		t.Fatalf("note %+v", latest.Notes[0])
	}

	if asked["latest"] != 1 || asked["list"] != 1 {
		t.Fatalf("asked %v", asked)
	}
}

func TestCheckReadsTheNotesOfTheRunningVersionWhereNothingIsNewer(t *testing.T) {
	list := "[" + releaseEntry("v5.0.0", "five", false, false) + "," + releaseEntry("v4.9.0", "old", false, false) + "]"
	server, _ := notesServer(t, `{"tag_name":"v5.0.0"}`, list)

	latest, err := checkFrom(context.Background(), "v5.0.0", server.URL+"/latest", server.URL+"/list")
	if err != nil {
		t.Fatal(err)
	}

	if latest.Newer || !latest.Comparable || !reflect.DeepEqual(noteTags(latest.Notes), []string{"v5.0.0"}) {
		t.Fatalf("latest %+v", latest)
	}
}

func TestCheckKeepsTheVersionWhereTheNotesCannotBeRead(t *testing.T) {
	server, _ := notesServer(t, `{"tag_name":"v5.0.0"}`, "")

	latest, err := checkFrom(context.Background(), "v4.1.5", server.URL+"/latest", server.URL+"/list")
	if err != nil {
		t.Fatalf("a check whose notes failed is still a check: %v", err)
	}

	if latest.Tag != "v5.0.0" || !latest.Newer || latest.NotesErr == nil || len(latest.Notes) != 0 {
		t.Fatalf("latest %+v", latest)
	}
}

func TestCheckAsksForNoListWhereTheVersionsDoNotCompare(t *testing.T) {
	server, asked := notesServer(t, `{"tag_name":"v5.0.0"}`, "[]")

	latest, err := checkFrom(context.Background(), "v4.1.5-2-gabc", server.URL+"/latest", server.URL+"/list")
	if err != nil {
		t.Fatal(err)
	}

	if latest.Comparable || latest.Newer || asked["list"] != 0 {
		t.Fatalf("latest %+v, asked %v", latest, asked)
	}
}

func TestCheckSaysWhenItCouldNotRead(t *testing.T) {
	for name, answer := range map[string]string{"names no release": `{"tag_name":""}`, "not JSON": `<html>`} {
		server, _ := notesServer(t, answer, "[]")

		_, err := checkFrom(context.Background(), "v4.1.5", server.URL+"/latest", server.URL+"/list")
		if err == nil || !strings.Contains(err.Error(), "the latest release could not be read") {
			t.Errorf("%s: %v", name, err)
		}
	}

	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()

	if _, err := checkFrom(context.Background(), "v4.1.5", server.URL+"/latest", server.URL+"/list"); err == nil {
		t.Error("a server that is down: no error")
	}
}

func TestNotesForPicksAgainstTheVersionRunningNow(t *testing.T) {
	notes := []ReleaseNote{{Tag: "v5.1.0"}, {Tag: "v5.0.0"}, {Tag: "5.0.0"}, {Tag: "v4.1.6"}, {Tag: "junk"}}

	cases := map[string][]string{
		"v4.1.5":  {"v5.1.0", "v5.0.0", "v4.1.6"},
		"v5.0.0":  {"v5.1.0"},
		"v5.1.0":  {"v5.1.0"},
		"v6.0.0":  {},
		"v4.1.5x": {},
	}

	for running, want := range cases {
		if got := noteTags(NotesFor(running, "v5.1.0", notes)); !reflect.DeepEqual(got, want) {
			t.Errorf("NotesFor(%s) = %v, want %v", running, got, want)
		}
	}
}

func TestNotesForKeepsNoMoreThanAPage(t *testing.T) {
	var notes []ReleaseNote
	for i := 1; i <= maxNotes+5; i++ {
		notes = append(notes, ReleaseNote{Tag: fmt.Sprintf("v1.%d.0", i)})
	}

	got := NotesFor("v1.0.0", fmt.Sprintf("v1.%d.0", maxNotes+5), notes)
	if len(got) != maxNotes || got[0].Tag != fmt.Sprintf("v1.%d.0", maxNotes+5) {
		t.Fatalf("%d notes, first %v", len(got), got[0])
	}
}

func TestANoteIsCutAtTheStartOfACharacter(t *testing.T) {
	body := strings.Repeat("a", maxNoteBytes-1) + "한글"

	cut := cutNote(body)
	if len(cut) != maxNoteBytes-1 || !strings.HasPrefix(body, cut) {
		t.Fatalf("cut to %d bytes", len(cut))
	}

	if cutNote("short") != "short" {
		t.Fatal("a short note was cut")
	}
}

func TestOnlyAReleasePageIsLinked(t *testing.T) {
	for raw, want := range map[string]string{
		"https://github.com/jollaman999/net-finder/releases/tag/v5.0.0":      "https://github.com/jollaman999/net-finder/releases/tag/v5.0.0",
		"http://github.com/jollaman999/net-finder/releases/tag/v5.0.0":       "",
		"https://example.org/jollaman999/net-finder/releases/tag/v5.0.0":     "",
		"https://github.com/jollaman999/tunnel-manager/releases/tag/v5.0.0":  "",
		"https://user@github.com/jollaman999/net-finder/releases/tag/v5.0.0": "",
		"javascript:alert(1)": "",
	} {
		if got := releasePage(raw); got != want {
			t.Errorf("releasePage(%q) = %q, want %q", raw, got, want)
		}
	}
}
