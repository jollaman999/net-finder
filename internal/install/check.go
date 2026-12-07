package install

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// checkTimeout bounds one check of the latest release. Nothing is downloaded,
// only two small JSON answers are read, so a check that hangs gives up long
// before the next one is due.
const checkTimeout = 30 * time.Second

// releasesURL lists the newest releases with their notes, one page of
// maxNotes. One request covers every release between the running version and
// the newest, where a request per tag would eat into the sixty an hour the API
// gives an address without a token.
const releasesURL = "https://api.github.com/repos/jollaman999/net-finder/releases?per_page=30"

// maxNotes is how many releases' notes a check keeps.
const maxNotes = 30

// maxNoteBytes is how much of one release's notes is kept. The notes are
// shown on the Update tab; the rest is on the release page it links to.
const maxNoteBytes = 32 << 10

// releasePagePrefix is what the path of a release page of this repository
// starts with. A page URL from the API that leads anywhere else is dropped
// rather than linked to.
const releasePagePrefix = "/jollaman999/net-finder/releases/"

// Latest is what the newest release says about itself.
type Latest struct {
	// Tag is the release tag as GitHub gave it, "v5.0.0".
	Tag string
	// Newer says Tag is a version after the one asked about. It is false
	// where the two cannot be compared; see Comparable.
	Newer bool
	// Comparable says both versions read as three numbers. Where it is
	// false, Newer says nothing, and an install must not start on it.
	Comparable bool
	// Notes are the notes of the releases after the version asked about up
	// to Tag, newest first, or of the version asked about alone where Tag is
	// not after it (NotesFor). NotesErr says why they are missing where the
	// list could not be read; the check itself still worked.
	Notes    []ReleaseNote
	NotesErr error
}

// ReleaseNote is the notes of one release.
type ReleaseNote struct {
	Tag       string
	Published time.Time
	// Body is Markdown as the release was written, cut at maxNoteBytes. It
	// is text to show as text.
	Body string
	// URL is the release page, empty where the API named anything but a
	// release page of this repository on github.com.
	URL string
}

// Check reads the newest release and compares it with version. Nothing is
// downloaded or written. A failure is an error, never "up to date".
func Check(ctx context.Context, version string) (Latest, error) {
	return checkFrom(ctx, version, latestReleaseURL, releasesURL)
}

// checkFrom is Check with the API addresses handed in, for the tests.
func checkFrom(ctx context.Context, version string, latestURL string, listURL string) (Latest, error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()

	client := newFetchClient()

	latest, err := latestRelease(ctx, client, latestURL)
	if err != nil {
		return Latest{}, fmt.Errorf("the latest release could not be read: %w", err)
	}

	newer, comparable := isNewer(version, latest.TagName)
	answer := Latest{Tag: latest.TagName, Newer: newer, Comparable: comparable}

	// Versions that do not compare have no releases between them.
	if !comparable {
		return answer, nil
	}

	listed, err := listedNotes(ctx, client, listURL)
	if err != nil {
		answer.NotesErr = fmt.Errorf("the release notes could not be read: %w", err)
		return answer, nil
	}

	answer.Notes = NotesFor(version, latest.TagName, listed)

	return answer, nil
}

// listedRelease is the part of one entry of the release list the notes need.
type listedRelease struct {
	TagName     string    `json:"tag_name"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Body        string    `json:"body"`
	HTMLURL     string    `json:"html_url"`
}

// listedNotes reads the release list and answers the notes of every release
// in it that is neither a draft nor a prerelease, in the order listed.
func listedNotes(ctx context.Context, client *http.Client, listURL string) ([]ReleaseNote, error) {
	body, err := readBody(ctx, client, listURL, maxMetaBytes)
	if err != nil {
		return nil, err
	}

	var listed []listedRelease

	err = json.Unmarshal(body, &listed)
	if err != nil {
		return nil, fmt.Errorf("the answer is not a list of releases: %w", err)
	}

	notes := make([]ReleaseNote, 0, len(listed))

	for _, release := range listed {
		if release.Draft || release.Prerelease || release.TagName == "" {
			continue
		}

		notes = append(notes, ReleaseNote{
			Tag:       release.TagName,
			Published: release.PublishedAt,
			Body:      cutNote(release.Body),
			URL:       releasePage(release.HTMLURL),
		})
	}

	return notes, nil
}

// NotesFor picks the notes a screen running version shows beside latest,
// newest first.
//
// Where latest is after version these are every release after version up to
// latest, since an update brings what each release in between brought. Where
// it is not, they are the notes of version itself. A tag that does not read as
// three numbers is not picked, and neither is a second tag naming a version
// already picked. It is exported because a check kept across a restart is
// picked again against the version that runs now.
func NotesFor(version string, latest string, notes []ReleaseNote) []ReleaseNote {
	running, ok := versionParts(version)
	if !ok {
		return nil
	}

	newest, ok := versionParts(latest)
	if !ok {
		return nil
	}

	ahead := compareParts(newest, running) > 0

	type picked struct {
		note  ReleaseNote
		parts [3]int
	}

	var chosen []picked

	seen := map[[3]int]bool{}

	for _, note := range notes {
		parts, ok := versionParts(note.Tag)
		if !ok || seen[parts] {
			continue
		}

		if ahead {
			if compareParts(parts, running) <= 0 || compareParts(parts, newest) > 0 {
				continue
			}
		} else if parts != running {
			continue
		}

		seen[parts] = true
		chosen = append(chosen, picked{note: note, parts: parts})
	}

	sort.SliceStable(chosen, func(i, j int) bool {
		return compareParts(chosen[i].parts, chosen[j].parts) > 0
	})

	if len(chosen) > maxNotes {
		chosen = chosen[:maxNotes]
	}

	answer := make([]ReleaseNote, 0, len(chosen))
	for _, c := range chosen {
		answer = append(answer, c.note)
	}

	return answer
}

// cutNote cuts body to maxNoteBytes at the start of a character.
func cutNote(body string) string {
	if len(body) <= maxNoteBytes {
		return body
	}

	end := maxNoteBytes
	for end > 0 && !utf8.RuneStart(body[end]) {
		end--
	}

	return body[:end]
}

// releasePage answers raw where it is an https release page of this
// repository on github.com, and "" otherwise.
func releasePage(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}

	if parsed.Scheme != "https" || parsed.Host != "github.com" || parsed.User != nil ||
		!strings.HasPrefix(parsed.Path, releasePagePrefix) {
		return ""
	}

	return parsed.String()
}

// Newer says whether tag names a version after current, and whether the two
// could be compared at all.
func Newer(current string, tag string) (newer bool, comparable bool) {
	return isNewer(current, tag)
}

// isNewer compares two versions of three numbers, a leading v allowed on
// either side. Anything else (a suffix, four parts, a word) answers false for
// both, which reads as "cannot tell" and never as "there is something newer":
// "newer" is what starts an install.
func isNewer(current string, tag string) (newer bool, comparable bool) {
	running, ok := versionParts(current)
	if !ok {
		return false, false
	}

	released, ok := versionParts(tag)
	if !ok {
		return false, false
	}

	return compareParts(released, running) > 0, true
}

// compareParts answers 1 where a is the later version, -1 where b is, and 0
// where they are the same.
func compareParts(a [3]int, b [3]int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] > b[i] {
				return 1
			}

			return -1
		}
	}

	return 0
}

// versionParts reads "5.0.0" or "v5.0.0" as its three numbers.
func versionParts(value string) ([3]int, bool) {
	var parts [3]int

	trimmed := strings.TrimPrefix(strings.TrimSpace(value), "v")

	fields := strings.Split(trimmed, ".")
	if len(fields) != 3 {
		return parts, false
	}

	for i, field := range fields {
		// Digits only: Atoi would take a sign.
		if field == "" || strings.IndexFunc(field, func(r rune) bool { return r < '0' || r > '9' }) != -1 {
			return parts, false
		}

		number, err := strconv.Atoi(field)
		if err != nil {
			return parts, false
		}

		parts[i] = number
	}

	return parts, true
}
