package install

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestMain shortens the retry waits, lets the tests' own loopback servers be
// asked, puts the public half of testSigningKey where the release key goes so
// fake releases can be signed, and leaves the executable directory check to
// the tests that hold it (a test is not root and owns its temp directories).
func TestMain(m *testing.M) {
	retryWaits = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	checkTarget = allowLoopback
	releaseKey = testSigningKey.Public().(ed25519.PublicKey)
	checkExecutableDir = nil

	os.Exit(m.Run())
}

// allowLoopback is releaseTarget with loopback addresses let through.
func allowLoopback(raw string) error {
	parsed, err := url.Parse(raw)
	if err == nil {
		addr := net.ParseIP(parsed.Hostname())
		if addr != nil && addr.IsLoopback() {
			return nil
		}
	}

	return releaseTarget(raw)
}

var testBinary = []byte("#!/bin/sh\necho a release binary\n")

var (
	testSigningKey  = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	otherSigningKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
)

// testRunning is before every tag the fake releases carry.
const testRunning = "v1.0.0"

func signed(sums []byte) []byte {
	return ed25519.Sign(testSigningKey, sums)
}

func versioned(tag string, sums []byte) []byte {
	return append([]byte(versionLinePrefix+tag+"\n"), sums...)
}

func sha256Line(body []byte, name string) []byte {
	sum := sha256.Sum256(body)

	return []byte(hex.EncodeToString(sum[:]) + "  " + name + "\n")
}

// countedRelease stands in for the release API: it answers the latest release
// with assets and serves each, counting how often each was asked for.
func countedRelease(t *testing.T, tag string, assets map[string][]byte) (string, func(name string) int32) {
	t.Helper()

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	info := releaseInfo{TagName: tag}
	asked := map[string]*atomic.Int32{}

	for name, body := range assets {
		info.Assets = append(info.Assets, releaseAsset{Name: name, BrowserDownloadURL: server.URL + "/download/" + name})

		count := new(atomic.Int32)
		asked[name] = count

		mux.HandleFunc("/download/"+name, func(w http.ResponseWriter, _ *http.Request) {
			count.Add(1)
			_, _ = w.Write(body)
		})
	}

	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(info)
	})

	return server.URL + "/releases/latest", func(name string) int32 {
		if c, ok := asked[name]; ok {
			return c.Load()
		}

		return 0
	}
}

func platformAsset(t *testing.T) string {
	t.Helper()

	name := assetName(runtime.GOOS, runtime.GOARCH)
	if name == "" {
		t.Skipf("no release asset is built for %s/%s", runtime.GOOS, runtime.GOARCH)
	}

	return name
}

// goodRelease is a release of tag as the release build makes it.
func goodRelease(t *testing.T, tag string) map[string][]byte {
	name := platformAsset(t)
	sums := versioned(tag, sha256Line(testBinary, name))

	return map[string][]byte{name: testBinary, sha256SumsAsset: sums, signatureAsset: signed(sums)}
}

func TestFetchTakesASignedRelease(t *testing.T) {
	latest, _ := countedRelease(t, "v5.0.0", goodRelease(t, "v5.0.0"))

	fetched, err := fetchFrom(context.Background(), t.TempDir(), testRunning, latest)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	defer fetched.Close()

	if fetched.Source != SourceRelease || fetched.Tag != "v5.0.0" || fetched.Verified != !DevBuild {
		t.Fatalf("fetched %+v", fetched)
	}

	got, err := os.ReadFile(fetched.Path)
	if err != nil || !bytes.Equal(got, testBinary) {
		t.Fatalf("the file fetched is %q (%v)", got, err)
	}

	path := fetched.Path
	fetched.Close()

	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Close left %s: %v", path, err)
	}
}

func TestFetchRefusesAReleaseSignedWithAnotherKey(t *testing.T) {
	if DevBuild {
		t.Skip("the development build does not check the signature")
	}

	assets := goodRelease(t, "v5.0.0")
	assets[signatureAsset] = ed25519.Sign(otherSigningKey, assets[sha256SumsAsset])
	latest, times := countedRelease(t, "v5.0.0", assets)

	_, err := fetchFrom(context.Background(), t.TempDir(), testRunning, latest)
	if err == nil || !strings.Contains(err.Error(), "not signed by the release key") {
		t.Fatalf("err = %v, want a signature that does not match", err)
	}

	if n := times(platformAsset(t)); n != 0 {
		t.Fatalf("the binary was fetched %d times for a release whose signature does not match", n)
	}
}

func TestFetchRefusesAVersionLineThatIsNotTheTag(t *testing.T) {
	// v4.9.0's checksums, signed, put up again under v5.0.0.
	name := platformAsset(t)
	sums := versioned("v4.9.0", sha256Line(testBinary, name))
	latest, _ := countedRelease(t, "v5.0.0", map[string][]byte{
		name: testBinary, sha256SumsAsset: sums, signatureAsset: signed(sums),
	})

	_, err := fetchFrom(context.Background(), t.TempDir(), testRunning, latest)
	if err == nil || !strings.Contains(err.Error(), "signed as v4.9.0 and the release is tagged v5.0.0") {
		t.Fatalf("err = %v", err)
	}
}

func TestFetchRefusesAChecksumThatDoesNotMatch(t *testing.T) {
	assets := goodRelease(t, "v5.0.0")
	assets[platformAsset(t)] = []byte("something else")
	latest, _ := countedRelease(t, "v5.0.0", assets)

	dir := t.TempDir()

	_, err := fetchFrom(context.Background(), dir, testRunning, latest)
	if err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Fatalf("err = %v, want a checksum that does not match", err)
	}

	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("the download was left in %s: %v", dir, entries)
	}
}

func TestFetchFallsBack(t *testing.T) {
	name := platformAsset(t)
	sums := versioned("v5.0.0", sha256Line(testBinary, name))
	unversioned := sha256Line(testBinary, name)

	cases := []struct {
		name   string
		tag    string
		assets map[string][]byte
		why    string
	}{
		{"no checksums", "v5.0.0", map[string][]byte{name: testBinary}, "carries no SHA256SUMS"},
		{"no signature", "v5.0.0", map[string][]byte{name: testBinary, sha256SumsAsset: sums}, "carries no SHA256SUMS.sig"},
		{"no version line", "v5.0.0", map[string][]byte{name: testBinary, sha256SumsAsset: unversioned, signatureAsset: signed(unversioned)}, "names no version"},
		{"no binary for this platform", "v5.0.0", map[string][]byte{sha256SumsAsset: sums, signatureAsset: signed(sums)}, "carries no " + name},
		{"older than running", "v0.9.0", goodRelease(t, "v0.9.0"), "older than the running version"},
		{"tag not a version", "nightly", goodRelease(t, "v5.0.0"), "cannot be compared"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if DevBuild && c.name == "no signature" {
				t.Skip("the development build does not look for the signature")
			}

			latest, _ := countedRelease(t, c.tag, c.assets)

			fetched, err := fetchFrom(context.Background(), t.TempDir(), testRunning, latest)
			if err != nil {
				t.Fatalf("fetch: %v", err)
			}

			if fetched.Source != SourceRunning || !strings.Contains(fetched.Why, c.why) {
				t.Fatalf("fetched %+v, want the running executable because %q", fetched, c.why)
			}
		})
	}
}

func TestFetchTakesTheSameVersionAsRunning(t *testing.T) {
	latest, _ := countedRelease(t, "v5.0.0", goodRelease(t, "v5.0.0"))

	fetched, err := fetchFrom(context.Background(), t.TempDir(), "v5.0.0", latest)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	defer fetched.Close()

	if fetched.Source != SourceRelease {
		t.Fatalf("fetched %+v, want the release", fetched)
	}
}

func TestFetchFallsBackWhenTheAPIIsDown(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	server.Close()

	fetched, err := fetchFrom(context.Background(), t.TempDir(), testRunning, server.URL+"/releases/latest")
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}

	if fetched.Source != SourceRunning || !strings.Contains(fetched.Why, "could not be read") {
		t.Fatalf("fetched %+v", fetched)
	}
}

func TestGetRetriesABusyServerAndNotARefusal(t *testing.T) {
	var busy, refused atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/busy", func(w http.ResponseWriter, _ *http.Request) {
		if busy.Add(1) < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}

		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/refused", func(w http.ResponseWriter, _ *http.Request) {
		refused.Add(1)
		w.WriteHeader(http.StatusForbidden)
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	body, err := readBody(context.Background(), newFetchClient(), server.URL+"/busy", 10)
	if err != nil || string(body) != "ok" || busy.Load() != 3 {
		t.Fatalf("busy: %q %v after %d asks", body, err, busy.Load())
	}

	_, err = readBody(context.Background(), newFetchClient(), server.URL+"/refused", 10)
	if err == nil || refused.Load() != 1 {
		t.Fatalf("refused: %v after %d asks, want an error after one", err, refused.Load())
	}
}

func TestReleaseTargetTakesOnlyGitHubOverHTTPS(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://api.github.com/repos/jollaman999/net-finder/releases/latest":  true,
		"https://github.com/jollaman999/net-finder/releases/download/v5.0.0/x": true,
		"https://release-assets.githubusercontent.com/x":                       true,
		"http://github.com/x":              false,
		"https://notgithub.com/x":          false,
		"https://github.com.example.org/x": false,
		"https://example.org/x":            false,
	} {
		if err := releaseTarget(raw); (err == nil) != ok {
			t.Errorf("releaseTarget(%q) = %v, want ok %v", raw, err, ok)
		}
	}
}

func TestCheckRedirectStopsOffGitHub(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://objects.githubusercontent.com/x?sig=secret": true,
		"http://objects.githubusercontent.com/x?sig=secret":  false,
		"https://example.org/x?sig=secret":                   false,
	} {
		req, _ := http.NewRequest(http.MethodGet, raw, nil)

		err := checkRedirect(req, []*http.Request{req})
		if (err == nil) != ok {
			t.Errorf("checkRedirect(%q) = %v, want ok %v", raw, err, ok)
		}

		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("the message carries the query: %v", err)
		}
	}
}

func TestSumForReadsWhatSha256sumWrites(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	sums := []byte("# net-finder v5.0.0\n" + digest + "  net-finder-linux-amd64\n" +
		strings.Repeat("cd", 32) + " *net-finder-linux-arm64\n")

	if got := sumFor(sums, "net-finder-linux-amd64"); got != digest {
		t.Errorf("amd64: %q", got)
	}

	if got := sumFor(sums, "net-finder-linux-arm64"); got != strings.Repeat("cd", 32) {
		t.Errorf("arm64: %q", got)
	}

	if got := sumFor(sums, "net-finder-darwin-arm64"); got != "" {
		t.Errorf("an unlisted file: %q", got)
	}
}

func TestSignedVersion(t *testing.T) {
	line := sha256Line(testBinary, "net-finder-linux-amd64")

	cases := []struct {
		name string
		sums string
		tag  string
		want string
		err  string
	}{
		{"as written", "# net-finder v5.0.0\n" + string(line), "v5.0.0", "v5.0.0", ""},
		{"tag without v", "# net-finder v5.0.0\n" + string(line), "5.0.0", "v5.0.0", ""},
		{"no line", string(line), "v5.0.0", "", ErrNoSignedVersion.Error()},
		{"another version", "# net-finder v4.9.0\n" + string(line), "v5.0.0", "", "signed as v4.9.0"},
		{"not first", string(line) + "# net-finder v5.0.0\n", "v5.0.0", "", "is line 2"},
		{"twice", "# net-finder v5.0.0\n# net-finder v5.0.0\n" + string(line), "v5.0.0", "", "on 2 lines"},
		{"not a version", "# net-finder latest\n" + string(line), "v5.0.0", "", "not a version"},
		{"more words", "# net-finder v5.0.0 extra\n" + string(line), "v5.0.0", "", "is not"},
		{"another program", "# tunnel-manager v5.0.0\n" + string(line), "v5.0.0", "", ErrNoSignedVersion.Error()},
	}

	for _, c := range cases {
		got, err := SignedVersion([]byte(c.sums), c.tag)
		if c.err == "" {
			if err != nil || got != c.want {
				t.Errorf("%s: %q %v, want %q", c.name, got, err, c.want)
			}

			continue
		}

		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.err)
		}
	}
}

func TestAssetName(t *testing.T) {
	for platform, want := range map[[2]string]string{
		{"linux", "amd64"}:   "net-finder-linux-amd64",
		{"linux", "arm64"}:   "net-finder-linux-arm64",
		{"linux", "386"}:     "",
		{"darwin", "arm64"}:  "",
		{"windows", "amd64"}: "",
	} {
		if got := assetName(platform[0], platform[1]); got != want {
			t.Errorf("assetName(%s/%s) = %q, want %q", platform[0], platform[1], got, want)
		}
	}
}

// The key in the program is tunnel-manager's published release key.
func TestReleaseKeyIsTheOnePublished(t *testing.T) {
	const published = "MCowBQYDK2VwAyEA57QsNFJidOS2ncMcnBU4nAiWvuw+M1+M9UKsIjdsvLw="

	der, err := base64.StdEncoding.DecodeString(published)
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}

	got := ReleasePublicKey()
	if !got.Equal(parsed.(ed25519.PublicKey)) {
		t.Fatalf("the key in the program is %x", []byte(got))
	}

	got[0] ^= 0xff

	if !ReleasePublicKey().Equal(parsed.(ed25519.PublicKey)) {
		t.Fatal("changing the returned key changed the next one")
	}
}

func TestFetchLeavesNothingInDirOnAFallback(t *testing.T) {
	assets := goodRelease(t, "v5.0.0")
	delete(assets, sha256SumsAsset)
	latest, _ := countedRelease(t, "v5.0.0", assets)
	dir := t.TempDir()

	fetched, err := fetchFrom(context.Background(), dir, testRunning, latest)
	if err != nil {
		t.Fatal(err)
	}

	exe, _ := os.Executable()
	if fetched.Path != exe {
		t.Fatalf("path %s, want %s", fetched.Path, exe)
	}

	fetched.Close()

	if _, err := os.Stat(exe); err != nil {
		t.Fatalf("Close of a fallback removed the running executable: %v", err)
	}

	if entries, _ := os.ReadDir(filepath.Clean(dir)); len(entries) != 0 {
		t.Fatalf("left %v", entries)
	}
}
