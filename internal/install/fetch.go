package install

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// latestReleaseURL is where the newest release is read from. The repository
// is public and no token is sent.
const latestReleaseURL = "https://api.github.com/repos/jollaman999/net-finder/releases/latest"

// sha256SumsAsset is the checksum file the release build writes beside the
// binaries (Makefile, release target).
const sha256SumsAsset = "SHA256SUMS"

// signatureAsset is the ed25519 signature over every byte of SHA256SUMS, made
// with the key whose public half is releaseKeyBytes (tools/releasesign).
const signatureAsset = sha256SumsAsset + ".sig"

// versionLinePrefix starts the first line of SHA256SUMS, "# net-finder
// v5.0.0". The signature covers it, so the version it names is one the
// release key vouched for, and a release whose tag says anything else is
// refused (SignedVersion). Without it, an old release with a known flaw could
// be put up again under a newer tag and pass. It is a comment so sha256sum -c
// still reads the file.
const versionLinePrefix = "# net-finder "

// ErrNoSignedVersion is SHA256SUMS without the version line. Nothing ties its
// checksums to a version, so the release is not taken; a typed install falls
// back to the running executable.
var ErrNoSignedVersion = errors.New("SHA256SUMS names no version")

// releaseKeyBytes is the public half of the release key, the 32 raw bytes
// ed25519 works on. It is the key tunnel-manager releases are signed with as
// well. Whoever can change one file of a release can change the checksums
// too; only the holder of the private key can make a signature that matches.
const releaseKeyBytes = "\xe7\xb4\x2c\x34\x52\x62\x74\xe4" +
	"\xb6\x9d\xc3\x1c\x9c\x15\x38\x9c" +
	"\x08\x96\xbe\xec\x3e\x33\x5f\x8c" +
	"\xf5\x42\xac\x22\x37\x6c\xbc\xbc"

// releaseKey is the key a signature is checked against. It is a variable only
// so the tests can sign fake releases with a key of their own.
var releaseKey = ed25519.PublicKey(releaseKeyBytes)

// ReleasePublicKey is a fresh copy of the release key, for tools/releasesign
// to hold its private key up to.
func ReleasePublicKey() ed25519.PublicKey {
	return ed25519.PublicKey([]byte(releaseKeyBytes))
}

// fetchTimeout bounds the whole of Fetch: the release, the checksums and the
// binary together.
const fetchTimeout = 2 * time.Minute

// connectTimeout and headerTimeout make a dead network fail early.
const (
	connectTimeout = 10 * time.Second
	headerTimeout  = 20 * time.Second
)

// retryWaits is how long to wait before each retry of a request that failed
// in a way that may pass, such as a CDN that does not serve a release
// published a moment ago yet. Four waits are five attempts. It is a variable
// so the tests can shrink it.
var retryWaits = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second}

// Caps on what is read off the network. The signature is 64 bytes; its cap is
// larger so that a file of the wrong length is refused as a signature that
// does not match rather than as a read that failed.
const (
	maxAssetBytes     = 256 << 20
	maxMetaBytes      = 4 << 20
	maxSignatureBytes = 4 << 10
)

// sha256HexLen is the length of a SHA-256 digest written as hex.
const sha256HexLen = 2 * sha256.Size

// userAgent is sent with every request; the GitHub API refuses one without.
const userAgent = "net-finder"

// Source says where the binary that gets installed came from.
type Source int

const (
	SourceRelease Source = iota // downloaded from the latest GitHub release
	SourceRunning               // the executable this process was started from
)

// Fetched is the binary to install and where it came from.
//
// A release is taken with Verified false only by the development build
// (DevBuild). Every other build leaves on the fallback or an error wherever
// the signature is missing or does not match.
type Fetched struct {
	Path     string // a file on disk, ready to be copied into place
	Source   Source
	Tag      string // the release tag, empty when Source is SourceRunning
	Verified bool   // the signature over SHA256SUMS and the checksum both matched
	Why      string // why the release was not used, empty when it was
	cleanup  func()
}

// Close removes anything Fetch downloaded. A second call does nothing.
func (f *Fetched) Close() {
	if f == nil || f.cleanup == nil {
		return
	}

	cleanup := f.cleanup
	f.cleanup = nil

	cleanup()
}

// Fetch works out which binary to install: the latest release, or the running
// executable where the release cannot be used.
//
// A network or API failure, a release without SHA256SUMS, without its
// signature, without a version line, without a checksum for this platform, or
// older than running (or not comparable with it) ends on the fallback, not on
// an error. A signature or checksum that does not match, or a signed version
// line that names another version than the tag, is an error: that would be
// installing content nobody published.
//
// dir is where a download is put. Close removes what was written into it.
func Fetch(ctx context.Context, dir string, running string) (*Fetched, error) {
	return fetchFrom(ctx, dir, running, latestReleaseURL)
}

// fetchFrom is Fetch with the API address handed in, for the tests.
func fetchFrom(ctx context.Context, dir string, running string, latestURL string) (*Fetched, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	name := assetName(runtime.GOOS, runtime.GOARCH)
	if name == "" {
		return runningExecutable(fmt.Sprintf("a release is not built for %s/%s", runtime.GOOS, runtime.GOARCH))
	}

	client := newFetchClient()

	latest, err := latestRelease(ctx, client, latestURL)
	if err != nil {
		return runningExecutable(fmt.Sprintf("the latest release could not be read: %v", err))
	}

	// A release older than what runs is not an update, whatever its
	// signature says. The same version is taken, so an install can still put
	// a damaged executable right.
	older, comparable := isNewer(latest.TagName, running)
	if !comparable {
		return runningExecutable(fmt.Sprintf("release %s cannot be compared with the running version %s", latest.TagName, running))
	}

	if older {
		return runningExecutable(fmt.Sprintf("release %s is older than the running version %s", latest.TagName, running))
	}

	binary := latest.asset(name)
	if binary == nil {
		return runningExecutable(fmt.Sprintf("release %s carries no %s", latest.TagName, name))
	}

	sums := latest.asset(sha256SumsAsset)
	if sums == nil {
		return runningExecutable(fmt.Sprintf("release %s carries no %s", latest.TagName, sha256SumsAsset))
	}

	body, err := readBody(ctx, client, sums.BrowserDownloadURL, maxMetaBytes)
	if err != nil {
		return runningExecutable(fmt.Sprintf("the %s of release %s could not be read: %v", sha256SumsAsset, latest.TagName, err))
	}

	// The signature is checked before anything in the checksums is
	// believed. The development build does not check it; see DevBuild.
	if !DevBuild {
		fallback, err := checkSignature(ctx, client, latest, body)
		if err != nil {
			return nil, err
		}

		if fallback != "" {
			return runningExecutable(fallback)
		}
	}

	version, err := SignedVersion(body, latest.TagName)
	if errors.Is(err, ErrNoSignedVersion) {
		return runningExecutable(fmt.Sprintf("the %s of release %s names no version", sha256SumsAsset, latest.TagName))
	}

	if err != nil {
		return nil, fmt.Errorf("release %s: %w", latest.TagName, err)
	}

	older, comparable = isNewer(version, running)
	if !comparable || older {
		return runningExecutable(fmt.Sprintf("release %s is signed as %s, which is older than the running version %s or cannot be compared with it",
			latest.TagName, version, running))
	}

	want := sumFor(body, name)
	if want == "" {
		return runningExecutable(fmt.Sprintf("the %s of release %s lists no checksum for %s", sha256SumsAsset, latest.TagName, name))
	}

	path := filepath.Join(dir, name)

	got, err := downloadAsset(ctx, client, binary.BrowserDownloadURL, path)
	if err != nil {
		_ = os.Remove(path)

		return runningExecutable(fmt.Sprintf("%s of release %s could not be downloaded: %v", name, latest.TagName, err))
	}

	if !strings.EqualFold(got, want) {
		_ = os.Remove(path)

		return nil, fmt.Errorf("%s of release %s hashes to %s and its %s entry says %s",
			name, latest.TagName, got, sha256SumsAsset, want)
	}

	return &Fetched{
		Path:     path,
		Source:   SourceRelease,
		Tag:      latest.TagName,
		Verified: !DevBuild,
		cleanup:  func() { _ = os.Remove(path) },
	}, nil
}

// checkSignature holds the checksums of a release to the signature the
// release key made over them. A reason with no error is a signature that is
// not there to check (fallback); an error is one that is there and does not
// match.
func checkSignature(ctx context.Context, client *http.Client, latest *releaseInfo, sums []byte) (string, error) {
	sig := latest.asset(signatureAsset)
	if sig == nil {
		return fmt.Sprintf("release %s carries no %s", latest.TagName, signatureAsset), nil
	}

	signature, err := readBody(ctx, client, sig.BrowserDownloadURL, maxSignatureBytes)
	if err != nil {
		return fmt.Sprintf("the %s of release %s could not be read: %v", signatureAsset, latest.TagName, err), nil
	}

	if !ed25519.Verify(releaseKey, sums, signature) {
		return "", fmt.Errorf("the %s of release %s is not signed by the release key: its %s does not match it",
			sha256SumsAsset, latest.TagName, signatureAsset)
	}

	return "", nil
}

// runningExecutable is the fallback: install the file this process was
// started from, with why the release was not used.
func runningExecutable(why string) (*Fetched, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("the release was not used (%s) and this process cannot name its own executable either: %w", why, err)
	}

	return &Fetched{
		Path:   path,
		Source: SourceRunning,
		Why:    why,
	}, nil
}

// assetName is what a release calls the binary for one platform (Makefile,
// RELEASE_PLATFORMS). net-finder runs on Linux only.
func assetName(goos string, goarch string) string {
	const base = "net-finder"

	switch {
	case goos == "linux" && goarch == "amd64":
		return base + "-linux-amd64"
	case goos == "linux" && goarch == "arm64":
		return base + "-linux-arm64"
	default:
		return ""
	}
}

// releaseInfo is the part of the release API answer this needs.
type releaseInfo struct {
	TagName string         `json:"tag_name"`
	Assets  []releaseAsset `json:"assets"`
}

type releaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// asset finds one file of the release by name, or nil.
func (r *releaseInfo) asset(name string) *releaseAsset {
	for i := range r.Assets {
		if r.Assets[i].Name == name {
			return &r.Assets[i]
		}
	}

	return nil
}

// latestRelease reads the newest release.
func latestRelease(ctx context.Context, client *http.Client, url string) (*releaseInfo, error) {
	body, err := readBody(ctx, client, url, maxMetaBytes)
	if err != nil {
		return nil, err
	}

	var info releaseInfo

	err = json.Unmarshal(body, &info)
	if err != nil {
		return nil, fmt.Errorf("the answer is not a release: %w", err)
	}

	if info.TagName == "" {
		return nil, fmt.Errorf("the answer names no release")
	}

	return &info, nil
}

// downloadAsset writes url into path and returns what the bytes hash to,
// taken from the same pass that writes the file.
func downloadAsset(ctx context.Context, client *http.Client, url string, path string) (string, error) {
	resp, err := get(ctx, client, url)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return "", err
	}

	digest := sha256.New()

	err = copyInto(file, digest, resp.Body)

	closeErr := file.Close()

	if err != nil {
		return "", err
	}

	if closeErr != nil {
		return "", closeErr
	}

	// Creation went through the umask.
	err = os.Chmod(path, 0o755)
	if err != nil {
		return "", err
	}

	return hex.EncodeToString(digest.Sum(nil)), nil
}

// copyInto writes body into file and digest at once, refusing a body that
// runs past the cap.
func copyInto(file io.Writer, digest hash.Hash, body io.Reader) error {
	written, err := io.Copy(io.MultiWriter(file, digest), io.LimitReader(body, maxAssetBytes+1))
	if err != nil {
		return err
	}

	if written > maxAssetBytes {
		return fmt.Errorf("the download is larger than %d bytes", int64(maxAssetBytes))
	}

	return nil
}

// readBody reads a whole small answer, refusing one that runs past limit.
func readBody(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	resp, err := get(ctx, client, url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}

	if int64(len(body)) > limit {
		return nil, fmt.Errorf("the answer is larger than %d bytes", limit)
	}

	return body, nil
}

// get asks for url until an answer says 200 or the last try is spent. The
// caller closes the body. Connection failures, 429 and 5xx are retried; any
// other refusal (a rate limit's 403, a 404) says the same thing again and is
// not. Every address goes through checkTarget first.
func get(ctx context.Context, client *http.Client, url string) (*http.Response, error) {
	err := checkTarget(url)
	if err != nil {
		return nil, err
	}

	var lastErr error

	for attempt := 0; ; attempt++ {
		resp, err := getOnce(ctx, client, url)
		if err == nil {
			return resp, nil
		}

		lastErr = err

		if attempt >= len(retryWaits) || !worthRetrying(err) {
			return nil, lastErr
		}

		select {
		case <-ctx.Done():
			return nil, lastErr
		case <-time.After(retryWaits[attempt]):
		}
	}
}

// retryableError marks a failure that asking again may get past.
type retryableError struct {
	err error
}

func (e *retryableError) Error() string { return e.err.Error() }

func (e *retryableError) Unwrap() error { return e.err }

func worthRetrying(err error) bool {
	var retryable *retryableError

	return errors.As(err, &retryable)
}

// getOnce performs one request and hands back an answer that said 200.
func getOnce(ctx context.Context, client *http.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}

		return nil, &retryableError{err: err}
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()

		statusErr := fmt.Errorf("%s answered %s", url, resp.Status)

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
			return nil, &retryableError{err: statusErr}
		}

		return nil, statusErr
	}

	return resp, nil
}

// sumFor pulls the checksum of one file out of a SHA256SUMS body, in the
// format sha256sum writes. A leading * (binary mode) is allowed.
func sumFor(sums []byte, name string) string {
	scanner := bufio.NewScanner(bytes.NewReader(sums))

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 {
			continue
		}

		if len(fields[0]) != sha256HexLen {
			continue
		}

		listed := strings.TrimPrefix(fields[1], "*")
		if filepath.Base(listed) != name {
			continue
		}

		return strings.ToLower(fields[0])
	}

	return ""
}

// SignedVersion reads the version line out of SHA256SUMS, holds it to tag and
// answers the version it names.
//
// No line at all is ErrNoSignedVersion. Anything else that is not one line of
// "# net-finder vX.Y.Z" at the top of the file naming the version of tag is an
// error. Fetch calls it on what it downloaded, and tools/releasesign on what
// it is about to sign.
func SignedVersion(sums []byte, tag string) (string, error) {
	type versionLine struct {
		number int
		text   string
	}

	var lines []versionLine

	scanner := bufio.NewScanner(bytes.NewReader(sums))
	number := 0

	for scanner.Scan() {
		number++

		text := strings.TrimSuffix(scanner.Text(), "\r")

		// A comment whose first word is the program's name is taken as an
		// attempt at the version line however it is spaced, so a line that
		// is nearly right is refused rather than passed over.
		if !strings.HasPrefix(text, "#") {
			continue
		}

		words := strings.Fields(strings.TrimPrefix(text, "#"))
		if len(words) == 0 || words[0] != "net-finder" {
			continue
		}

		lines = append(lines, versionLine{number: number, text: text})
	}

	err := scanner.Err()
	if err != nil {
		return "", fmt.Errorf("%s could not be read for its version line: %w", sha256SumsAsset, err)
	}

	if len(lines) == 0 {
		return "", ErrNoSignedVersion
	}

	if len(lines) > 1 {
		return "", fmt.Errorf("%s names a version on %d lines, and the release build writes one", sha256SumsAsset, len(lines))
	}

	line := lines[0]
	if line.number != 1 {
		return "", fmt.Errorf("the version line of %s is line %d, and the release build writes it first", sha256SumsAsset, line.number)
	}

	fields := strings.Fields(line.text)
	if len(fields) != 3 || fields[0]+" "+fields[1]+" " != versionLinePrefix {
		return "", fmt.Errorf("the version line of %s, %q, is not %q and a version", sha256SumsAsset, line.text, versionLinePrefix)
	}

	version := fields[2]

	signed, ok := versionParts(version)
	if !ok {
		return "", fmt.Errorf("the version line of %s names %q, which is not a version", sha256SumsAsset, version)
	}

	tagged, ok := versionParts(tag)
	if !ok {
		return "", fmt.Errorf("the tag %q is not a version to hold the version line of %s to", tag, sha256SumsAsset)
	}

	if signed != tagged {
		return "", fmt.Errorf("its %s is signed as %s and the release is tagged %s", sha256SumsAsset, version, tag)
	}

	return version, nil
}

// maxRedirects is how many hops one request may take. A download takes two
// today.
const maxRedirects = 5

// releaseDomains are the domains a request may go to: the API on
// api.github.com, a browser_download_url on github.com, and the asset host
// under githubusercontent.com, which GitHub has renamed before.
var releaseDomains = []string{"github.com", "githubusercontent.com"}

// newFetchClient is the client every request here goes through, with
// timeouts the default client does not have.
func newFetchClient() *http.Client {
	return &http.Client{
		Timeout:       fetchTimeout,
		CheckRedirect: checkRedirect,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: connectTimeout}).DialContext,
			TLSHandshakeTimeout:   connectTimeout,
			ResponseHeaderTimeout: headerTimeout,
		},
	}
}

// checkRedirect refuses a redirect to plain http or off GitHub, before the
// request is made.
func checkRedirect(req *http.Request, via []*http.Request) error {
	where := req.URL.Scheme + "://" + req.URL.Host

	if len(via) > maxRedirects {
		return fmt.Errorf("the request was redirected more than %d times, last to %s", maxRedirects, where)
	}

	if req.URL.Scheme != "https" {
		return fmt.Errorf("the request was redirected to %s, which is not https", where)
	}

	if !isReleaseHost(req.URL.Hostname()) {
		return fmt.Errorf("the request was redirected to %s, which is not a GitHub host", where)
	}

	return nil
}

// isReleaseHost says whether host is one of releaseDomains or a name under
// one. The leading dot keeps notgithub.com out.
func isReleaseHost(host string) bool {
	host = strings.ToLower(host)

	for _, domain := range releaseDomains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}

	return false
}

// checkTarget is the rule every request is made under. It is a variable so
// the tests can let their own server be asked.
var checkTarget = releaseTarget

// releaseTarget refuses an address that is not https on a GitHub host. The
// asset addresses come from the API's answer, which is no more to be trusted
// than a redirect.
func releaseTarget(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("the address a request would be made to cannot be read")
	}

	where := parsed.Scheme + "://" + parsed.Host

	if parsed.Scheme != "https" {
		return fmt.Errorf("the request is to %s, which is not https", where)
	}

	if !isReleaseHost(parsed.Hostname()) {
		return fmt.Errorf("the request is to %s, which is not a GitHub host", where)
	}

	return nil
}
