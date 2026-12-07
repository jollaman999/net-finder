package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/auth"
	"net-finder/internal/install"
	"net-finder/internal/settings"
)

// newUpdateServer serves the update API behind the login, with an admin
// logged in whose password is "correct horse".
func newUpdateServer(t *testing.T, h *UpdateHandler) *authClient {
	t.Helper()
	dir := t.TempDir()
	am, _, err := auth.New(testDB(t, dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAuth(mux, am)
	h.register(mux, am)
	ts := httptest.NewServer(http.NewCrossOriginProtection().Handler(limitBody(requireAuth(am, mux))))
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	a := &authClient{t: t, base: ts.URL, c: &http.Client{Jar: jar}}
	b, _ := os.ReadFile(filepath.Join(dir, "initial-password"))
	if code, _ := a.do("POST", "/api/login", `{"password":"`+strings.TrimSpace(string(b))+`"}`, false); code != 200 {
		t.Fatalf("initial login: %d", code)
	}
	if code, _ := a.do("POST", "/api/setup", `{"username":"admin","password":"correct horse"}`, true); code != 200 {
		t.Fatalf("setup: %d", code)
	}
	return a
}

func checkAnswering(latest install.Latest, err error) func(context.Context, string) (install.Latest, error) {
	return func(context.Context, string) (install.Latest, error) { return latest, err }
}

var newerRelease = install.Latest{Tag: "v5.0.0", Newer: true, Comparable: true, Notes: []install.ReleaseNote{
	{Tag: "v5.0.0", Published: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC), Body: "## Added\n- updates", URL: "https://github.com/jollaman999/net-finder/releases/tag/v5.0.0"},
}}

func TestUpdateGetBeforeAnyLook(t *testing.T) {
	a := newUpdateServer(t, NewUpdateHandler("", true, checkAnswering(newerRelease, nil), func() error { return nil }, nil))

	code, out := a.do("GET", "/api/update", "", false)
	if code != 200 {
		t.Fatalf("GET: %d %v", code, out)
	}
	want := map[string]any{
		"version": "dev", "devBuild": install.DevBuild, "latest": "", "newer": false, "comparable": false,
		"checkedAt": nil, "problem": "", "notes": []any{}, "installable": true, "installProblem": "", "installRunning": false,
	}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("GET\n got %v\nwant %v", out, want)
	}
}

func TestUpdateCheck(t *testing.T) {
	var fail atomic.Bool
	check := func(ctx context.Context, v string) (install.Latest, error) {
		if v != "v4.1.5" {
			t.Errorf("checked with version %q", v)
		}
		if fail.Load() {
			return install.Latest{}, errors.New("the latest release could not be read: api.github.com answered 403")
		}
		return newerRelease, nil
	}
	a := newUpdateServer(t, NewUpdateHandler("v4.1.5", false, check, nil, nil))

	code, out := a.do("POST", "/api/update/check", "", true)
	if code != 200 || out["latest"] != "v5.0.0" || out["newer"] != true || out["comparable"] != true || out["checkedAt"] == nil {
		t.Fatalf("check: %d %v", code, out)
	}
	notes, _ := out["notes"].([]any)
	if len(notes) != 1 {
		t.Fatalf("notes %v", out["notes"])
	}
	note := notes[0].(map[string]any)
	if note["tag"] != "v5.0.0" || note["publishedAt"] != "2026-12-08T00:00:00Z" || note["body"] != "## Added\n- updates" ||
		note["url"] != "https://github.com/jollaman999/net-finder/releases/tag/v5.0.0" {
		t.Fatalf("note %v", note)
	}

	fail.Store(true)
	code, out = a.do("POST", "/api/update/check", "", true)
	if code != http.StatusBadGateway || out["code"] != "check_failed" || !strings.Contains(fmt.Sprint(out["error"]), "403") {
		t.Fatalf("failed check: %d %v", code, out)
	}
	// A failed check is not "up to date".
	if _, out = a.do("GET", "/api/update", "", false); out["problem"] == "" || out["newer"] != false || out["latest"] != "" {
		t.Fatalf("after a failed check: %v", out)
	}

	if code, _ := a.do("GET", "/api/update/check", "", false); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET of check: %d", code)
	}
}

func TestUpdateInstall(t *testing.T) {
	var started atomic.Int32
	var startErr atomic.Pointer[error]
	start := func() error {
		if err := startErr.Load(); err != nil {
			return *err
		}
		started.Add(1)
		return nil
	}
	latest := install.Latest{Tag: "v4.1.5", Comparable: true}
	check := func(context.Context, string) (install.Latest, error) { return latest, nil }
	h := NewUpdateHandler("v4.1.5", true, check, start, nil)
	a := newUpdateServer(t, h)

	a.do("POST", "/api/update/check", "", true)
	if code, out := a.do("POST", "/api/update/install", `{"accountPassword":"correct horse"}`, true); code != 409 || out["code"] != "nothing_newer" {
		t.Fatalf("nothing newer: %d %v", code, out)
	}

	latest = newerRelease
	a.do("POST", "/api/update/check", "", true)
	if code, out := a.do("POST", "/api/update/install", `{}`, true); code != 400 || out["code"] != "reauth_required" {
		t.Fatalf("no password: %d %v", code, out)
	}
	if code, out := a.do("POST", "/api/update/install", `{"accountPassword":"wrong"}`, true); code != 403 || out["code"] != "bad_credentials" {
		t.Fatalf("wrong password: %d %v", code, out)
	}
	if started.Load() != 0 {
		t.Fatal("an install started before the password was right")
	}

	code, out := a.do("POST", "/api/update/install", `{"accountPassword":"correct horse"}`, true)
	if code != 200 || out["installRunning"] != true || started.Load() != 1 {
		t.Fatalf("install: %d %v, started %d", code, out, started.Load())
	}
	if code, out := a.do("POST", "/api/update/install", `{"accountPassword":"correct horse"}`, true); code != 409 || out["code"] != "install_running" {
		t.Fatalf("second install: %d %v", code, out)
	}

	h.InstallEnded("release v5.0.0: its SHA256SUMS is signed as v4.9.0")
	if _, out := a.do("GET", "/api/update", "", false); out["installRunning"] != false || !strings.Contains(fmt.Sprint(out["installProblem"]), "signed as v4.9.0") {
		t.Fatalf("after the install ended: %v", out)
	}
	// A reason read off the disk is not the last one's once an install was
	// begun here.
	h.InstallEndedBefore("an older reason")
	if _, out := a.do("GET", "/api/update", "", false); out["installProblem"] == "an older reason" {
		t.Fatal("an older reason replaced the last install's")
	}

	held := fmt.Errorf("held: %w", install.ErrInstallRunning)
	startErr.Store(&held)
	if code, out := a.do("POST", "/api/update/install", `{"accountPassword":"correct horse"}`, true); code != 409 || out["code"] != "install_running" {
		t.Fatalf("lock held elsewhere: %d %v", code, out)
	}
	missing := errors.New("systemd-run is missing")
	startErr.Store(&missing)
	if code, out := a.do("POST", "/api/update/install", `{"accountPassword":"correct horse"}`, true); code != 500 || out["code"] != "install_failed" {
		t.Fatalf("a start that failed: %d %v", code, out)
	}
	// A start that failed brought the flag down again.
	if _, out := a.do("GET", "/api/update", "", false); out["installRunning"] != false {
		t.Fatalf("after a failed start: %v", out)
	}
}

func TestUpdateInstallNotARegisteredService(t *testing.T) {
	a := newUpdateServer(t, NewUpdateHandler("v4.1.5", false, checkAnswering(newerRelease, nil),
		func() error { t.Error("started"); return nil }, nil))
	a.do("POST", "/api/update/check", "", true)
	if code, out := a.do("POST", "/api/update/install", `{"accountPassword":"correct horse"}`, true); code != 409 || out["code"] != "not_installable" {
		t.Fatalf("%d %v", code, out)
	}
}

func TestUpdateInstallRunningFollowsTheLock(t *testing.T) {
	var held atomic.Bool
	a := newUpdateServer(t, NewUpdateHandler("v4.1.5", true, checkAnswering(newerRelease, nil), nil, held.Load))
	held.Store(true)
	if _, out := a.do("GET", "/api/update", "", false); out["installRunning"] != true {
		t.Fatalf("lock held: %v", out)
	}
}

func TestUpdateLooksAreKeptAndRestoredAgainstTheRunningVersion(t *testing.T) {
	var kept []byte
	before := NewUpdateHandler("v4.1.5", true, checkAnswering(newerRelease, nil), nil, nil)
	before.KeepLooks(func(saved []byte) { kept = saved })
	before.Look(context.Background())
	if !before.NewerAvailable() || len(kept) == 0 {
		t.Fatalf("newer %v kept %s", before.NewerAvailable(), kept)
	}

	// The process after the update runs the release the look found.
	after := NewUpdateHandler("v5.0.0", true, nil, nil, nil)
	if err := after.RestoreLook(kept); err != nil {
		t.Fatal(err)
	}
	view := after.view()
	if view.Latest != "v5.0.0" || view.Newer || !view.Comparable || view.CheckedAt == nil || len(view.Notes) != 1 {
		t.Fatalf("restored %+v", view)
	}
	if after.NewerAvailable() {
		t.Fatal("a restored look offers the version that runs")
	}

	// A process that did not update still sees the release as newer.
	same := NewUpdateHandler("v4.1.5", true, nil, nil, nil)
	if err := same.RestoreLook(kept); err != nil || !same.NewerAvailable() {
		t.Fatalf("restored on the old version: %v %v", same.NewerAvailable(), err)
	}

	for _, bad := range []string{"", "{", `{"checkedAt":"0001-01-01T00:00:00Z","latest":"v5.0.0"}`, `{"checkedAt":"2026-12-08T00:00:00Z"}`} {
		if err := NewUpdateHandler("v4.1.5", true, nil, nil, nil).RestoreLook([]byte(bad)); err == nil {
			t.Errorf("RestoreLook(%q) took it", bad)
		}
	}
}

func TestUpdateAutoInstallNeedsThePassword(t *testing.T) {
	a, api, _ := newSettingsServer(t, settings.Defaults(), nil)
	if code, out := a.do("PUT", "/api/settings", `{"update":{"autoInstall":true}}`, true); code != 400 || out["code"] != "reauth_required" {
		t.Fatalf("no password: %d %v", code, out)
	}
	if code, out := a.do("PUT", "/api/settings", `{"update":{"autoInstall":true},"currentPassword":"wrong"}`, true); code != 403 {
		t.Fatalf("wrong password: %d %v", code, out)
	}
	if api.store.Get().Update.AutoInstall {
		t.Fatal("turned on without the password")
	}
	if code, out := a.do("PUT", "/api/settings", `{"update":{"autoInstall":true},"currentPassword":"correct horse"}`, true); code != 200 || out["restartRequired"] != false {
		t.Fatalf("with the password: %d %v", code, out)
	}
	// Turning it off and changing the check need no password.
	if code, out := a.do("PUT", "/api/settings", `{"update":{"autoInstall":false,"checkIntervalHours":6,"checkEnabled":false}}`, true); code != 200 {
		t.Fatalf("off: %d %v", code, out)
	}
	if got := api.store.Get().Update; got.AutoInstall || got.CheckIntervalHours != 6 || got.CheckEnabled {
		t.Fatalf("stored %+v", got)
	}
}
