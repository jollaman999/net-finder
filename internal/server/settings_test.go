package server

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"net-finder/internal/auth"
	"net-finder/internal/settings"
)

// newSettingsServer serves the settings API behind the login and returns a
// client already logged in, with its CSRF token.
func newSettingsServer(t *testing.T, running settings.Settings, locked []string) (*authClient, *settingsAPI, string) {
	t.Helper()
	dir := t.TempDir()
	am, _, err := auth.New(testDB(t, dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := settings.Load(testDB(t, dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	api := newSettingsAPI(st, am, running, locked)
	api.ifaceExists = func(n string) bool { return n == "eth0" }
	api.restartDelay = 10 * time.Millisecond
	api.cleanup = func() {}
	api.executable = func() (string, error) { return "/usr/local/bin/net-finder", nil }
	api.exec = func(string, []string, []string) error { t.Error("exec called without a fake"); return nil }

	mux := http.NewServeMux()
	registerAuth(mux, am)
	api.register(mux)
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
	return a, api, dir
}

func TestSettingsGetShape(t *testing.T) {
	running := settings.Defaults()
	running.Port = 7070
	a, _, _ := newSettingsServer(t, running, []string{"port"})

	code, out := a.do("GET", "/api/settings", "", false)
	if code != 200 {
		t.Fatalf("GET: %d %v", code, out)
	}
	st, _ := out["settings"].(map[string]any)
	if st["port"] != float64(9090) || st["mode"] != "both" || st["autoScan"] != true || st["synRate"] != float64(20000) {
		t.Fatalf("settings %v", st)
	}
	if run, _ := out["running"].(map[string]any); run["port"] != float64(7070) {
		t.Fatalf("running %v", out["running"])
	}
	if !reflect.DeepEqual(out["locked"], []any{"port"}) {
		t.Fatalf("locked %v", out["locked"])
	}
	// port differs, but the command line holds it: nothing pending.
	if !reflect.DeepEqual(out["pendingRestart"], []any{}) {
		t.Fatalf("pendingRestart %v", out["pendingRestart"])
	}

	// Without a session there is nothing to see.
	req, _ := http.NewRequest("GET", a.base+"/api/settings", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("GET without a session: %d", resp.StatusCode)
	}
}

func TestSettingsPutPartial(t *testing.T) {
	a, _, dir := newSettingsServer(t, settings.Defaults(), nil)

	if code, _ := a.do("PUT", "/api/settings", `{"synRate":5000}`, false); code != 403 {
		t.Fatalf("PUT without CSRF token: %d", code)
	}

	code, out := a.do("PUT", "/api/settings", `{"synRate":5000,"interface":"eth0"}`, true)
	if code != 200 {
		t.Fatalf("PUT: %d %v", code, out)
	}
	want := []any{
		map[string]any{"name": "interface", "from": "", "to": "eth0", "applied": "restart"},
		map[string]any{"name": "synRate", "from": float64(20000), "to": float64(5000), "applied": "restart"},
	}
	if !reflect.DeepEqual(out["changes"], want) {
		t.Fatalf("changes %v", out["changes"])
	}
	if out["restartRequired"] != true {
		t.Fatalf("restartRequired %v", out["restartRequired"])
	}
	st, _ := out["settings"].(map[string]any)
	if st["synRate"] != float64(5000) || st["port"] != float64(9090) || st["arpRate"] != float64(10) {
		t.Fatalf("settings after PUT %v", st)
	}
	reloaded, err := settings.Load(testDB(t, dir), dir)
	if err != nil || reloaded.Get().SYNRate != 5000 || reloaded.Get().Interface != "eth0" {
		t.Fatalf("file after PUT: %+v %v", reloaded.Get(), err)
	}

	code, out = a.do("GET", "/api/settings", "", false)
	wantPending := []any{
		map[string]any{"name": "interface", "running": "", "stored": "eth0"},
		map[string]any{"name": "synRate", "running": float64(20000), "stored": float64(5000)},
	}
	if code != 200 || !reflect.DeepEqual(out["pendingRestart"], wantPending) {
		t.Fatalf("pendingRestart after PUT: %d %v", code, out["pendingRestart"])
	}

	// Putting the running values back leaves nothing to restart for.
	code, out = a.do("PUT", "/api/settings", `{"synRate":20000,"interface":""}`, true)
	if code != 200 || out["restartRequired"] != false {
		t.Fatalf("PUT back: %d %v", code, out)
	}
	if _, out = a.do("GET", "/api/settings", "", false); !reflect.DeepEqual(out["pendingRestart"], []any{}) {
		t.Fatalf("pendingRestart after putting values back: %v", out["pendingRestart"])
	}
}

func TestSettingsPutRefused(t *testing.T) {
	a, _, dir := newSettingsServer(t, settings.Defaults(), []string{"port"})

	cases := []struct {
		body, field, code string
	}{
		{`{"port":8080}`, "port", "locked"},
		{`{"arpRate":0}`, "arpRate", ""},
		{`{"mode":"ipv5"}`, "mode", ""},
		{`{"subnets":"192.0.2.0/24,nope"}`, "subnets", ""},
		{`{"interface":"nope0"}`, "interface", ""},
	}
	for _, c := range cases {
		code, out := a.do("PUT", "/api/settings", c.body, true)
		if code != 400 || out["field"] != c.field || (out["code"] == "locked") != (c.code == "locked") {
			t.Errorf("%s: %d %v", c.body, code, out)
		}
	}
	for _, body := range []string{`{"port":`, `{"prot":8080}`, `{"port":"8080"}`} {
		if code, out := a.do("PUT", "/api/settings", body, true); code != 400 {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, settings.FileName)); !os.IsNotExist(err) {
		t.Fatalf("refused updates wrote the file: %v", err)
	}
	// The locked field sent at its stored value is accepted.
	if code, out := a.do("PUT", "/api/settings", `{"port":9090,"arpRate":20}`, true); code != 200 {
		t.Fatalf("unchanged locked field: %d %v", code, out)
	}
}

func TestRestartExecsAfterAnswering(t *testing.T) {
	a, api, _ := newSettingsServer(t, settings.Defaults(), nil)
	type call struct {
		exe  string
		args []string
	}
	called := make(chan call, 2)
	cleaned := make(chan struct{}, 2)
	api.cleanup = func() { cleaned <- struct{}{} }
	api.exec = func(exe string, args, env []string) error {
		called <- call{exe, args}
		return nil
	}
	api.restartDelay = 200 * time.Millisecond

	if code, out := a.do("GET", "/api/restart", "", false); code != 200 || out["inPlace"] != true {
		t.Fatalf("GET /api/restart: %d %v", code, out)
	}
	if code, _ := a.do("POST", "/api/restart", "", false); code != 403 {
		t.Fatalf("POST without CSRF token: %d", code)
	}

	start := time.Now()
	code, out := a.do("POST", "/api/restart", "", true)
	if code != 200 || out["status"] != "restarting" {
		t.Fatalf("POST /api/restart: %d %v", code, out)
	}
	select {
	case <-called:
		t.Fatal("exec ran before the answer was back")
	default:
	}
	// A second press while the first is pending does not exec twice.
	if code, _ := a.do("POST", "/api/restart", "", true); code != 200 {
		t.Fatalf("second POST: %d", code)
	}

	select {
	case c := <-called:
		if time.Since(start) < api.restartDelay {
			t.Errorf("exec after %v, before the delay", time.Since(start))
		}
		if c.exe != "/usr/local/bin/net-finder" || !reflect.DeepEqual(c.args, os.Args) {
			t.Errorf("exec %q %v", c.exe, c.args)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("exec was never called")
	}
	select {
	case <-cleaned:
	default:
		t.Error("conntrack exemption not removed before exec")
	}
	time.Sleep(3 * api.restartDelay)
	if len(called) != 0 {
		t.Fatal("exec called twice")
	}
}

func TestSettingsPutRefusesSystemLogPath(t *testing.T) {
	a, _, _ := newSettingsServer(t, settings.Defaults(), nil)
	code, out := a.do("PUT", "/api/settings", `{"log":{"file":{"path":"/etc/passwd"}}}`, true)
	if code != 400 || out["field"] != "log.file.path" || !strings.Contains(fmt.Sprint(out["error"]), "/etc") {
		t.Fatalf("PUT /etc/passwd: %d %v, want 400 on log.file.path", code, out)
	}
}

// The settings screen shows each numeric setting's range as the server gives
// it, and the session answer, asked before login too, carries the page's
// fingerprint, so a tab opened on another build can tell and load again.
func TestSettingsRangesAndPageFingerprint(t *testing.T) {
	a, _, _ := newSettingsServer(t, settings.Defaults(), nil)
	code, out := a.do("GET", "/api/settings", "", false)
	if code != 200 {
		t.Fatalf("GET: %d %v", code, out)
	}
	ranges, _ := out["ranges"].(map[string]any)
	syn, _ := ranges["synRate"].(map[string]any)
	port, _ := ranges["port"].(map[string]any)
	if syn["min"] != float64(1) || syn["max"] != float64(settings.MaxSYNRate) || port["max"] != float64(65535) {
		t.Fatalf("ranges %v", ranges)
	}
	code, out = a.do("GET", "/api/session", "", false)
	if code != 200 || out["page"] != pageFingerprint || len(pageFingerprint) != 16 {
		t.Fatalf("session: %d %v, want page %q", code, out, pageFingerprint)
	}
	if code, out := a.do("PUT", "/api/settings", `{"synRate": 100001}`, true); code != 400 || out["field"] != "synRate" {
		t.Fatalf("synRate above its maximum: %d %v", code, out)
	}
}
