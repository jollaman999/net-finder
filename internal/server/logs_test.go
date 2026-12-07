package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"net-finder/internal/auth"
	"net-finder/internal/logx"
	"net-finder/internal/settings"
)

func newLogsServer(t *testing.T) *authClient {
	t.Helper()
	dir := t.TempDir()
	am, _, err := auth.New(testDB(t, dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAuth(mux, am)
	registerLogs(mux)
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

func get(t *testing.T, c *http.Client, url string) (*http.Response, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestLogsAPI(t *testing.T) {
	a := newLogsServer(t)
	logx.SetOutput(io.Discard)
	defer logx.SetOutput(os.Stderr)
	for i := 0; i < logx.BufferLines+10; i++ {
		logx.Infof("logs api test line %d", i)
	}
	logx.Warnf("logs api last line")

	code, out := a.do("GET", "/api/logs?lines=5", "", false)
	if code != 200 {
		t.Fatalf("GET: %d %v", code, out)
	}
	lines, _ := out["lines"].([]any)
	if len(lines) != 5 || out["max"] != float64(logx.BufferLines) {
		t.Fatalf("%d lines, max %v", len(lines), out["max"])
	}
	last, _ := lines[4].(map[string]any)
	if last["level"] != "warn" || last["message"] != "logs api last line" || len(last["time"].(string)) != len("2026/12/06 11:52:16") {
		t.Fatalf("last line %v", last)
	}
	if first, _ := lines[0].(map[string]any); first["message"] != fmt.Sprintf("logs api test line %d", logx.BufferLines+6) {
		t.Fatalf("first line %v", first)
	}
	if !reflect.DeepEqual(out["file"], map[string]any{"enabled": false, "path": "", "size": float64(0)}) {
		t.Fatalf("file %v", out["file"])
	}

	for q, want := range map[string]int{"": 200, "?lines=0": 1, "?lines=-3": 1, "?lines=100000": logx.BufferLines} {
		code, out := a.do("GET", "/api/logs"+q, "", false)
		if lines, _ := out["lines"].([]any); code != 200 || len(lines) != want {
			t.Errorf("%q: %d, %d lines, want %d", q, code, len(lines), want)
		}
	}
	if code, _ := a.do("GET", "/api/logs?lines=many", "", false); code != 400 {
		t.Errorf("lines=many: %d", code)
	}
	if code, _ := a.do("POST", "/api/logs", "", true); code != 405 {
		t.Errorf("POST: %d", code)
	}

	// Without a session neither the lines nor the download are served.
	for _, p := range []string{"/api/logs", "/api/logs/download"} {
		if resp, _ := get(t, http.DefaultClient, a.base+p); resp.StatusCode != 401 {
			t.Errorf("%s without a session: %d", p, resp.StatusCode)
		}
	}
}

func TestLogsDownload(t *testing.T) {
	a := newLogsServer(t)
	logx.SetOutput(io.Discard)
	defer logx.SetOutput(os.Stderr)
	logx.Errorf("download from memory")

	resp, body := get(t, a.c, a.base+"/api/logs/download")
	if resp.StatusCode != 200 {
		t.Fatalf("download: %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type %q", ct)
	}
	cd := resp.Header.Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="net-finder-`) || !strings.HasSuffix(cd, `.log"`) {
		t.Errorf("Content-Disposition %q", cd)
	}
	if !strings.HasSuffix(body, " [ERROR] download from memory\n") {
		t.Errorf("memory download ends %q", body[max(0, len(body)-80):])
	}

	// With a file, the file is what comes down.
	p := filepath.Join(t.TempDir(), "net-finder.log")
	os.WriteFile(p, []byte("from an earlier run\n"), 0600)
	fw, err := logx.OpenFile(logx.FileConfig{Path: p, MaxSizeMB: 1})
	if err != nil {
		t.Fatal(err)
	}
	logx.SetFile(fw)
	defer logx.SetFile(nil)
	logx.Warnf("download from the file")

	resp, body = get(t, a.c, a.base+"/api/logs/download")
	if resp.StatusCode != 200 || !strings.HasPrefix(body, "from an earlier run\n") || !strings.HasSuffix(body, " [WARN] download from the file\n") {
		t.Fatalf("file download: %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Length") != fmt.Sprint(len(body)) || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment;") {
		t.Errorf("headers %v", resp.Header)
	}
	code, out := a.do("GET", "/api/logs?lines=1", "", false)
	if f, _ := out["file"].(map[string]any); code != 200 || f["enabled"] != true || f["path"] != p || f["size"] != float64(len(body)) {
		t.Fatalf("file status %d %v", code, out["file"])
	}
}

func TestSettingsLogLevelAppliesNow(t *testing.T) {
	a, api, _ := newSettingsServer(t, settings.Defaults(), nil)
	var set []logx.Level
	api.setLevel = func(lv logx.Level) { set = append(set, lv) }

	code, out := a.do("PUT", "/api/settings", `{"log":{"level":"debug"}}`, true)
	if code != 200 {
		t.Fatalf("PUT level: %d %v", code, out)
	}
	if want := []any{map[string]any{"name": "log.level", "from": "info", "to": "debug", "applied": "now"}}; !reflect.DeepEqual(out["changes"], want) {
		t.Fatalf("changes %v", out["changes"])
	}
	if out["restartRequired"] != false || !reflect.DeepEqual(set, []logx.Level{logx.LevelDebug}) {
		t.Fatalf("restartRequired %v, levels set %v", out["restartRequired"], set)
	}
	if _, out = a.do("GET", "/api/settings", "", false); !reflect.DeepEqual(out["pendingRestart"], []any{}) {
		t.Fatalf("pendingRestart after a level change: %v", out["pendingRestart"])
	}

	code, out = a.do("PUT", "/api/settings", `{"log":{"file":{"enabled":true,"maxSizeMB":50}}}`, true)
	want := []any{
		map[string]any{"name": "log.file.enabled", "from": false, "to": true, "applied": "restart"},
		map[string]any{"name": "log.file.maxSizeMB", "from": float64(100), "to": float64(50), "applied": "restart"},
	}
	if code != 200 || !reflect.DeepEqual(out["changes"], want) || out["restartRequired"] != true {
		t.Fatalf("PUT file: %d %v", code, out)
	}
	if len(set) != 1 {
		t.Fatalf("a file change set the level: %v", set)
	}
	_, out = a.do("GET", "/api/settings", "", false)
	wantPending := []any{
		map[string]any{"name": "log.file.enabled", "running": false, "stored": true},
		map[string]any{"name": "log.file.maxSizeMB", "running": float64(100), "stored": float64(50)},
	}
	if !reflect.DeepEqual(out["pendingRestart"], wantPending) {
		t.Fatalf("pendingRestart %v", out["pendingRestart"])
	}

	for _, c := range []struct{ body, field string }{
		{`{"log":{"level":"verbose"}}`, "log.level"},
		{`{"log":{"file":{"path":"relative.log"}}}`, "log.file.path"},
		{`{"log":{"file":{"maxSizeMB":0}}}`, "log.file.maxSizeMB"},
		{`{"log":{"file":{"maxBackups":-1}}}`, "log.file.maxBackups"},
	} {
		if code, out := a.do("PUT", "/api/settings", c.body, true); code != 400 || out["field"] != c.field {
			t.Errorf("%s: %d %v", c.body, code, out)
		}
	}
	if code, _ := a.do("PUT", "/api/settings", `{"log":{"lvl":"debug"}}`, true); code != 400 {
		t.Errorf("unknown log field: %d", code)
	}
	if len(set) != 1 {
		t.Fatalf("refused updates set the level: %v", set)
	}
}
