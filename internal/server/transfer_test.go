package server

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-finder/internal/alert"
	"net-finder/internal/auth"
	"net-finder/internal/models"
	"net-finder/internal/settings"
)

func newTransferServer(t *testing.T, locked []string) (*authClient, *settings.Store, *alert.AlertManager) {
	t.Helper()
	dir := t.TempDir()
	store := testDB(t, dir)
	am, _, err := auth.New(store, dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := settings.Load(store, dir)
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := alert.NewAlertManager(store, dir)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAuth(mux, am)
	(&transferAPI{am: am, st: st, alerts: alerts, locked: locked, version: "test",
		ifaceExists: func(n string) bool { return n == "eth0" }}).register(mux)
	ts := httptest.NewServer(http.NewCrossOriginProtection().Handler(limitBody(requireAuth(am, mux))))
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	a := &authClient{t: t, base: ts.URL, c: &http.Client{Jar: jar}}
	b, _ := os.ReadFile(filepath.Join(dir, "initial-password"))
	a.do("POST", "/api/login", `{"password":"`+strings.TrimSpace(string(b))+`"}`, false)
	if code, _ := a.do("POST", "/api/setup", `{"username":"admin","password":"correct horse"}`, true); code != 200 {
		t.Fatalf("setup: %d", code)
	}
	return a, st, alerts
}

// An export taken, the settings and rules changed, and the file imported
// again puts back what was exported, the SMTP password included.
func TestExportImportSettings(t *testing.T) {
	a, st, alerts := newTransferServer(t, []string{"port"})
	iface, rate := "eth0", 20
	if _, _, err := st.Update(settings.Patch{GeneralPatch: settings.GeneralPatch{Interface: &iface, ARPRate: &rate}}, nil, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	alerts.AddConfig(models.AlertConfig{ID: "r1", SmtpHost: "smtp.example.com", SmtpAuth: true, SmtpUser: "u", SmtpPass: "smtp secret", SmtpFrom: "a@example.com", SmtpTo: "b@example.com"})

	if code, out := a.do("POST", "/api/export/settings", `{"password":"file pass","accountPassword":"wrong"}`, true); code != 403 || out["code"] != "bad_credentials" {
		t.Fatalf("export with a wrong account password: %d %v", code, out)
	}
	code, out := a.do("POST", "/api/export/settings", `{"password":"file pass","accountPassword":"correct horse"}`, true)
	file, _ := out["file"].(string)
	if code != 200 || !strings.HasPrefix(file, "nfpwenc:v1:") || strings.Contains(file, "smtp secret") {
		t.Fatalf("export: %d %v", code, out)
	}

	other, slow := "eth9", 99
	if _, _, err := st.Update(settings.Patch{GeneralPatch: settings.GeneralPatch{Interface: &other, ARPRate: &slow}}, nil, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	alerts.ReplaceConfigs(nil)

	if code, out := a.do("POST", "/api/import/settings", `{"password":"nope","file":"`+file+`","accountPassword":"correct horse"}`, true); code != 400 {
		t.Fatalf("import with a wrong file password: %d %v", code, out)
	}
	if code, out := a.do("POST", "/api/import/settings", `{"password":"file pass","file":"not a file","accountPassword":"correct horse"}`, true); code != 400 {
		t.Fatalf("import of junk: %d %v", code, out)
	}
	code, out = a.do("POST", "/api/import/settings", `{"password":"file pass","file":"`+file+`","accountPassword":"correct horse"}`, true)
	if code != 200 {
		t.Fatalf("import: %d %v", code, out)
	}
	if skipped, _ := out["skipped"].([]any); len(skipped) != 1 || skipped[0] != "port" {
		t.Errorf("skipped = %v, want the locked port", out["skipped"])
	}
	got := st.Get()
	if got.Interface != "eth0" || got.ARPRate != 20 {
		t.Errorf("settings after import: interface %q, arpRate %d", got.Interface, got.ARPRate)
	}
	rules := alerts.GetConfigs()
	if len(rules) != 1 || rules[0].ID != "r1" || rules[0].SmtpPass != "smtp secret" {
		t.Errorf("rules after import: %+v", rules)
	}
}

// A file naming an interface this machine lacks leaves the interface alone.
func TestImportSkipsMissingInterface(t *testing.T) {
	a, st, _ := newTransferServer(t, nil)
	other := "eth7"
	st.Update(settings.Patch{GeneralPatch: settings.GeneralPatch{Interface: &other}}, nil, func(string) bool { return true })
	_, out := a.do("POST", "/api/export/settings", `{"password":"file pass","accountPassword":"correct horse"}`, true)
	file := out["file"].(string)
	here := "eth0"
	st.Update(settings.Patch{GeneralPatch: settings.GeneralPatch{Interface: &here}}, nil, func(string) bool { return true })
	code, out := a.do("POST", "/api/import/settings", `{"password":"file pass","file":"`+file+`","accountPassword":"correct horse"}`, true)
	if skipped, _ := out["skipped"].([]any); code != 200 || len(skipped) != 1 || skipped[0] != "interface" {
		t.Fatalf("import: %d %v", code, out)
	}
	if got := st.Get().Interface; got != "eth0" {
		t.Errorf("interface after import = %q, want eth0 kept", got)
	}
}

// A settings file bigger than the usual body limit still gets in.
func TestImportBodyLimit(t *testing.T) {
	var big strings.Builder
	big.WriteString(`{"password":"x","accountPassword":"y","file":"`)
	big.WriteString(strings.Repeat("A", 200<<10))
	big.WriteString(`"}`)
	for path, want := range map[string]bool{"/api/import/settings": true, "/api/alerts": false} {
		var got bool
		h := limitBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var v map[string]any
			got = json.NewDecoder(r.Body).Decode(&v) == nil
		}))
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", path, strings.NewReader(big.String())))
		if got != want {
			t.Errorf("%s: a 200 KB body read = %v, want %v", path, got, want)
		}
	}
}
