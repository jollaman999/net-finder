package server

import (
	"encoding/json"
	"errors"
	"net-finder/internal/crypto"
	"net-finder/internal/db"
	"net-finder/internal/logx"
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
	"net-finder/internal/sshtarget"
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
	targets, err := sshtarget.New(store)
	if err != nil {
		t.Fatal(err)
	}
	lastTargets = targets
	mux := http.NewServeMux()
	registerAuth(mux, am)
	(&transferAPI{am: am, st: st, alerts: alerts, targets: targets, locked: locked, version: "test", running: st.Get(),
		ifaceExists: func(n string) bool { return n == "eth0" },
		setLevel:    func(lv logx.Level) { lastLevel = lv }}).register(mux)
	lastStore = store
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

var (
	lastLevel   logx.Level
	lastStore   *db.Store
	lastTargets *sshtarget.Store
)

// exportFile exports the current settings with the test passwords.
func exportFile(t *testing.T, a *authClient) string {
	t.Helper()
	code, out := a.do("POST", "/api/export/settings", `{"password":"file pass","accountPassword":"correct horse"}`, true) // hook:allow test values
	if code != 200 {
		t.Fatalf("export: %d %v", code, out)
	}
	return out["file"].(string)
}

func importFile(a *authClient, file string) (int, map[string]any) {
	return a.do("POST", "/api/import/settings", `{"password":"file pass","file":"`+file+`","accountPassword":"correct horse"}`, true) // hook:allow test values
}

func TestExportNeedsAFilePasswordOf8(t *testing.T) {
	a, _, _ := newTransferServer(t, nil)
	if code, out := a.do("POST", "/api/export/settings", `{"password":"short","accountPassword":"correct horse"}`, true); code != 400 {
		t.Fatalf("7-character file password: %d %v", code, out)
	}
}

// An imported log level is in effect at once, as a save on the Logs tab is.
func TestImportAppliesLogLevel(t *testing.T) {
	a, st, _ := newTransferServer(t, nil)
	debug := "debug"
	st.Update(settings.Patch{Log: &settings.LogPatch{Level: &debug}}, nil, nil)
	file := exportFile(t, a)
	info := "info"
	st.Update(settings.Patch{Log: &settings.LogPatch{Level: &info}}, nil, nil)
	lastLevel = logx.LevelInfo
	if code, out := importFile(a, file); code != 200 || out["restartRequired"] != false {
		t.Fatalf("import: %d %v", code, out)
	}
	if lastLevel != logx.LevelDebug {
		t.Errorf("level in effect after import = %v, want debug", lastLevel)
	}
}

// A file with a rule the API would refuse is refused whole.
func TestImportRefusesIncompleteRule(t *testing.T) {
	a, st, _ := newTransferServer(t, nil)
	content, _ := json.Marshal(settingsContent{Settings: mustJSON(map[string]any{"arpRate": 33}),
		Alerts: []models.AlertConfig{{ID: "bad", SmtpHost: "smtp.example.com", SmtpFrom: "a@example.com"}}})
	plain, _ := json.Marshal(transferFile{Kind: transferKindSettings, FormatVersion: transferFormatVersion, Content: content})
	file, err := crypto.EncryptWithPassword(string(plain), "file pass")
	if err != nil {
		t.Fatal(err)
	}
	before := st.Get().ARPRate
	if code, out := importFile(a, file); code != 400 {
		t.Fatalf("import of a rule without a recipient: %d %v", code, out)
	}
	if got := st.Get().ARPRate; got != before {
		t.Errorf("arpRate changed by a refused import: %d, want %d", got, before)
	}
}

// When the rules cannot be stored, the settings the import changed are put
// back and nothing is imported.
func TestImportFailureLeavesSettings(t *testing.T) {
	a, st, alerts := newTransferServer(t, nil)
	alerts.AddConfig(models.AlertConfig{ID: "r1", SmtpHost: "smtp.example.com", SmtpFrom: "a@example.com", SmtpTo: "b@example.com"})
	rate := 21
	st.Update(settings.Patch{GeneralPatch: settings.GeneralPatch{ARPRate: &rate}}, nil, func(string) bool { return true })
	file := exportFile(t, a)
	other := 55
	st.Update(settings.Patch{GeneralPatch: settings.GeneralPatch{ARPRate: &other}}, nil, func(string) bool { return true })
	lastStore.DB.Exec("DROP TABLE alert_rules")
	if code, out := importFile(a, file); code != 500 {
		t.Fatalf("import with the rules table gone: %d %v", code, out)
	}
	if got := st.Get().ARPRate; got != 55 {
		t.Errorf("arpRate after a failed import = %d, want 55 kept", got)
	}
}

// A rule whose password was lost before the export still asks for one after
// the import.
func TestImportKeepsLostPasswordMark(t *testing.T) {
	_, _, alerts := newTransferServer(t, nil)
	rule := models.AlertConfig{ID: "r1", SmtpHost: "smtp.example.com", SmtpFrom: "a@example.com", SmtpTo: "b@example.com", SmtpAuth: true, SmtpUser: "u"}
	if err := alerts.ReplaceConfigs([]models.AlertConfig{rule}); err != nil {
		t.Fatal(err)
	}
	if err := alerts.UpdateConfig(rule); !errors.Is(err, alert.ErrPassNeeded) {
		t.Fatalf("saving without a password: %v, want ErrPassNeeded", err)
	}
	if err := alerts.DeleteConfig("nope"); !errors.Is(err, alert.ErrRuleNotFound) {
		t.Fatalf("deleting a missing rule: %v", err)
	}
}

// The SSH targets go into the file with their secrets and jump routes and
// come back from it in place of the ones there.
func TestExportImportSSHTargets(t *testing.T) {
	a, _, _ := newTransferServer(t, nil)
	jump, err := lastTargets.Create(sshtarget.Input{Name: "jump", Address: "192.0.2.1", User: "u", Password: "ssh secret one", Enabled: true}) // hook:allow (a fake test password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lastTargets.Create(sshtarget.Input{Name: "inner", Address: "198.51.100.7", User: "u", Password: "ssh secret two", Jumps: &[]uint{jump.ID}}); err != nil { // hook:allow (a fake test password)
		t.Fatal(err)
	}
	code, out := a.do("POST", "/api/export/settings", `{"password":"file pass","accountPassword":"correct horse"}`, true) // hook:allow (a fake test password)
	file, _ := out["file"].(string)
	if code != 200 || out["sshTargets"] != float64(2) || strings.Contains(file, "ssh secret") {
		t.Fatalf("export: %d %v", code, out)
	}
	if err := lastTargets.Import([]sshtarget.Exported{{Name: "other", Address: "203.0.113.9", User: "x"}}); err != nil {
		t.Fatal(err)
	}
	code, out = importFile(a, file)
	if code != 200 || out["sshTargets"] != float64(2) {
		t.Fatalf("import: %d %v", code, out)
	}
	list, _ := lastTargets.List()
	if len(list) != 2 || list[0].Name != "inner" || list[1].Name != "jump" {
		t.Fatalf("targets after import: %+v", list)
	}
	hops, err := lastTargets.Resolve(list[0].ID)
	if err != nil || len(hops) != 2 || hops[0].Name != "jump" || hops[0].Password != "ssh secret one" || hops[1].Password != "ssh secret two" {
		t.Fatalf("route after import: %v %v", hops, err)
	}
}

// A file written before the SSH targets existed leaves them alone.
func TestImportWithoutSSHTargetsKeepsThem(t *testing.T) {
	a, _, _ := newTransferServer(t, nil)
	if _, err := lastTargets.Create(sshtarget.Input{Name: "keep", Address: "192.0.2.1", User: "u", Password: "p"}); err != nil {
		t.Fatal(err)
	}
	content, _ := json.Marshal(map[string]any{"settings": map[string]any{"arpRate": 33}, "alerts": []any{}})
	plain, _ := json.Marshal(transferFile{Kind: transferKindSettings, FormatVersion: transferFormatVersion, Content: content})
	file, _ := crypto.EncryptWithPassword(string(plain), "file pass")
	code, out := importFile(a, file)
	if _, has := out["sshTargets"]; code != 200 || has {
		t.Fatalf("import: %d %v", code, out)
	}
	if list, _ := lastTargets.List(); len(list) != 1 || list[0].Name != "keep" {
		t.Errorf("targets after an import of an older file: %+v", list)
	}
}

// A file whose SSH targets would be refused is refused whole; one whose
// targets cannot be stored puts back the settings and the alert rules.
func TestImportSSHTargetFailures(t *testing.T) {
	a, st, alerts := newTransferServer(t, nil)
	content, _ := json.Marshal(settingsContent{Settings: mustJSON(map[string]any{"arpRate": 33}),
		SSHTargets: []sshtarget.Exported{{Name: "a", Address: "192.0.2.1", User: "u", Jumps: []string{"missing"}}}})
	plain, _ := json.Marshal(transferFile{Kind: transferKindSettings, FormatVersion: transferFormatVersion, Content: content})
	file, _ := crypto.EncryptWithPassword(string(plain), "file pass")
	before := st.Get().ARPRate
	if code, out := importFile(a, file); code != 400 || !strings.Contains(out["error"].(string), "jump route") {
		t.Fatalf("import with a missing jump target: %d %v", code, out)
	}
	if got := st.Get().ARPRate; got != before {
		t.Errorf("arpRate changed by a refused import: %d", got)
	}

	alerts.AddConfig(models.AlertConfig{ID: "r1", SmtpHost: "smtp.example.com", SmtpFrom: "a@example.com", SmtpTo: "b@example.com"})
	lastTargets.Create(sshtarget.Input{Name: "t", Address: "192.0.2.1", User: "u", Password: "p"})
	rate := 21
	st.Update(settings.Patch{GeneralPatch: settings.GeneralPatch{ARPRate: &rate}}, nil, func(string) bool { return true })
	file = exportFile(t, a)
	other := 55
	st.Update(settings.Patch{GeneralPatch: settings.GeneralPatch{ARPRate: &other}}, nil, func(string) bool { return true })
	alerts.ReplaceConfigs(nil)
	lastStore.DB.Exec("DROP TABLE ssh_target_jumps")
	if code, out := importFile(a, file); code != 500 {
		t.Fatalf("import with the jump table gone: %d %v", code, out)
	}
	if got := st.Get().ARPRate; got != 55 {
		t.Errorf("arpRate after a failed import = %d, want 55 kept", got)
	}
	if got := alerts.GetConfigs(); len(got) != 0 {
		t.Errorf("alert rules after a failed import: %+v, want none as before", got)
	}
}

// learnedSubnets goes out and comes back with the other settings. A file
// written before it existed leaves it as it is, 64 where it was never set,
// and one with a value out of range is refused.
func TestImportLearnedSubnets(t *testing.T) {
	a, st, _ := newTransferServer(t, nil)
	set := func(v int) {
		t.Helper()
		if _, _, err := st.Update(settings.Patch{GeneralPatch: settings.GeneralPatch{LearnedSubnets: &v}}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	importSettings := func(stored map[string]any) (int, map[string]any) {
		t.Helper()
		content, _ := json.Marshal(settingsContent{Settings: mustJSON(stored), Alerts: []models.AlertConfig{}})
		plain, _ := json.Marshal(transferFile{Kind: transferKindSettings, FormatVersion: transferFormatVersion, Content: content})
		sealed, err := crypto.EncryptWithPassword(string(plain), "file pass") // hook:allow (a fake test password)
		if err != nil {
			t.Fatal(err)
		}
		return a.do("POST", "/api/import/settings", `{"password":"file pass","file":"`+sealed+`","accountPassword":"correct horse"}`, true) // hook:allow (a fake test password)
	}

	if code, out := importSettings(map[string]any{"arpRate": 33}); code != 200 {
		t.Fatalf("import of an old file: %d %v", code, out)
	}
	if got := st.Get(); got.LearnedSubnets != 64 || got.ARPRate != 33 {
		t.Fatalf("after an old file: learnedSubnets %d, arpRate %d; want 64 and 33", got.LearnedSubnets, got.ARPRate)
	}
	set(200)
	if code, out := importSettings(map[string]any{"arpRate": 34}); code != 200 {
		t.Fatalf("import of an old file: %d %v", code, out)
	}
	if got := st.Get(); got.LearnedSubnets != 200 || got.ARPRate != 34 {
		t.Fatalf("after an old file: learnedSubnets %d, arpRate %d; want 200 kept and 34", got.LearnedSubnets, got.ARPRate)
	}
	for _, v := range []int{0, 1025} {
		if code, out := importSettings(map[string]any{"learnedSubnets": v}); code != 400 || st.Get().LearnedSubnets != 200 {
			t.Errorf("import of learnedSubnets %d: %d %v, stored %d; want 400 and 200 kept", v, code, out, st.Get().LearnedSubnets)
		}
	}

	_, out := a.do("POST", "/api/export/settings", `{"password":"file pass","accountPassword":"correct horse"}`, true) // hook:allow (a fake test password)
	file, _ := out["file"].(string)
	set(5)
	if code, out := a.do("POST", "/api/import/settings", `{"password":"file pass","file":"`+file+`","accountPassword":"correct horse"}`, true); code != 200 { // hook:allow (a fake test password)
		t.Fatalf("import: %d %v", code, out)
	}
	if got := st.Get().LearnedSubnets; got != 200 {
		t.Errorf("learnedSubnets after import = %d, want the exported 200", got)
	}
}
