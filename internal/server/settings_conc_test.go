package server

import (
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/alert"
	"net-finder/internal/auth"
	"net-finder/internal/db"
	"net-finder/internal/logx"
	"net-finder/internal/netutil"
	"net-finder/internal/settings"
	"net-finder/internal/sshtarget"
)

// concRounds is how many times each race below is run.
const concRounds = 3000

// newConcSettingsAPI is the settings API on a mux without the login, so
// requests can be sent from many goroutines at once.
func newConcSettingsAPI(t *testing.T) (*settingsAPI, *http.ServeMux) {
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
	api := newSettingsAPI(st, am, settings.Defaults(), nil)
	api.ifaceExists = func(string) bool { return true }
	api.restartDelay = time.Millisecond
	api.cleanup = func() {}
	api.setLevel = func(logx.Level) {}
	mux := http.NewServeMux()
	api.register(mux)
	return api, mux
}

func serve(mux *http.ServeMux, method, path, body string) (int, string) {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// Two saves at once leave in effect the exclusion list and the log level
// that are stored, not those of the save that lost the race to the store.
func TestSettingsPutAppliesWhatIsStored(t *testing.T) {
	api, mux := newConcSettingsAPI(t)
	var (
		levelMu sync.Mutex
		level   logx.Level
	)
	api.setLevel = func(lv logx.Level) {
		levelMu.Lock()
		level = lv
		levelMu.Unlock()
	}
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })
	put := func(list, lv string) {
		if c, b := serve(mux, "PUT", "/api/settings", `{"scanExclude":"`+list+`","log":{"level":"`+lv+`"}}`); c != 200 {
			t.Errorf("saving %s %s: %d %s", list, lv, c, b)
		}
	}
	ip1, ip2 := net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")
	bad := 0
	for i := 0; i < concRounds && !t.Failed(); i++ {
		put("192.0.2.3", "error")
		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, s := range [][2]string{{"192.0.2.1", "debug"}, {"192.0.2.2", "warn"}} {
			wg.Go(func() {
				<-start
				put(s[0], s[1])
			})
		}
		close(start)
		wg.Wait()
		stored := api.store.Get()
		levelMu.Lock()
		inEffect := level
		levelMu.Unlock()
		want, _ := logx.ParseLevel(stored.Log.Level)
		if netutil.Excluded(ip1) != (stored.ScanExclude == "192.0.2.1") ||
			netutil.Excluded(ip2) != (stored.ScanExclude == "192.0.2.2") || inEffect != want {
			bad++
		}
	}
	if bad > 0 {
		t.Errorf("%d of %d rounds left in effect another exclusion list or log level than the stored one", bad, concRounds)
	}
}

// Turning HTTPS off takes the password, turning it on does not. A save that
// turns it off without a password while another turns it on is refused
// whenever it would turn it off.
func TestSettingsPutReauthSeesTheValueItChanges(t *testing.T) {
	api, mux := newConcSettingsAPI(t)
	put := func(on string) (int, string) {
		return serve(mux, "PUT", "/api/settings", `{"https":{"enabled":`+on+`}}`)
	}
	if c, b := put("true"); c != 200 {
		t.Fatalf("turning on: %d %s", c, b)
	}
	if c, _ := put("false"); c != 400 {
		t.Fatalf("turning off without a password: %d, want 400", c)
	}
	slipped := 0
	for i := 0; i < concRounds; i++ {
		off := false
		if _, _, err := api.store.Update(settings.Patch{HTTPS: &settings.HTTPSPatch{Enabled: &off}}, nil, nil); err != nil {
			t.Fatal(err)
		}
		var (
			wg      sync.WaitGroup
			offCode int
			offBody string
		)
		start := make(chan struct{})
		wg.Go(func() { <-start; put("true") })
		wg.Go(func() { <-start; offCode, offBody = put("false") })
		close(start)
		wg.Wait()
		if offCode == 200 && strings.Contains(offBody, `"name":"https.enabled"`) {
			slipped++
		}
	}
	if slipped > 0 {
		t.Errorf("%d of %d rounds turned HTTPS off without the password", slipped, concRounds)
	}
}

// concTransfer is the settings, alert rule and transfer APIs on one mux,
// wired as StartWebServer wires them, with a logged-in client for imports.
type concTransfer struct {
	a        *authClient
	mux      *http.ServeMux
	st       *settings.Store
	alerts   *alert.AlertManager
	store    *db.Store
	transfer *transferAPI
}

func newConcTransfer(t *testing.T) *concTransfer {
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
	mux := http.NewServeMux()
	registerAuth(mux, am)
	api := newSettingsAPI(st, am, settings.Defaults(), nil)
	api.ifaceExists = func(string) bool { return true }
	api.setLevel = func(logx.Level) {}
	api.register(mux)
	tr := &transferAPI{am: am, st: st, alerts: alerts, targets: targets, version: "test", running: st.Get(),
		ifaceExists: func(string) bool { return true }, setLevel: func(logx.Level) {}, writeMu: api.writeMu}
	tr.register(mux)
	registerAlertRules(mux, alerts, api.writeMu)
	ts := httptest.NewServer(http.NewCrossOriginProtection().Handler(limitBody(requireAuth(am, mux))))
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	a := &authClient{t: t, base: ts.URL, c: &http.Client{Jar: jar}}
	b, _ := os.ReadFile(filepath.Join(dir, "initial-password"))
	a.do("POST", "/api/login", `{"password":"`+strings.TrimSpace(string(b))+`"}`, false)
	if code, _ := a.do("POST", "/api/setup", `{"username":"admin","password":"correct horse"}`, true); code != 200 { // hook:allow (a fake test password)
		t.Fatalf("setup: %d", code)
	}
	if _, err := targets.Create(sshtarget.Input{Name: "t", Address: "192.0.2.1", User: "u", Password: "p"}); err != nil { // hook:allow (a fake test password)
		t.Fatal(err)
	}
	return &concTransfer{a: a, mux: mux, st: st, alerts: alerts, store: store, transfer: tr}
}

// importRounds is how many failed imports each test below races a save
// against: an import costs a password check and an scrypt. Without the
// shared lock nearly every round loses the save.
const importRounds = 20

// raceFailedImport exports the settings with interface eth0, breaks the
// store with breakSQL so the import of that file fails, and imports it
// importRounds times. Each time the import is storing its settings, save
// runs in another goroutine; check then says whether what save stored is
// still there after the import put its own changes back.
func raceFailedImport(t *testing.T, c *concTransfer, breakSQL string, save func(round int) bool, check func(round int) bool) int {
	t.Helper()
	eth0 := "eth0"
	if _, _, err := c.st.Update(settings.Patch{GeneralPatch: settings.GeneralPatch{Interface: &eth0}}, nil, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	file := exportFile(t, c.a)
	none := ""
	if _, _, err := c.st.Update(settings.Patch{GeneralPatch: settings.GeneralPatch{Interface: &none}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.store.DB.Exec(breakSQL).Error; err != nil {
		t.Fatal(err)
	}
	var (
		round int
		saved = make(chan bool, 1)
		calls atomic.Int32
	)
	// The import asks once while reading the file and once while storing
	// the settings, which holds the settings store; the save starts then.
	c.transfer.ifaceExists = func(string) bool {
		if calls.Add(1)%2 == 0 {
			go func() { saved <- save(round) }()
			time.Sleep(2 * time.Millisecond)
		}
		return true
	}
	lost := 0
	for round = 0; round < importRounds; round++ {
		if code, out := importFile(c.a, file); code != 500 {
			t.Fatalf("import with a broken store: %d %v", code, out)
		}
		if !<-saved {
			t.Fatalf("round %d: the save failed", round)
		}
		if !check(round) {
			lost++
		}
	}
	return lost
}

// A settings save made while an import that fails is under way is kept: the
// import puts back only what it changed itself.
func TestFailedImportKeepsSettingsSavedMeanwhile(t *testing.T) {
	c := newConcTransfer(t)
	rate := func(round int) int { return 30 + round%2 }
	lost := raceFailedImport(t, c, "DROP TABLE alert_rules",
		func(round int) bool {
			code, _ := serve(c.mux, "PUT", "/api/settings", `{"arpRate":`+strconv.Itoa(rate(round))+`}`)
			return code == 200
		},
		func(round int) bool { return c.st.Get().ARPRate == rate(round) })
	if lost > 0 {
		t.Errorf("%d of %d failed imports undid the arpRate saved meanwhile", lost, importRounds)
	}
}

// An alert rule added while an import that fails is under way is kept.
func TestFailedImportKeepsRulesSavedMeanwhile(t *testing.T) {
	c := newConcTransfer(t)
	lost := raceFailedImport(t, c, "DROP TABLE ssh_target_jumps",
		func(round int) bool {
			code, _ := serve(c.mux, "POST", "/api/alerts", `{"id":"r`+strconv.Itoa(round)+`","smtpHost":"smtp.example.com","smtpFrom":"a@example.com","smtpTo":"b@example.com"}`)
			return code == 200
		},
		func(round int) bool {
			for _, r := range c.alerts.GetConfigs() {
				if r.ID == "r"+strconv.Itoa(round) {
					return true
				}
			}
			return false
		})
	if lost > 0 {
		t.Errorf("%d of %d failed imports removed the alert rule added meanwhile", lost, importRounds)
	}
}
