package settings

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"net-finder/internal/db"
)

func ptr[T any](v T) *T { return &v }

// openDB opens the database in dir and closes it when the test ends.
func openDB(t *testing.T, dir string) *db.Store {
	t.Helper()
	d, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// load opens the database in dir and loads the settings from it.
func load(t *testing.T, dir string) (*Store, *db.Store, error) {
	t.Helper()
	d := openDB(t, dir)
	st, err := Load(d, dir)
	return st, d, err
}

// stored returns the settings row, and whether there is one.
func stored(t *testing.T, d *db.Store) (row, bool) {
	t.Helper()
	var rows []row
	if err := d.DB.Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) > 1 {
		t.Fatalf("%d settings rows, want at most 1", len(rows))
	}
	if len(rows) == 0 {
		return row{}, false
	}
	return rows[0], true
}

func TestDefaultsWithoutFile(t *testing.T) {
	st, d, err := load(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	want := General{Port: 9090, Interface: "", Subnets: "", Mode: "both", AutoScan: true,
		ARPRate: 10, ProbeRate: 300, PortscanRate: 500, SYNRate: 50000, LearnedSubnets: 64}
	if got := st.Get().General; got != want {
		t.Fatalf("defaults %+v, want %+v", got, want)
	}
	if r, ok := stored(t, d); ok {
		t.Fatalf("defaults stored without a change: %+v", r)
	}
	if want := filepath.Join(filepath.Dir(d.Path), db.File) + "#settings"; st.Path() != want {
		t.Fatalf("path %q, want %q", st.Path(), want)
	}
}

func TestSaveAndReload(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "net-finder")
	d, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Load(d, dir)
	if err != nil {
		t.Fatal(err)
	}
	var p Patch
	p.Port = ptr(8080)
	p.Subnets = ptr("192.0.2.0/24, 198.51.100.0/24")
	p.Mode = ptr("ipv4")
	p.AutoScan = ptr(false)
	p.SYNRate = ptr(5000)
	got, changes, err := st.Update(p, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantChanges := []Change{
		{"port", 9090, 8080, "restart"},
		{"subnets", "", "192.0.2.0/24, 198.51.100.0/24", "restart"},
		{"mode", "both", "ipv4", "restart"},
		{"autoScan", true, false, "restart"},
		{"synRate", 50000, 5000, "restart"},
	}
	if !reflect.DeepEqual(changes, wantChanges) {
		t.Fatalf("changes %+v, want %+v", changes, wantChanges)
	}

	r, ok := stored(t, d)
	if !ok || r.ID != rowID || r.UpdatedAt.IsZero() || !strings.Contains(r.Data, `"port": 8080`) {
		t.Fatalf("stored row %+v %v", r, ok)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("settings.json written: %v", err)
	}

	// The update survives closing and reopening the database.
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	again, _, err := load(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Get() != got {
		t.Fatalf("reloaded %+v, want %+v", again.Get(), got)
	}
	if g := again.Get(); g.ARPRate != 10 || g.ProbeRate != 300 || g.Interface != "" {
		t.Fatalf("fields the patch left out changed: %+v", g)
	}

	// Sending the stored value again is no change and needs no write.
	var same Patch
	same.Port = ptr(8080)
	if _, changes, err := again.Update(same, nil, nil); err != nil || len(changes) != 0 {
		t.Fatalf("same value: %v %v", changes, err)
	}
}

func TestMissingFieldsKeepDefaults(t *testing.T) {
	want := Defaults()
	want.Port = 8443

	// In an old settings.json.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, FileName), []byte(`{"port": 8443, "future": {"x": 1}}`), 0600)
	st, _, err := load(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Get() != want {
		t.Fatalf("file: got %+v, want %+v", st.Get(), want)
	}

	// In the database.
	dir = t.TempDir()
	d := openDB(t, dir)
	if err := d.DB.AutoMigrate(&row{}); err != nil {
		t.Fatal(err)
	}
	if err := d.DB.Create(&row{ID: rowID, Data: `{"port": 8443, "future": {"x": 1}}`}).Error; err != nil {
		t.Fatal(err)
	}
	st, err = Load(d, dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Get() != want {
		t.Fatalf("database: got %+v, want %+v", st.Get(), want)
	}
}

func TestImportFileOnce(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, FileName)
	body := `{"port": 8443, "subnets": "192.0.2.0/24", "https": {"enabled": false}}`
	os.WriteFile(p, []byte(body), 0600)

	d, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Load(d, dir)
	if err != nil {
		t.Fatal(err)
	}
	want := Defaults()
	want.Port, want.Subnets, want.HTTPS.Enabled = 8443, "192.0.2.0/24", false
	if st.Get() != want {
		t.Fatalf("imported %+v, want %+v", st.Get(), want)
	}
	if r, ok := stored(t, d); !ok || !strings.Contains(r.Data, `"port": 8443`) {
		t.Fatalf("import not stored: %+v %v", r, ok)
	}
	var change Patch
	change.Port = ptr(8080)
	if _, _, err := st.Update(change, nil, nil); err != nil {
		t.Fatal(err)
	}
	d.Close()

	// The file is still there, untouched, but the database now wins: the
	// change is kept and the file is not imported over it.
	again, d2, err := load(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	want.Port = 8080
	if again.Get() != want {
		t.Fatalf("after reopen %+v, want %+v", again.Get(), want)
	}
	if r, _ := stored(t, d2); !strings.Contains(r.Data, `"port": 8080`) {
		t.Fatalf("stored after reopen: %s", r.Data)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != body {
		t.Fatalf("settings.json changed: %q %v", b, err)
	}
}

func TestDamagedRow(t *testing.T) {
	for name, data := range map[string]string{
		"syntax":    `{"port": 80`,
		"bad value": `{"synRate": 0}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			d := openDB(t, dir)
			if err := d.DB.AutoMigrate(&row{}); err != nil {
				t.Fatal(err)
			}
			if err := d.DB.Create(&row{ID: rowID, Data: data}).Error; err != nil {
				t.Fatal(err)
			}
			// A settings.json beside it is not taken instead.
			os.WriteFile(filepath.Join(dir, FileName), []byte(`{"port": 8443}`), 0600)
			_, err := Load(d, dir)
			if err == nil || !strings.Contains(err.Error(), d.Path+"#settings") {
				t.Fatalf("err %v, want one naming %s#settings", err, d.Path)
			}
			if r, _ := stored(t, d); r.Data != data {
				t.Fatalf("damaged row was rewritten: %q", r.Data)
			}
		})
	}
}

func TestDamagedFile(t *testing.T) {
	for name, body := range map[string]string{
		"syntax":    `{"port": 80`,
		"type":      `{"port": "80"}`,
		"bad value": `{"synRate": 0}`,
		"bad mode":  `{"mode": "ipv5"}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, FileName)
			os.WriteFile(p, []byte(body), 0600)
			_, d, err := load(t, dir)
			if err == nil || !strings.Contains(err.Error(), p) {
				t.Fatalf("err %v, want one naming %s", err, p)
			}
			if b, _ := os.ReadFile(p); string(b) != body {
				t.Fatalf("damaged file was rewritten: %q", b)
			}
			if r, ok := stored(t, d); ok {
				t.Fatalf("damaged file imported: %+v", r)
			}
		})
	}
}

func TestValidateRejects(t *testing.T) {
	exists := func(n string) bool { return n == "eth0" }
	cases := []struct {
		field string
		edit  func(*Settings)
	}{
		{"port", func(s *Settings) { s.Port = 0 }},
		{"port", func(s *Settings) { s.Port = 65536 }},
		{"interface", func(s *Settings) { s.Interface = "nope0" }},
		{"subnets", func(s *Settings) { s.Subnets = "192.0.2.0/24,192.0.2.1" }},
		{"subnets", func(s *Settings) { s.Subnets = "192.0.2.0/24," }},
		{"mode", func(s *Settings) { s.Mode = "IPv4" }},
		{"arpRate", func(s *Settings) { s.ARPRate = 0 }},
		{"probeRate", func(s *Settings) { s.ProbeRate = -1 }},
		{"portscanRate", func(s *Settings) { s.PortscanRate = 0 }},
		{"synRate", func(s *Settings) { s.SYNRate = 0 }},
		{"learnedSubnets", func(s *Settings) { s.LearnedSubnets = 0 }},
		{"learnedSubnets", func(s *Settings) { s.LearnedSubnets = 1025 }},
	}
	for _, c := range cases {
		s := Defaults()
		c.edit(&s)
		var fe *FieldError
		if err := Validate(s, exists); !errors.As(err, &fe) || fe.Field != c.field || fe.Locked {
			t.Errorf("%+v: err %v, want a FieldError on %s", s.General, err, c.field)
		}
	}

	ok := Defaults()
	ok.Port = 65535
	ok.Interface = "eth0"
	ok.Subnets = " 192.0.2.0/24 , 2001:db8::/64"
	ok.Mode = "ipv6"
	ok.ARPRate, ok.ProbeRate, ok.PortscanRate, ok.SYNRate = 1, 1, 1, 1
	if err := Validate(ok, exists); err != nil {
		t.Fatalf("good values refused: %v", err)
	}
	ok.Port = 1
	if err := Validate(ok, exists); err != nil {
		t.Fatalf("port 1 refused: %v", err)
	}
	if err := Validate(Settings{General: General{Port: 9090, Interface: "nope0", Mode: "both", ARPRate: 1, ProbeRate: 1, PortscanRate: 1, SYNRate: 1, LearnedSubnets: 1}, Log: Defaults().Log, Update: Defaults().Update}, nil); err != nil {
		t.Fatalf("nil ifaceExists should skip the interface check: %v", err)
	}
}

func TestUpdateRefusesBadValueWithoutWriting(t *testing.T) {
	st, d, err := load(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var p Patch
	p.Port = ptr(8080)
	p.ARPRate = ptr(0)
	_, _, err = st.Update(p, nil, nil)
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Field != "arpRate" {
		t.Fatalf("err %v, want a FieldError on arpRate", err)
	}
	if r, ok := stored(t, d); ok {
		t.Fatalf("stored after a refused update: %+v", r)
	}
	if st.Get().Port != 9090 {
		t.Fatalf("store changed after a refused update: %+v", st.Get())
	}
}

func TestUpdateLockedField(t *testing.T) {
	st, _, err := load(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	locked := []string{"port"}

	var p Patch
	p.Port = ptr(8080)
	p.SYNRate = ptr(100)
	_, _, err = st.Update(p, locked, nil)
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Field != "port" || !fe.Locked {
		t.Fatalf("err %v, want a locked FieldError on port", err)
	}
	if st.Get().SYNRate != 50000 {
		t.Fatal("other fields of a refused update were applied")
	}

	// Sending the locked field unchanged is fine.
	p.Port = ptr(9090)
	if _, changes, err := st.Update(p, locked, nil); err != nil || len(changes) != 1 || changes[0].Name != "synRate" {
		t.Fatalf("unchanged locked field: %v %v", changes, err)
	}
}

func TestResolvePrecedence(t *testing.T) {
	stored := Defaults()
	stored.Port = 8080
	stored.Subnets = "192.0.2.0/24"
	stored.SYNRate = 5000

	flags := Defaults()
	flags.Port = 7070
	flags.Subnets = "198.51.100.0/24"
	flags.SYNRate = 50000
	flags.Mode = "ipv4"

	// Only -p and -mode were given: they win, the file wins over the flags'
	// defaults for the rest, and fields neither sets stay at the default.
	got, locked := Resolve(stored, flags, map[string]bool{"p": true, "mode": true, "reset-password": true})
	want := Defaults()
	want.Port = 7070
	want.Mode = "ipv4"
	want.Subnets = "192.0.2.0/24"
	want.SYNRate = 5000
	if got != want {
		t.Fatalf("resolved %+v, want %+v", got.General, want.General)
	}
	if !reflect.DeepEqual(locked, []string{"port", "mode"}) {
		t.Fatalf("locked %v", locked)
	}

	got, locked = Resolve(stored, flags, nil)
	if got != stored || len(locked) != 0 {
		t.Fatalf("no flags given: %+v %v", got.General, locked)
	}

	all := map[string]bool{}
	for _, f := range fields {
		if f.flag != "" {
			all[f.flag] = true
		}
	}
	got, locked = Resolve(stored, flags, all)
	if got != flags || len(locked) != len(all) {
		t.Fatalf("every flag given: %+v %v", got.General, locked)
	}
}

func TestPendingRestart(t *testing.T) {
	running := Defaults()
	stored := Defaults()
	if p := PendingRestart(running, stored, nil); len(p) != 0 {
		t.Fatalf("nothing changed: %v", p)
	}
	stored.Port = 8080
	stored.AutoScan = false
	stored.Interface = "eth1"
	got := PendingRestart(running, stored, []string{"interface"})
	want := []Pending{{"port", 9090, 8080}, {"autoScan", true, false}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("pending %+v, want %+v", got, want)
	}
}

func TestLogDefaultsAndPartialFile(t *testing.T) {
	want := Log{Level: "info", File: LogFile{Enabled: false, Path: "", MaxSizeMB: 100, MaxBackups: 5, MaxAgeDays: 30, Compress: true}}
	if got := Defaults().Log; got != want {
		t.Fatalf("log defaults %+v, want %+v", got, want)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, FileName), []byte(`{"log": {"level": "debug", "file": {"enabled": true}}}`), 0600)
	st, _, err := load(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	want.Level = "debug"
	want.File.Enabled = true
	if got := st.Get().Log; got != want {
		t.Fatalf("log %+v, want %+v", got, want)
	}
	if p := LogFilePath("/etc/nf", st.Get()); p != filepath.Join("/etc/nf", "logs", "net-finder.log") {
		t.Fatalf("default log path %q", p)
	}
	s := st.Get()
	s.Log.File.Path = "/var/log/nf.log"
	if p := LogFilePath("/etc/nf", s); p != "/var/log/nf.log" {
		t.Fatalf("set log path %q", p)
	}
}

func TestValidateLog(t *testing.T) {
	cases := []struct {
		field string
		edit  func(*Settings)
	}{
		{"log.level", func(s *Settings) { s.Log.Level = "" }},
		{"log.level", func(s *Settings) { s.Log.Level = "INFO" }},
		{"log.level", func(s *Settings) { s.Log.Level = "fatal" }},
		{"log.file.path", func(s *Settings) { s.Log.File.Path = "logs/net-finder.log" }},
		{"log.file.maxSizeMB", func(s *Settings) { s.Log.File.MaxSizeMB = 0 }},
		{"log.file.maxSizeMB", func(s *Settings) { s.Log.File.MaxSizeMB = 10241 }},
		{"log.file.maxBackups", func(s *Settings) { s.Log.File.MaxBackups = -1 }},
		{"log.file.maxBackups", func(s *Settings) { s.Log.File.MaxBackups = MaxLogBackups + 1 }},
		{"log.file.maxAgeDays", func(s *Settings) { s.Log.File.MaxAgeDays = -1 }},
		{"log.file.maxAgeDays", func(s *Settings) { s.Log.File.MaxAgeDays = MaxLogAgeDays + 1 }},
	}
	for _, c := range cases {
		s := Defaults()
		c.edit(&s)
		var fe *FieldError
		if err := Validate(s, nil); !errors.As(err, &fe) || fe.Field != c.field {
			t.Errorf("%+v: err %v, want a FieldError on %s", s.Log, err, c.field)
		}
	}
	for _, lv := range []string{"debug", "info", "warn", "error"} {
		s := Defaults()
		s.Log.Level = lv
		s.Log.File = LogFile{Enabled: true, Path: "/var/log/net-finder.log", MaxSizeMB: 1, MaxBackups: 0, MaxAgeDays: 0}
		if err := Validate(s, nil); err != nil {
			t.Errorf("level %s with edge limits refused: %v", lv, err)
		}
		s.Log.File.MaxSizeMB, s.Log.File.MaxBackups, s.Log.File.MaxAgeDays = 10240, MaxLogBackups, MaxLogAgeDays
		if err := Validate(s, nil); err != nil {
			t.Errorf("upper limits refused: %v", err)
		}
	}
}

func TestUpdateLog(t *testing.T) {
	dir := t.TempDir()
	d, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Load(d, dir)
	if err != nil {
		t.Fatal(err)
	}
	running := st.Get()
	logPath := filepath.Join(t.TempDir(), "nf.log")

	var p Patch
	p.Log = &LogPatch{Level: ptr("debug")}
	got, changes, err := st.Update(p, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Change{{"log.level", "info", "debug", "now"}}; !reflect.DeepEqual(changes, want) {
		t.Fatalf("changes %+v, want %+v", changes, want)
	}
	if got.Log.File != Defaults().Log.File {
		t.Fatalf("level patch touched the file section: %+v", got.Log.File)
	}
	// The level is applied at once, so it never waits for a restart.
	if pend := PendingRestart(running, got, nil); len(pend) != 0 {
		t.Fatalf("pending after a level change: %+v", pend)
	}

	p = Patch{Log: &LogPatch{File: &LogFilePatch{Enabled: ptr(true), MaxBackups: ptr(0), Path: ptr(logPath)}}}
	got, changes, err = st.Update(p, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantChanges := []Change{
		{"log.file.enabled", false, true, "restart"},
		{"log.file.path", "", logPath, "restart"},
		{"log.file.maxBackups", 5, 0, "restart"},
	}
	if !reflect.DeepEqual(changes, wantChanges) {
		t.Fatalf("changes %+v, want %+v", changes, wantChanges)
	}
	wantPending := []Pending{
		{"log.file.enabled", false, true},
		{"log.file.path", "", logPath},
		{"log.file.maxBackups", 5, 0},
	}
	if pend := PendingRestart(running, got, nil); !reflect.DeepEqual(pend, wantPending) {
		t.Fatalf("pending %+v, want %+v", pend, wantPending)
	}
	if got.Log.Level != "debug" || got.Log.File.MaxSizeMB != 100 || !got.Log.File.Compress {
		t.Fatalf("fields the patch left out changed: %+v", got.Log)
	}
	d.Close()
	again, _, err := load(t, dir)
	if err != nil || again.Get() != got {
		t.Fatalf("reloaded %+v %v, want %+v", again.Get(), err, got)
	}
	st = again

	p = Patch{Log: &LogPatch{File: &LogFilePatch{MaxSizeMB: ptr(0)}}}
	var fe *FieldError
	if _, _, err := st.Update(p, nil, nil); !errors.As(err, &fe) || fe.Field != "log.file.maxSizeMB" {
		t.Fatalf("size 0: %v", err)
	}
}

func TestHTTPS(t *testing.T) {
	dir := t.TempDir()
	// A file written before HTTPS existed turns it on, like a new install.
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(`{"port": 8080}`), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Load(d, dir)
	if err != nil {
		t.Fatal(err)
	}
	running := st.Get()
	if !running.HTTPS.Enabled || running.Port != 8080 {
		t.Fatalf("old file: %+v", running)
	}

	got, changes, err := st.Update(Patch{HTTPS: &HTTPSPatch{Enabled: ptr(false)}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Change{{"https.enabled", true, false, "restart"}}; !reflect.DeepEqual(changes, want) {
		t.Fatalf("changes %+v, want %+v", changes, want)
	}
	if want := []Pending{{"https.enabled", true, false}}; !reflect.DeepEqual(PendingRestart(running, got, nil), want) {
		t.Fatalf("pending %+v", PendingRestart(running, got, nil))
	}
	if r, _ := stored(t, d); !strings.Contains(r.Data, `"https": {`) || !strings.Contains(r.Data, `"enabled": false`) {
		t.Fatalf("stored:\n%s", r.Data)
	}
	d.Close()
	again, _, err := load(t, dir)
	if err != nil || again.Get().HTTPS.Enabled {
		t.Fatalf("reloaded %+v %v", again.Get().HTTPS, err)
	}
}

func TestUpdateRefusesLogPathOfOtherFiles(t *testing.T) {
	st, d, err := load(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "authorized_keys")
	os.WriteFile(other, []byte("ssh-ed25519 AAAA key\n"), 0644)
	for _, p := range []string{"/etc/passwd", "/etc/net-finder.log", "/usr/lib/x.log", other} {
		_, _, err := st.Update(Patch{Log: &LogPatch{File: &LogFilePatch{Path: ptr(p)}}}, nil, nil)
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != "log.file.path" {
			t.Errorf("path %s: %v, want a log.file.path FieldError", p, err)
		}
	}
	if st.Get().Log.File.Path != "" {
		t.Fatalf("a refused path was kept: %q", st.Get().Log.File.Path)
	}
	if r, ok := stored(t, d); ok {
		t.Fatalf("a refused path was stored: %+v", r)
	}

	// A new file elsewhere is fine, and so is going back to the default.
	fresh := filepath.Join(t.TempDir(), "logs", "net-finder.log")
	got, _, err := st.Update(Patch{Log: &LogPatch{File: &LogFilePatch{Path: ptr(fresh)}}}, nil, nil)
	if err != nil || got.Log.File.Path != fresh {
		t.Fatalf("new path: %q %v", got.Log.File.Path, err)
	}
	got, _, err = st.Update(Patch{Log: &LogPatch{File: &LogFilePatch{Path: ptr("")}}}, nil, nil)
	if err != nil || got.Log.File.Path != "" {
		t.Fatalf("back to the default: %q %v", got.Log.File.Path, err)
	}
}

func TestUpdateSection(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(`{"port": 8080}`), 0600); err != nil {
		t.Fatal(err)
	}
	st, d, err := load(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	// Settings saved before the section existed take its defaults.
	if got := st.Get().Update; got != (Update{CheckEnabled: true, CheckIntervalHours: 24, AutoInstall: false}) {
		t.Fatalf("defaults %+v", got)
	}
	running := st.Get()

	for _, h := range []int{0, -1, MaxUpdateCheckIntervalHours + 1} {
		_, _, err := st.Update(Patch{Update: &UpdatePatch{CheckIntervalHours: ptr(h)}}, nil, nil)
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != "update.checkIntervalHours" {
			t.Fatalf("interval %d: %v", h, err)
		}
	}

	got, changes, err := st.Update(Patch{Update: &UpdatePatch{
		CheckEnabled: ptr(false), CheckIntervalHours: ptr(MaxUpdateCheckIntervalHours), AutoInstall: ptr(true),
	}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{
		{"update.checkEnabled", true, false, AppliedNow},
		{"update.checkIntervalHours", 24, MaxUpdateCheckIntervalHours, AppliedNow},
		{"update.autoInstall", false, true, AppliedNow},
	}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("changes %+v", changes)
	}
	if p := PendingRestart(running, got, nil); len(p) != 0 {
		t.Fatalf("an update setting waits for a restart: %+v", p)
	}
	if r, _ := stored(t, d); !strings.Contains(r.Data, `"autoInstall": true`) {
		t.Fatalf("stored:\n%s", r.Data)
	}
	d.Close()
	again, _, err := load(t, dir)
	if err != nil || again.Get().Update != (Update{CheckEnabled: false, CheckIntervalHours: MaxUpdateCheckIntervalHours, AutoInstall: true}) {
		t.Fatalf("reloaded %+v %v", again.Get().Update, err)
	}
}

// An interface that went away since it was saved does not block a change of
// another setting; naming a missing interface anew is still refused.
func TestUnchangedMissingInterfaceIsNotChecked(t *testing.T) {
	st, _, err := load(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	all := func(string) bool { return true }
	none := func(string) bool { return false }
	if _, _, err := st.Update(Patch{GeneralPatch: GeneralPatch{Interface: ptr("eth5")}}, nil, all); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Update(Patch{GeneralPatch: GeneralPatch{ARPRate: ptr(30)}}, nil, none); err != nil {
		t.Fatalf("changing arpRate with eth5 gone: %v", err)
	}
	if _, _, err := st.Update(Patch{GeneralPatch: GeneralPatch{Interface: ptr("eth6")}}, nil, none); err == nil {
		t.Fatal("a missing interface named anew was accepted")
	}
}

// The scan exclusion list is checked line by line on save, takes effect at
// once rather than on a restart, and a bad line names its number.
func TestScanExcludeSaved(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "net-finder")
	d, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Load(d, dir)
	if err != nil {
		t.Fatal(err)
	}
	var bad Patch
	bad.ScanExclude = ptr("192.0.2.10\n# a note\nnot-an-address")
	var fe *FieldError
	if _, _, err := st.Update(bad, nil, nil); !errors.As(err, &fe) || fe.Field != "scanExclude" || !strings.Contains(fe.Msg, "line 3") {
		t.Fatalf("saving a bad list: %v, want a scanExclude error naming line 3", err)
	}
	var good Patch
	list := "192.0.2.10  # printer\n2001:db8:1::/64\naa:bb:cc"
	good.ScanExclude = ptr(list)
	got, changes, err := st.Update(good, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.ScanExclude != list || len(changes) != 1 || changes[0].Applied != AppliedNow {
		t.Fatalf("saved %q with changes %v, want the list applied now", got.ScanExclude, changes)
	}
	if rules, err := ScanExcludeRules(got); err != nil || rules.Len() != 3 {
		t.Fatalf("rules of the saved list: %v, %v; want 3", rules, err)
	}
	if p := PendingRestart(got, got, nil); len(p) != 0 {
		t.Fatalf("pending restart %v, want none", p)
	}
}

// The send rates have a maximum now. Saving one above it is refused, and one
// stored above it before (when there was none) is brought down to it on load
// instead of keeping the settings from loading at all.
func TestRateMaximum(t *testing.T) {
	dir := t.TempDir()
	d := openDB(t, dir)
	if err := d.DB.AutoMigrate(&row{}); err != nil {
		t.Fatal(err)
	}
	if err := d.DB.Create(&row{ID: rowID, Data: `{"synRate": 250000, "probeRate": 300}`}).Error; err != nil {
		t.Fatal(err)
	}
	st, err := Load(d, dir)
	if err != nil {
		t.Fatalf("settings with a rate above its new maximum did not load: %v", err)
	}
	if got := st.Get(); got.SYNRate != MaxSYNRate || got.ProbeRate != 300 {
		t.Fatalf("loaded synRate %d, probeRate %d; want %d and 300", got.SYNRate, got.ProbeRate, MaxSYNRate)
	}
	for name, v := range map[string]int{"arpRate": MaxARPRate + 1, "probeRate": MaxProbeRate + 1, "portscanRate": MaxPortscanRate + 1, "synRate": MaxSYNRate + 1} {
		var p Patch
		switch name {
		case "arpRate":
			p.ARPRate = ptr(v)
		case "probeRate":
			p.ProbeRate = ptr(v)
		case "portscanRate":
			p.PortscanRate = ptr(v)
		case "synRate":
			p.SYNRate = ptr(v)
		}
		var fe *FieldError
		if _, _, err := st.Update(p, nil, nil); !errors.As(err, &fe) || fe.Field != name {
			t.Errorf("saving %s %d: %v, want a %s error", name, v, err, name)
		}
	}
	var ok Patch
	ok.SYNRate = ptr(MaxSYNRate)
	if _, _, err := st.Update(ok, nil, nil); err != nil {
		t.Fatalf("saving synRate at its maximum: %v", err)
	}
}

// Settings stored before learnedSubnets existed read as the 64 that was fixed
// in the code until then, from the database and from a settings.json alike.
func TestLearnedSubnetsMissingFromOldSettings(t *testing.T) {
	const old = `{"port": 8443, "synRate": 5000}`
	for _, from := range []string{"database", "settings.json"} {
		t.Run(from, func(t *testing.T) {
			dir := t.TempDir()
			d := openDB(t, dir)
			if from == "database" {
				if err := d.DB.AutoMigrate(&row{}); err != nil {
					t.Fatal(err)
				}
				if err := d.DB.Create(&row{ID: rowID, Data: old}).Error; err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(filepath.Join(dir, FileName), []byte(old), 0600); err != nil {
				t.Fatal(err)
			}
			st, err := Load(d, dir)
			if err != nil {
				t.Fatal(err)
			}
			if got := st.Get(); got.LearnedSubnets != 64 || got.Port != 8443 || got.SYNRate != 5000 {
				t.Fatalf("loaded %+v, want learnedSubnets 64 beside the stored values", got.General)
			}
		})
	}
}

func TestLearnedSubnetsSave(t *testing.T) {
	dir := t.TempDir()
	d := openDB(t, dir)
	st, err := Load(d, dir)
	if err != nil {
		t.Fatal(err)
	}
	started := st.Get()
	save := func(v int) error {
		var p Patch
		p.LearnedSubnets = ptr(v)
		_, _, err := st.Update(p, nil, nil)
		return err
	}
	for _, v := range []int{1, 1024, 200} {
		if err := save(v); err != nil {
			t.Fatalf("saving %d: %v", v, err)
		}
	}
	for _, v := range []int{-1, 0, 1025} {
		var fe *FieldError
		if err := save(v); !errors.As(err, &fe) || fe.Field != "learnedSubnets" || !strings.Contains(fe.Msg, "1-1024") {
			t.Errorf("saving %d: %v, want a learnedSubnets error naming 1-1024", v, err)
		}
	}
	again, err := Load(d, dir)
	if err != nil || again.Get().LearnedSubnets != 200 {
		t.Fatalf("loaded again: %d, %v; want 200", again.Get().LearnedSubnets, err)
	}
	want := []Pending{{Name: "learnedSubnets", Running: 64, Stored: 200}}
	if got := PendingRestart(started, again.Get(), nil); !reflect.DeepEqual(got, want) {
		t.Errorf("pending restart %v, want %v", got, want)
	}
	flags := Defaults()
	flags.LearnedSubnets = 7
	run, locked := Resolve(again.Get(), flags, map[string]bool{"learned-subnets": true})
	if run.LearnedSubnets != 7 || !reflect.DeepEqual(locked, []string{"learnedSubnets"}) {
		t.Errorf("with -learned-subnets 7: runs with %d, locked %v", run.LearnedSubnets, locked)
	}
}
