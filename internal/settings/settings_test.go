package settings

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func ptr[T any](v T) *T { return &v }

func TestDefaultsWithoutFile(t *testing.T) {
	st, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	want := General{Port: 9090, Interface: "", Subnets: "", Mode: "both", AutoScan: true,
		ARPRate: 10, ProbeRate: 100, PortscanRate: 500, SYNRate: 20000}
	if got := st.Get().General; got != want {
		t.Fatalf("defaults %+v, want %+v", got, want)
	}
}

func TestSaveAndReload(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "net-finder")
	st, err := Load(dir)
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
		{"synRate", 20000, 5000, "restart"},
	}
	if !reflect.DeepEqual(changes, wantChanges) {
		t.Fatalf("changes %+v, want %+v", changes, wantChanges)
	}

	fi, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("temporary file left behind: %v", ents)
	}

	again, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Get() != got {
		t.Fatalf("reloaded %+v, want %+v", again.Get(), got)
	}
	if g := again.Get(); g.ARPRate != 10 || g.ProbeRate != 100 || g.Interface != "" {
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
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, FileName), []byte(`{"port": 8443, "future": {"x": 1}}`), 0600)
	st, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := Defaults()
	want.Port = 8443
	if st.Get() != want {
		t.Fatalf("got %+v, want %+v", st.Get(), want)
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
			_, err := Load(dir)
			if err == nil || !strings.Contains(err.Error(), p) {
				t.Fatalf("err %v, want one naming %s", err, p)
			}
			if b, _ := os.ReadFile(p); string(b) != body {
				t.Fatalf("damaged file was rewritten: %q", b)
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
	if err := Validate(Settings{General: General{Port: 9090, Interface: "nope0", Mode: "both", ARPRate: 1, ProbeRate: 1, PortscanRate: 1, SYNRate: 1}, Log: Defaults().Log}, nil); err != nil {
		t.Fatalf("nil ifaceExists should skip the interface check: %v", err)
	}
}

func TestUpdateRefusesBadValueWithoutWriting(t *testing.T) {
	dir := t.TempDir()
	st, _ := Load(dir)
	var p Patch
	p.Port = ptr(8080)
	p.ARPRate = ptr(0)
	_, _, err := st.Update(p, nil, nil)
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Field != "arpRate" {
		t.Fatalf("err %v, want a FieldError on arpRate", err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file written after a refused update: %v", err)
	}
	if st.Get().Port != 9090 {
		t.Fatalf("store changed after a refused update: %+v", st.Get())
	}
}

func TestUpdateLockedField(t *testing.T) {
	dir := t.TempDir()
	st, _ := Load(dir)
	locked := []string{"port"}

	var p Patch
	p.Port = ptr(8080)
	p.SYNRate = ptr(100)
	_, _, err := st.Update(p, locked, nil)
	var fe *FieldError
	if !errors.As(err, &fe) || fe.Field != "port" || !fe.Locked {
		t.Fatalf("err %v, want a locked FieldError on port", err)
	}
	if st.Get().SYNRate != 20000 {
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
	flags.SYNRate = 20000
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
	st, err := Load(dir)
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
	st, _ := Load(dir)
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
	again, err := Load(dir)
	if err != nil || again.Get() != got {
		t.Fatalf("reloaded %+v %v, want %+v", again.Get(), err, got)
	}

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
	st, err := Load(dir)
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
	b, _ := os.ReadFile(filepath.Join(dir, FileName))
	if !strings.Contains(string(b), `"https": {`) || !strings.Contains(string(b), `"enabled": false`) {
		t.Fatalf("file:\n%s", b)
	}
	again, err := Load(dir)
	if err != nil || again.Get().HTTPS.Enabled {
		t.Fatalf("reloaded %+v %v", again.Get().HTTPS, err)
	}
}

func TestUpdateRefusesLogPathOfOtherFiles(t *testing.T) {
	dir := t.TempDir()
	st, err := Load(dir)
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
	if _, err := os.Stat(filepath.Join(dir, FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused path was written to the file: %v", err)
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
