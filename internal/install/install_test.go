package install

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeService records what the install asked of it.
type fakeService struct {
	current    *Installed
	currentErr error
	openFiles  []string
	openErr    error
	checkErr   error
	startErr   error
	stopErr    error
	registered *Plan
	calls      []string
}

func (f *fakeService) Current() (Installed, error) {
	f.calls = append(f.calls, "current")

	if f.currentErr != nil {
		return Installed{}, f.currentErr
	}

	if f.current == nil {
		return Installed{}, ErrNotInstalled
	}

	return *f.current, nil
}

func (f *fakeService) CheckPlan(Plan) error {
	f.calls = append(f.calls, "check")

	return f.checkErr
}

func (f *fakeService) Register(plan Plan) error {
	f.calls = append(f.calls, "register")
	f.registered = &plan
	f.current = &Installed{ExecutablePath: plan.ExecutablePath, Args: plan.Args, ConfigDir: plan.ConfigDir,
		DefinitionPath: "/lib/systemd/system/net-finder.service"}

	return nil
}

func (f *fakeService) MainPID() (int, error) { return 0, nil }

func (f *fakeService) OpenFiles() ([]string, error) {
	f.calls = append(f.calls, "openfiles")

	return f.openFiles, f.openErr
}

func (f *fakeService) Start() error {
	f.calls = append(f.calls, "start")

	return f.startErr
}

func (f *fakeService) Stop() error {
	f.calls = append(f.calls, "stop")

	return f.stopErr
}

func allowPrivilege(t *testing.T) {
	t.Helper()

	restore := privileged
	privileged = func() bool { return true }

	t.Cleanup(func() { privileged = restore })
}

func planIn(t *testing.T) Plan {
	t.Helper()

	dir := t.TempDir()

	return Plan{
		ExecutablePath: filepath.Join(dir, "bin", "net-finder"),
		ConfigDir:      filepath.Join(dir, "root", ".config", "net-finder"),
		Args:           []string{"-i=eth0"},
	}
}

func newBinary(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "new")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestInstallFresh(t *testing.T) {
	allowPrivilege(t)

	plan := planIn(t)
	svc := &fakeService{}
	out := &bytes.Buffer{}

	outcome, err := install(svc, plan, newBinary(t, "release"), "the v5.0.0 release", out)
	if err != nil {
		t.Fatalf("install: %v", err)
	}

	if got := strings.Join(svc.calls, ","); got != "current,check,register,current,start" {
		t.Fatalf("calls %s", got)
	}

	got, _ := os.ReadFile(plan.ExecutablePath)
	info, _ := os.Stat(plan.ExecutablePath)

	if string(got) != "release" || info.Mode().Perm() != executableMode {
		t.Fatalf("executable %q mode %v", got, info.Mode())
	}

	if info, err := os.Stat(plan.ConfigDir); err != nil || info.Mode().Perm() != configDirMode {
		t.Fatalf("config folder: %v %v", info, err)
	}

	if outcome.Replaced || !outcome.Started || outcome.DigestBefore != "" || outcome.DigestAfter == "" {
		t.Fatalf("outcome %+v", outcome)
	}

	for _, want := range []string{"the v5.0.0 release", "no file was there", "-i=eth0", "new, nothing was registered", "started"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report has no %q:\n%s", want, out)
		}
	}
}

func TestInstallOverTheSameInstallation(t *testing.T) {
	allowPrivilege(t)

	plan := planIn(t)
	if err := os.MkdirAll(filepath.Dir(plan.ExecutablePath), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(plan.ExecutablePath, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}

	svc := &fakeService{current: &Installed{ExecutablePath: plan.ExecutablePath, ConfigDir: plan.ConfigDir,
		Args: []string{"-p=8080"}, DefinitionPath: "/lib/systemd/system/net-finder.service"}}
	out := &bytes.Buffer{}

	outcome, err := install(svc, plan, newBinary(t, "new"), "source", out)
	if err != nil {
		t.Fatalf("install: %v", err)
	}

	if got := strings.Join(svc.calls, ","); got != "current,check,stop,register,current,start" {
		t.Fatalf("calls %s", got)
	}

	if !outcome.Replaced || outcome.DigestBefore == "" || outcome.DigestBefore == outcome.DigestAfter {
		t.Fatalf("outcome %+v", outcome)
	}

	if !strings.Contains(out.String(), "was           -p=8080") {
		t.Errorf("the report does not say the arguments changed:\n%s", out)
	}
}

func TestInstallAsksTheRunningServiceForItsConfigFolder(t *testing.T) {
	allowPrivilege(t)

	plan := planIn(t)
	db := filepath.Join(plan.ConfigDir, "net-finder.db")

	svc := &fakeService{
		current:   &Installed{ExecutablePath: plan.ExecutablePath, DefinitionPath: "/x.service"},
		openFiles: []string{db, db + "-shm", db + "-wal", "/var/log/x.log"},
	}

	if _, err := install(svc, plan, newBinary(t, "new"), "source", &bytes.Buffer{}); err != nil {
		t.Fatalf("install: %v", err)
	}

	svc = &fakeService{
		current:   &Installed{ExecutablePath: plan.ExecutablePath, DefinitionPath: "/x.service"},
		openFiles: []string{"/srv/other/net-finder.db", "/srv/other/net-finder.db-wal"},
	}

	_, err := install(svc, plan, newBinary(t, "new"), "source", &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "keeps its data in /srv/other") {
		t.Fatalf("another config folder: %v", err)
	}

	svc = &fakeService{
		current: &Installed{ExecutablePath: plan.ExecutablePath, DefinitionPath: "/x.service"},
		openErr: ErrOpenFilesUnknown,
	}

	_, err = install(svc, plan, newBinary(t, "new"), "source", &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "which config folder it uses is not known") {
		t.Fatalf("an unknown config folder: %v", err)
	}

	for _, call := range svc.calls {
		if call == "stop" {
			t.Fatal("a refused install stopped the service")
		}
	}
}

func TestInstallRefusesAnotherExecutable(t *testing.T) {
	allowPrivilege(t)

	plan := planIn(t)
	svc := &fakeService{current: &Installed{ExecutablePath: "/opt/net-finder", ConfigDir: plan.ConfigDir,
		DefinitionPath: "/lib/systemd/system/net-finder.service"}}

	_, err := install(svc, plan, newBinary(t, "new"), "source", &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "Give -bin /opt/net-finder") {
		t.Fatalf("err = %v", err)
	}

	if _, err := os.Stat(plan.ExecutablePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused install wrote %s", plan.ExecutablePath)
	}
}

func TestInstallPutsTheServiceBackWhenItFailsAfterStoppingIt(t *testing.T) {
	allowPrivilege(t)

	plan := planIn(t)
	svc := &fakeService{current: &Installed{ExecutablePath: plan.ExecutablePath, ConfigDir: plan.ConfigDir}}

	_, err := install(svc, plan, filepath.Join(t.TempDir(), "missing"), "source", &bytes.Buffer{})
	if err == nil {
		t.Fatal("an install of a file that is not there went through")
	}

	if got := strings.Join(svc.calls, ","); got != "current,check,stop,start" {
		t.Fatalf("calls %s, want the service started again", got)
	}
}

func TestInstallRefusedBeforeAnythingIsWritten(t *testing.T) {
	plan := planIn(t)

	restore := privileged
	privileged = func() bool { return false }

	_, err := install(&fakeService{}, plan, newBinary(t, "new"), "source", &bytes.Buffer{})

	privileged = restore

	if err == nil || !strings.Contains(err.Error(), "needs root") {
		t.Fatalf("without root: %v", err)
	}

	allowPrivilege(t)

	svc := &fakeService{checkErr: errors.New("refused by the backend")}

	_, err = install(svc, plan, newBinary(t, "new"), "source", &bytes.Buffer{})
	if err == nil || err.Error() != "refused by the backend" {
		t.Fatalf("refused plan: %v", err)
	}

	if _, err := os.Stat(plan.ExecutablePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused install wrote the executable")
	}
}

func TestInstallReportsAStartThatFailed(t *testing.T) {
	allowPrivilege(t)

	svc := &fakeService{startErr: errors.New("it did not come up")}
	out := &bytes.Buffer{}

	outcome, err := install(svc, planIn(t), newBinary(t, "new"), "source", out)
	if err == nil || !strings.Contains(err.Error(), "did not come up") {
		t.Fatalf("err = %v", err)
	}

	if outcome.Started || !strings.Contains(out.String(), "not started") {
		t.Fatalf("outcome %+v report %s", outcome, out)
	}
}

func TestFileDigest(t *testing.T) {
	path := newBinary(t, "abc")

	got, err := fileDigest(path)
	if err != nil || got != "900150983cd24fb0d6963f7d28e17f72" {
		t.Fatalf("%q %v", got, err)
	}

	got, err = fileDigest(filepath.Join(t.TempDir(), "none"))
	if err != nil || got != "" {
		t.Fatalf("a missing file: %q %v", got, err)
	}
}
