package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/db"
	"net-finder/internal/install"
	"net-finder/internal/server"
	"net-finder/internal/settings"
)

func TestRunningAt(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "net-finder")
	other := filepath.Join(dir, "other")
	link := filepath.Join(dir, "link")

	for _, p := range []string{exe, other} {
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}

	cases := []struct{ running, planned, want string }{
		{exe, exe, exe},
		{exe, link, link},
		{exe, other, ""},
		{exe, "net-finder", ""},
		{exe, filepath.Join(dir, "missing"), ""},
	}

	for _, c := range cases {
		if got := runningAt(c.running, c.planned); got != c.want {
			t.Errorf("runningAt(%s, %s) = %q, want %q", c.running, c.planned, got, c.want)
		}
	}
}

func TestLastUpdateCheck(t *testing.T) {
	dir := t.TempDir()
	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	if got := lastUpdateCheck(dir, start); !got.Equal(start) {
		t.Fatalf("no file: %v", got)
	}

	kept := start.Add(-3 * time.Hour)
	keepUpdateCheck(dir, kept)

	if got := lastUpdateCheck(dir, start); !got.Equal(kept) {
		t.Fatalf("kept: %v, want %v", got, kept)
	}

	keepUpdateCheck(dir, start.Add(time.Hour))

	if got := lastUpdateCheck(dir, start); !got.Equal(start) {
		t.Fatalf("a time after the start: %v", got)
	}

	if err := os.WriteFile(updateCheckPath(dir), []byte("yesterday\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := lastUpdateCheck(dir, start); !got.Equal(start) {
		t.Fatalf("not a time: %v", got)
	}
}

func TestUpdateLooksSurviveARestart(t *testing.T) {
	dir := t.TempDir()
	latest := install.Latest{Tag: "v5.0.0", Newer: true, Comparable: true,
		Notes: []install.ReleaseNote{{Tag: "v5.0.0", Body: "notes"}}}
	var asked atomic.Int32
	check := keptUpdateChecks(dir, func(context.Context, string) (install.Latest, error) {
		asked.Add(1)
		return latest, nil
	})

	before := server.NewUpdateHandler("v4.1.5", true, check, nil, nil)
	keepUpdateLooks(dir, before)
	before.Look(context.Background())

	at, found, err := readUpdateCheck(updateCheckPath(dir))
	if err != nil || at == "" || !strings.Contains(found, `"latest":"v5.0.0"`) {
		t.Fatalf("kept %q %q %v", at, found, err)
	}

	// The time of the look stays the one written before it went out.
	if _, err := time.Parse(time.RFC3339Nano, at); err != nil {
		t.Fatalf("time %q: %v", at, err)
	}

	after := server.NewUpdateHandler("v4.1.5", true, nil, nil, nil)
	keepUpdateLooks(dir, after)

	if !after.NewerAvailable() {
		t.Fatal("the look kept before the restart was not read back")
	}

	updated := server.NewUpdateHandler("v5.0.0", true, nil, nil, nil)
	keepUpdateLooks(dir, updated)

	if updated.NewerAvailable() {
		t.Fatal("the version that runs is offered as an update after a restart")
	}

	if asked.Load() != 1 {
		t.Fatalf("checked %d times", asked.Load())
	}
}

func TestInstallProblem(t *testing.T) {
	dir := t.TempDir()

	if got := installProblem(dir); got != "" {
		t.Fatalf("no file: %q", got)
	}

	out := &bytes.Buffer{}
	leaveInstallProblem(dir, errors.New("release v5.0.0: its SHA256SUMS is signed as v4.9.0"), out)

	if got := installProblem(dir); got != "release v5.0.0: its SHA256SUMS is signed as v4.9.0" || out.Len() != 0 {
		t.Fatalf("%q, report %q", got, out)
	}

	var left string

	answerInstallProblemLeft(dir, func(p string) { left = p })

	if left != installProblem(dir) {
		t.Fatalf("answered %q", left)
	}
}

// fakeSteps record what installRelease did with them.
type fakeSteps struct {
	fetched *install.Fetched
	err     error
	put     []string
}

func (f *fakeSteps) steps() installSteps {
	return installSteps{
		fetch: func(context.Context, string, string) (*install.Fetched, error) { return f.fetched, f.err },
		put: func(_ install.Plan, executable string, source string, _ io.Writer) (install.Outcome, error) {
			f.put = append(f.put, executable+" | "+source)
			return install.Outcome{}, nil
		},
	}
}

func TestInstallRelease(t *testing.T) {
	running := &install.Fetched{Path: "/proc/self/exe", Source: install.SourceRunning, Why: "release v5.0.0 carries no SHA256SUMS"}
	release := &install.Fetched{Path: "/tmp/net-finder-linux-amd64", Source: install.SourceRelease, Tag: "v5.0.0", Verified: true}

	t.Run("an update does not fall back", func(t *testing.T) {
		plan := install.Plan{ConfigDir: filepath.Join(t.TempDir(), "config")}
		f := &fakeSteps{fetched: running}

		err := installRelease(plan, f.steps(), true, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "an update installs a release or nothing") {
			t.Fatalf("err = %v", err)
		}

		if len(f.put) != 0 {
			t.Fatalf("put %v", f.put)
		}

		if !strings.Contains(installProblem(plan.ConfigDir), "carries no SHA256SUMS") {
			t.Fatalf("problem %q", installProblem(plan.ConfigDir))
		}

		if install.InstallRunning(plan.ConfigDir) {
			t.Fatal("the lock was not let go")
		}
	})

	t.Run("a typed install falls back", func(t *testing.T) {
		plan := install.Plan{ConfigDir: filepath.Join(t.TempDir(), "config")}
		f := &fakeSteps{fetched: running}

		if err := installRelease(plan, f.steps(), false, io.Discard); err != nil {
			t.Fatal(err)
		}

		if len(f.put) != 1 || !strings.Contains(f.put[0], "this running process") {
			t.Fatalf("put %v", f.put)
		}
	})

	t.Run("an update installs the release", func(t *testing.T) {
		plan := install.Plan{ConfigDir: filepath.Join(t.TempDir(), "config")}

		if err := os.MkdirAll(plan.ConfigDir, 0o700); err != nil {
			t.Fatal(err)
		}

		leaveInstallProblem(plan.ConfigDir, errors.New("an older failure"), io.Discard)

		f := &fakeSteps{fetched: release}

		if err := installRelease(plan, f.steps(), true, io.Discard); err != nil {
			t.Fatal(err)
		}

		if want := []string{"/tmp/net-finder-linux-amd64 | the v5.0.0 release, signature and checksum verified"}; !reflect.DeepEqual(f.put, want) {
			t.Fatalf("put %v", f.put)
		}

		if p := installProblem(plan.ConfigDir); p != "" {
			t.Fatalf("an older reason is left: %q", p)
		}
	})

	t.Run("a held lock refuses", func(t *testing.T) {
		plan := install.Plan{ConfigDir: filepath.Join(t.TempDir(), "config")}

		if err := os.MkdirAll(plan.ConfigDir, 0o700); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(install.InstallLockFile(plan.ConfigDir), []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}

		f := &fakeSteps{fetched: release}

		err := installRelease(plan, f.steps(), true, io.Discard)
		if !errors.Is(err, install.ErrInstallRunning) || len(f.put) != 0 {
			t.Fatalf("err %v put %v", err, f.put)
		}

		if !strings.Contains(installProblem(plan.ConfigDir), "another install") {
			t.Fatalf("problem %q", installProblem(plan.ConfigDir))
		}
	})
}

// withFlags parses args on a command line of the flags main defines that
// -install cares about.
func withFlags(t *testing.T, args ...string) installation {
	t.Helper()

	saved := flag.CommandLine
	t.Cleanup(func() { flag.CommandLine = saved })

	flag.CommandLine = flag.NewFlagSet("net-finder", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	flag.String("i", "", "")
	flag.String("s", "", "")
	flag.Bool("auto", true, "")
	flag.Bool("reset-password", false, "")
	installFlag := flag.Bool("install", false, "")
	bin := flag.String("bin", "", "")
	fromUpdate := flag.Bool(fromUpdateFlag, false, "")

	if err := flag.CommandLine.Parse(args); err != nil {
		t.Fatal(err)
	}

	return installationAsked(*installFlag, *bin, *fromUpdate)
}

func TestInstallationAsked(t *testing.T) {
	asked := withFlags(t, "-install", "-i", "eth0", "-auto=false", "-bin", "/opt/net-finder", "-s", "192.0.2.0/24")
	if !asked.asked() || asked.check() != nil {
		t.Fatalf("asked %+v check %v", asked, asked.check())
	}

	plan := asked.plan()
	if plan.ExecutablePath != "/opt/net-finder" || plan.ConfigDir != install.ServiceConfigDir ||
		!reflect.DeepEqual(plan.Args, []string{"-auto=false", "-i=eth0", "-s=192.0.2.0/24"}) {
		t.Fatalf("plan %+v", plan)
	}

	if asked := withFlags(t, "-i", "eth0"); asked.asked() {
		t.Fatal("a plain start was taken for an install")
	}

	for name, args := range map[string][]string{
		"-bin alone":          {"-bin", "/opt/net-finder"},
		"-from-update alone":  {"-" + fromUpdateFlag},
		"with reset-password": {"-install", "-reset-password"},
		"a positional word":   {"-install", "eth0"},
	} {
		asked := withFlags(t, args...)
		if !asked.asked() && name != "-bin alone" {
			t.Errorf("%s: not taken for an installation command", name)
		}

		if asked.check() == nil {
			t.Errorf("%s: not refused", name)
		}
	}
}

func TestInstallCommand(t *testing.T) {
	saved := lookPath
	t.Cleanup(func() { lookPath = saved })

	lookPath = func(string) (string, error) { return "/usr/bin/systemd-run", nil }

	command, apart, release, err := installCommand("/usr/local/bin/net-finder", t.TempDir(), []string{"-i=eth0"})
	if err != nil {
		t.Fatal(err)
	}

	release()

	want := []string{"/usr/bin/systemd-run", "--collect", "--quiet", "--unit", "net-finder-install-" + strconv.Itoa(os.Getpid()),
		"/usr/local/bin/net-finder", "-install", "-" + fromUpdateFlag, "-bin", "/usr/local/bin/net-finder", "-i=eth0"}
	if !apart || !reflect.DeepEqual(command.Args, want) {
		t.Fatalf("apart %v args %q", apart, command.Args)
	}

	lookPath = func(string) (string, error) { return "", errors.New("not found") }
	dir := t.TempDir()

	command, apart, release, err = installCommand("/usr/local/bin/net-finder", dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	release()

	if apart || command.Args[0] != "/usr/local/bin/net-finder" || command.Stdout == nil {
		t.Fatalf("apart %v args %q", apart, command.Args)
	}

	if _, err := os.Stat(installReportPath(dir, false)); err != nil {
		t.Fatalf("no report file: %v", err)
	}
}

func TestRunUpdateChecks(t *testing.T) {
	dir := t.TempDir()

	dbStore, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dbStore.Close() })

	store, err := settings.Load(dbStore, dir)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex

	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	savedTick, savedNow := updateCheckTick, updateCheckNow
	updateCheckTick, updateCheckNow = 5*time.Millisecond, clock

	t.Cleanup(func() { updateCheckTick, updateCheckNow = savedTick, savedNow })

	var looks, starts atomic.Int32

	check := func(context.Context, string) (install.Latest, error) {
		looks.Add(1)
		return install.Latest{Tag: "v5.0.0", Newer: true, Comparable: true}, nil
	}
	handler := server.NewUpdateHandler("v4.1.5", true, check, func() error { starts.Add(1); return nil }, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		runUpdateChecks(ctx, store, handler, true, dir)
		close(done)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	waitFor := func(what string, ok func() bool) {
		t.Helper()

		for range 400 {
			if ok() {
				return
			}

			time.Sleep(5 * time.Millisecond)
		}

		t.Fatalf("%s: %d looks, %d starts", what, looks.Load(), starts.Load())
	}

	time.Sleep(50 * time.Millisecond)

	if looks.Load() != 0 {
		t.Fatal("looked before the interval had gone by")
	}

	advance(25 * time.Hour)
	waitFor("a look once the interval passed", func() bool { return looks.Load() == 1 })

	if starts.Load() != 0 {
		t.Fatal("installed with update.autoInstall off")
	}

	if _, _, err := store.Update(settings.Patch{Update: &settings.UpdatePatch{AutoInstall: ptr(true), CheckIntervalHours: ptr(1)}}, nil, nil); err != nil {
		t.Fatal(err)
	}

	advance(time.Hour)
	waitFor("an install on its own", func() bool { return starts.Load() == 1 })

	if _, _, err := store.Update(settings.Patch{Update: &settings.UpdatePatch{CheckEnabled: ptr(false)}}, nil, nil); err != nil {
		t.Fatal(err)
	}

	looked := looks.Load()

	advance(48 * time.Hour)
	time.Sleep(50 * time.Millisecond)

	if looks.Load() != looked {
		t.Fatal("looked with update.checkEnabled off")
	}
}

func ptr[T any](v T) *T { return &v }
