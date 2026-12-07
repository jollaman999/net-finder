package install

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func writeInstallLock(t *testing.T, dir string, content string, made time.Time) {
	t.Helper()

	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	path := InstallLockFile(dir)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Chtimes(path, made, made); err != nil {
		t.Fatal(err)
	}
}

// endedPID is the id of a process that has run and ended.
func endedPID(t *testing.T) int {
	t.Helper()

	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Skipf("cannot run true: %v", err)
	}

	return cmd.Process.Pid
}

func TestASecondInstallIsRefusedWhileOneRuns(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")

	// The parent of the test binary is running for as long as the test is.
	writeInstallLock(t, dir, strconv.Itoa(os.Getppid()), time.Now())

	_, err := LockInstall(dir)
	if !errors.Is(err, ErrInstallRunning) {
		t.Fatalf("err = %v, want ErrInstallRunning", err)
	}

	if !InstallRunning(dir) {
		t.Fatal("InstallRunning is false while a running process holds the lock")
	}
}

func TestTheLockIsTakenAndLetGo(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")

	unlock, err := LockInstall(dir)
	if err != nil {
		t.Fatal(err)
	}

	got, _ := os.ReadFile(InstallLockFile(dir))
	if string(got) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("the lock holds %q", got)
	}

	unlock(true)

	if _, err := os.Stat(InstallLockFile(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the lock is still there: %v", err)
	}

	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("an install that went through lost its config folder: %v", err)
	}
}

func TestALockLeftByAnInstallThatEndedIsTakenOver(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	writeInstallLock(t, dir, strconv.Itoa(endedPID(t)), time.Now())

	if InstallRunning(dir) {
		t.Fatal("a lock of an ended process reads as running")
	}

	unlock, err := LockInstall(dir)
	if err != nil {
		t.Fatalf("lock: %v", err)
	}

	unlock(true)
}

func TestALockThatNamesNoProcessIsHeldForAWhile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")

	writeInstallLock(t, dir, "", time.Now())

	if _, err := LockInstall(dir); !errors.Is(err, ErrInstallRunning) {
		t.Fatalf("a fresh empty lock: %v", err)
	}

	writeInstallLock(t, dir, "", time.Now().Add(-2*installLockWriteGrace))

	unlock, err := LockInstall(dir)
	if err != nil {
		t.Fatalf("an old empty lock: %v", err)
	}

	unlock(true)
}

func TestAFileThatIsNotALockIsLeftAlone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	writeInstallLock(t, dir, "something else", time.Now().Add(-time.Hour))

	if _, err := LockInstall(dir); !errors.Is(err, ErrInstallRunning) {
		t.Fatalf("err = %v", err)
	}

	if got, _ := os.ReadFile(InstallLockFile(dir)); string(got) != "something else" {
		t.Fatalf("the file was changed to %q", got)
	}
}

func TestTheLockTakesAwayWhatItMadeForAnInstallThatDidNotGoThrough(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "home", ".config", "net-finder")

	unlock, err := LockInstall(dir)
	if err != nil {
		t.Fatal(err)
	}

	unlock(false)

	if _, err := os.Stat(filepath.Join(base, "home")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("what the lock made is still there: %v", err)
	}

	if _, err := os.Stat(base); err != nil {
		t.Fatalf("a directory that was there before went: %v", err)
	}
}
