package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrInstallRunning reports that another install of the same installation is
// running. Two at once would each stop the service and copy over the other.
var ErrInstallRunning = errors.New("another install of this installation is running")

// installLockFileName is the file an install holds in the config folder for
// as long as it runs. A press on the Update tab, the loop that installs on its
// own and an operator typing -install all meet there.
const installLockFileName = "install.lock"

const installLockMode fs.FileMode = 0o600

// configDirMode is what the config folder is made with when an install makes
// it; db.Open makes it the same way.
const configDirMode fs.FileMode = 0o700

// installLockWriteGrace is how long an empty lock is taken to be one that is
// still being written: the file is created first and the process id written
// after.
const installLockWriteGrace = time.Minute

// InstallLockFile is where an install of the installation whose config folder
// is configDir holds its lock.
func InstallLockFile(configDir string) string {
	return filepath.Join(configDir, installLockFileName)
}

// LockInstall takes the lock an install holds for as long as it runs and
// hands back what lets go of it. It fails with ErrInstallRunning where another
// install holds it.
//
// The lock is a file made with O_EXCL and carries the process id of its
// holder, so a lock left by an install that was killed is taken over. A
// process id the system has handed to another process since reads as an
// install still running; the refusal names the file so it can be removed by
// hand.
//
// The config folder is made if it is not there yet. Whatever this call made
// is taken away again unless the install went through, which the release is
// told with installed, so a refused install leaves nothing behind.
func LockInstall(configDir string) (func(installed bool), error) {
	made := missingDirs(configDir)

	err := os.MkdirAll(configDir, configDirMode)
	if err != nil {
		removeEmptyDirs(made)

		return nil, fmt.Errorf("failed to make the config folder %s: %w", configDir, err)
	}

	path := InstallLockFile(configDir)

	err = takeInstallLock(path)
	if err != nil {
		removeEmptyDirs(made)

		return nil, err
	}

	return func(installed bool) {
		_ = os.Remove(path)

		if !installed {
			removeEmptyDirs(made)
		}
	}, nil
}

// takeInstallLock makes the lock at path, taking over one that was left
// behind. A lock that is there again after that was made by another install
// in between, which is a refusal and not a third try.
func takeInstallLock(path string) error {
	for range 2 {
		taken, err := createInstallLock(path)
		if err != nil {
			return err
		}

		if taken {
			return nil
		}

		holder, held := installLockHolder(path, time.Now())
		if held {
			if holder > 0 {
				return fmt.Errorf("%w: process %d holds %s. If no install is running, remove that file",
					ErrInstallRunning, holder, path)
			}

			return fmt.Errorf("%w: %s names no process yet, or holds something other than a process id. "+
				"If no install is running, look at what is in it and remove it", ErrInstallRunning, path)
		}

		err = os.Remove(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("failed to remove %s, which an install that is no longer running left behind: %w",
				path, err)
		}
	}

	return fmt.Errorf("%w: %s was taken by another install", ErrInstallRunning, path)
}

// missingDirs is dir and each of its parents that is not there, deepest
// first.
func missingDirs(dir string) []string {
	var missing []string

	for current := filepath.Clean(dir); ; {
		_, err := os.Lstat(current)
		if !errors.Is(err, fs.ErrNotExist) {
			return missing
		}

		missing = append(missing, current)

		parent := filepath.Dir(current)
		if parent == current {
			return missing
		}

		current = parent
	}
}

// removeEmptyDirs removes the directories, deepest first, and stops at the
// first that cannot go: os.Remove takes only an empty directory.
func removeEmptyDirs(dirs []string) {
	for _, dir := range dirs {
		if os.Remove(dir) != nil {
			return
		}
	}
}

// InstallRunning reports whether an install of the installation whose config
// folder is configDir holds its lock now. A lock left behind is not an
// install running.
func InstallRunning(configDir string) bool {
	_, held := installLockHolder(InstallLockFile(configDir), time.Now())

	return held
}

// createInstallLock makes the lock with this process in it. It answers false
// where the file is already there.
func createInstallLock(path string) (bool, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, installLockMode)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("failed to make the install lock %s: %w", path, err)
	}

	_, err = file.WriteString(strconv.Itoa(os.Getpid()))

	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}

	if err != nil {
		_ = os.Remove(path)

		return false, fmt.Errorf("failed to write the install lock %s: %w", path, err)
	}

	return true, nil
}

// installLockHolder reads the process id out of the lock and says whether the
// lock is held: its process is running, or it is empty and younger than
// installLockWriteGrace, or it holds something other than a process id.
func installLockHolder(path string, now time.Time) (int, bool) {
	content, err := os.ReadFile(path)
	if err != nil {
		// Only a lock that is not there is free.
		return 0, !errors.Is(err, fs.ErrNotExist)
	}

	text := strings.TrimSpace(string(content))
	if text == "" {
		info, err := os.Stat(path)
		if err != nil {
			return 0, !errors.Is(err, fs.ErrNotExist)
		}

		return 0, now.Sub(info.ModTime()) < installLockWriteGrace
	}

	// A file this did not write is held, so it stays for somebody to look at.
	pid, err := strconv.Atoi(text)
	if err != nil || pid <= 0 {
		return 0, true
	}

	// This process asks for the lock once, so a lock naming it was left by an
	// earlier process with the same id, as in a container that starts afresh.
	if pid == os.Getpid() {
		return pid, false
	}

	return pid, processRunning(pid)
}

// processRunning says whether a process with this id is running. EPERM is a
// process of another account, which is still there.
func processRunning(pid int) bool {
	err := syscall.Kill(pid, 0)

	return err == nil || errors.Is(err, syscall.EPERM)
}
