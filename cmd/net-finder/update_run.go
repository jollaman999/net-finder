package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"net-finder/internal/install"
	"net-finder/internal/logx"
	"net-finder/internal/server"
	"net-finder/internal/settings"
)

// updateExecutable answers the executable an update started from inside this
// process puts the release at, and "" where no update may be installed from
// here: this process is not root, does not keep its data in the config folder
// the service is installed with, or is not the executable the registered
// systemd service starts. Run from a build directory or in a container, an
// install would register a service beside this process rather than update it.
func updateExecutable(configDir string) (string, []string) {
	if install.CheckPrivilege() != nil {
		return "", nil
	}

	if filepath.Clean(configDir) != install.ServiceConfigDir {
		return "", nil
	}

	running, err := os.Executable()
	if err != nil {
		return "", nil
	}

	unit, pid, err := install.Registered()
	if err != nil {
		return "", nil
	}

	// Only the service's own process: a copy started by hand, even from the
	// same file, would otherwise write its own flags into the unit.
	if pid != os.Getpid() {
		return "", nil
	}

	exe := runningAt(running, unit.ExecutablePath)
	if exe == "" {
		return "", nil
	}

	return exe, unit.Args
}

// runningAt answers planned where it is the file running is, compared with
// links resolved (os.Executable reads /proc/self/exe, which has them
// resolved), and "" where it is not. planned is answered as the unit spells
// it, which is what the install holds the registration to.
func runningAt(running string, planned string) string {
	if !filepath.IsAbs(planned) {
		return ""
	}

	runningFile, err := filepath.EvalSymlinks(running)
	if err != nil {
		return ""
	}

	plannedFile, err := filepath.EvalSymlinks(planned)
	if err != nil {
		return ""
	}

	if runningFile != plannedFile {
		return ""
	}

	return planned
}

// startUpdateInstall runs this program again with -install, outside this
// service, and comes back as soon as it has started.
//
// A separate process, because the install replaces the executable this
// process was started from and then restarts the service. Outside the service,
// because the install stops the service before it puts the new executable in
// place, and systemd stops a unit by signalling everything in its cgroup: a
// plain child would be killed by the stop it asked for. So it is handed to
// systemd as a transient unit of its own.
//
// args are the arguments this process was started with, which are the ones
// the unit starts it with, so the unit the install writes again starts it the
// same way. ended is called once the install is over without having ended
// this process, with why it failed where it says.
func startUpdateInstall(executable string, configDir string, args []string, ended func(problem string)) error {
	if install.InstallRunning(configDir) {
		return fmt.Errorf("%w: %s is held", install.ErrInstallRunning, install.InstallLockFile(configDir))
	}

	err := os.Remove(installProblemPath(configDir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("failed to remove %s, which an install before this one left: %w", installProblemPath(configDir), err)
	}

	command, apart, release, err := installCommand(executable, configDir, args)
	if err != nil {
		return err
	}

	err = startInstall(command, release)
	if err != nil {
		return fmt.Errorf("failed to run %s with -install: %w", executable, err)
	}

	logx.Infof("Update install is running as process %d (outside this service: %v, report in %s). "+
		"This service is restarted at the end of it", command.Process.Pid, apart, installReportPath(configDir, apart))

	// Not waited for here: it ends by restarting this service. It is waited
	// for on the side only to say when it ended. On systemd the child is
	// systemd-run, which ends once the unit has started; the install is over
	// when the unit lets the lock go.
	go func() {
		err := command.Wait()

		if apart && err != nil {
			logx.Errorf("systemd-run did not start the install: %v", err)
			ended("systemd-run did not start the install: " + err.Error())

			return
		}

		if apart {
			if !waitForInstallEnd(configDir, installLockAppearWait, installLockHeldWait, installLockPoll) {
				logx.Warnf("The install lock %s has been held for longer than an install takes; the install is taken as over",
					install.InstallLockFile(configDir))
			}
		}

		ended(installProblem(configDir))
	}()

	return nil
}

// installLockAppearWait is how long an install handed to systemd is given to
// take the lock, installLockHeldWait how long the lock is then waited on (an
// install bounds each of its steps and takes under ten minutes), and
// installLockPoll how often it is looked at.
var (
	installLockAppearWait = time.Minute
	installLockHeldWait   = 30 * time.Minute
	installLockPoll       = 2 * time.Second
)

// waitForInstallEnd waits for an install to take the lock and let it go, or
// for appear to pass without it taking it (or leaving a reason). It answers
// false where it gave up on a lock still held after held. Both halves are
// needed because the wait starts before the install has run.
func waitForInstallEnd(configDir string, appear time.Duration, held time.Duration, poll time.Duration) bool {
	deadline := time.Now().Add(appear)

	for !install.InstallRunning(configDir) {
		if time.Now().After(deadline) || installProblemLeft(configDir) {
			return true
		}

		time.Sleep(poll)
	}

	deadline = time.Now().Add(held)

	for install.InstallRunning(configDir) {
		if time.Now().After(deadline) {
			return false
		}

		time.Sleep(poll)
	}

	return true
}

// startInstall starts command and lets go of what was opened for it.
func startInstall(command *exec.Cmd, release func()) error {
	defer release()

	return command.Start()
}

// lookPath is exec.LookPath, a variable so a test can say systemd-run is or
// is not there.
var lookPath = exec.LookPath

// installCommand is the command that runs the install, whether it runs
// outside this service, and what lets go of what was opened for it.
//
// With systemd-run it is a transient unit: --collect has systemd forget it
// once it has exited, and the name carries this process id so two are never
// the same unit. Without, it is a plain child writing its report to a file
// beside the log.
func installCommand(running string, configDir string, args []string) (*exec.Cmd, bool, func(), error) {
	arguments := append([]string{"-install", "-" + fromUpdateFlag, "-bin", running}, args...)

	runner, err := lookPath("systemd-run")
	if err == nil {
		unit := fmt.Sprintf("net-finder-install-%d", os.Getpid())

		return exec.Command(runner, append([]string{"--collect", "--quiet", "--unit", unit, running}, arguments...)...),
			true, func() {}, nil
	}

	command := exec.Command(running, arguments...)

	path := installReportPath(configDir, false)

	err = os.MkdirAll(filepath.Dir(path), 0o700)
	if err != nil {
		return nil, false, nil, fmt.Errorf("failed to make the folder the install writes its report to: %w", err)
	}

	report, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, installReportMode)
	if err != nil {
		return nil, false, nil, fmt.Errorf("failed to open the file the install writes its report to: %w", err)
	}

	command.Stdout = report
	command.Stderr = report

	return command, false, func() { _ = report.Close() }, nil
}

// installReportMode is what the files the install leaves are made with.
const installReportMode = 0o600

// installReportPath is where the report of an install can be read: the
// journal for a transient unit, a file in the log folder otherwise.
func installReportPath(configDir string, apart bool) string {
	if apart {
		return "the journal"
	}

	return filepath.Join(configDir, settings.LogDir, "update-install.log")
}

// installProblemPath is where an install the service started leaves why it
// failed (leaveInstallProblem), beside the lock.
func installProblemPath(configDir string) string {
	return filepath.Join(configDir, "update-install.problem")
}

func installProblemLeft(configDir string) bool {
	_, err := os.Lstat(installProblemPath(configDir))

	return err == nil
}

// installProblem is the reason an install left, "" where it left none. A
// reason that is there and cannot be read is said as that.
func installProblem(configDir string) string {
	path := installProblemPath(configDir)

	said, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}

	if err != nil {
		return fmt.Sprintf("the install failed, and why could not be read from %s: %v", path, err)
	}

	return strings.TrimSpace(string(said))
}

// answerInstallProblemLeft hands left the reason an install left before this
// process started. An install that fails after it stopped the service starts
// it again and writes the reason after that, so this process is the one the
// Update tab asks. A lock still held is waited on, on the side.
func answerInstallProblemLeft(configDir string, left func(problem string)) {
	answer := func() {
		if problem := installProblem(configDir); problem != "" {
			left(problem)
		}
	}

	if !install.InstallRunning(configDir) {
		answer()

		return
	}

	go func() {
		waitForInstallEnd(configDir, 0, installLockHeldWait, installLockPoll)
		answer()
	}()
}

// runUpdateChecks looks for a newer release on a timer, and installs one
// where the settings say to.
//
// The settings are read on every pass, so a change on the Settings tab takes
// hold without a restart. The interval is measured from the last look, which
// a restart does not forget (keptUpdateChecks): a machine that has just come
// up does not ask GitHub in its first second, a restart loop does not ask
// every time round, and a machine stopped every night still looks once a day.
func runUpdateChecks(ctx context.Context, store *settings.Store, handler *server.UpdateHandler, installable bool, configDir string) {
	ticker := time.NewTicker(updateCheckTick)
	defer ticker.Stop()

	last := lastUpdateCheck(configDir, updateCheckNow())

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		set := store.Get().Update
		if !set.CheckEnabled {
			continue
		}

		if updateCheckNow().Sub(last) < time.Duration(set.CheckIntervalHours)*time.Hour {
			continue
		}

		last = updateCheckNow()

		handler.Look(ctx)

		if !installable || !set.AutoInstall || !handler.NewerAvailable() {
			continue
		}

		logx.Warnf("A newer release is being installed because update.autoInstall is on. The service restarts at the end of it")

		if err := handler.StartInstall(); err != nil {
			logx.Errorf("Update install did not start: %v", err)
		}
	}
}

// updateCheckTick is how often the loop asks itself whether a look is due.
// It is not the interval the settings name. Tests shorten it.
var updateCheckTick = time.Minute

// updateCheckNow is the clock the loop measures the interval with.
var updateCheckNow = time.Now

// updateCheckPath is where the time of the last look is kept, first line,
// and what it found, second line, so a restart keeps both.
func updateCheckPath(configDir string) string {
	return filepath.Join(configDir, "update-check.last")
}

// updateCheckFile is held round every write of updateCheckPath, so the time
// written before a look and what a look found, written after, do not each
// drop the other's line.
var updateCheckFile sync.Mutex

func readUpdateCheck(path string) (string, string, error) {
	said, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}

	at, found, _ := strings.Cut(string(said), "\n")

	return strings.TrimSpace(at), strings.TrimSpace(found), nil
}

func writeUpdateCheck(path string, at string, found string) error {
	content := at
	if found != "" {
		content += "\n" + found
	}

	return os.WriteFile(path, []byte(content+"\n"), installReportMode)
}

// keptUpdateChecks is check with the time of every call written into
// updateCheckPath before the request goes out. It wraps what the handler is
// handed, so a look the Update tab asks for counts too. A failed look counts
// as well, or a restart loop with the network down would ask every time.
func keptUpdateChecks(configDir string,
	check func(context.Context, string) (install.Latest, error)) func(context.Context, string) (install.Latest, error) {
	return func(ctx context.Context, version string) (install.Latest, error) {
		keepUpdateCheck(configDir, updateCheckNow())

		return check(ctx, version)
	}
}

// keepUpdateCheck writes at into updateCheckPath, keeping what the last look
// found. A time that cannot be kept is logged and the look goes ahead.
func keepUpdateCheck(configDir string, at time.Time) {
	path := updateCheckPath(configDir)

	updateCheckFile.Lock()
	defer updateCheckFile.Unlock()

	_, found, _ := readUpdateCheck(path)

	if err := writeUpdateCheck(path, at.UTC().Format(time.RFC3339Nano), found); err != nil {
		logx.Warnf("The time of this update check could not be kept in %s (%v); a restart counts the interval from its start", path, err)
	}
}

// lastUpdateCheck is the time kept in configDir, or start where there is
// none, where it cannot be read, or where it is after start (the clock was
// put back).
func lastUpdateCheck(configDir string, start time.Time) time.Time {
	path := updateCheckPath(configDir)

	said, _, err := readUpdateCheck(path)
	if errors.Is(err, fs.ErrNotExist) {
		return start
	}

	var last time.Time

	if err == nil {
		last, err = time.Parse(time.RFC3339Nano, said)
	}

	if err == nil && last.After(start) {
		err = fmt.Errorf("it says %s, which is after this start at %s",
			last.Format(time.RFC3339), start.UTC().Format(time.RFC3339))
	}

	if err != nil {
		logx.Warnf("The time of the last update check in %s could not be used (%v); the interval is counted from this start", path, err)

		return start
	}

	return last
}

// keepUpdateLooks has handler keep what every look finds in configDir from
// here on, and reads back what the last look before this start found.
func keepUpdateLooks(configDir string, handler *server.UpdateHandler) {
	handler.KeepLooks(keptUpdateResults(configDir))
	restoreUpdateResult(configDir, handler)
}

// keptUpdateResults writes what a look found under the time of the look,
// which keepUpdateCheck wrote before the request went out.
func keptUpdateResults(configDir string) func(saved []byte) {
	return func(saved []byte) {
		path := updateCheckPath(configDir)

		updateCheckFile.Lock()
		defer updateCheckFile.Unlock()

		at, _, err := readUpdateCheck(path)
		if err != nil || at == "" {
			at = updateCheckNow().UTC().Format(time.RFC3339Nano)
		}

		if err := writeUpdateCheck(path, at, string(saved)); err != nil {
			logx.Warnf("What this update check found could not be kept in %s (%v); a restart shows nothing until the next check", path, err)
		}
	}
}

// restoreUpdateResult hands handler what the last look found, as kept in
// configDir. No file, or a file of the time alone, is nothing to read back.
func restoreUpdateResult(configDir string, handler *server.UpdateHandler) {
	path := updateCheckPath(configDir)

	_, found, err := readUpdateCheck(path)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && found == "") {
		return
	}

	if err == nil {
		err = handler.RestoreLook([]byte(found))
	}

	if err != nil {
		logx.Warnf("What the last update check found could not be read back from %s (%v); the Update tab shows nothing until the next check", path, err)
	}
}
