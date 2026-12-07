package install

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// init hands this package the systemd backend. Whether systemd runs this
// machine is found out by the method that needs it.
func init() {
	newService = func() (service, error) {
		return systemd{unit: serviceName + unitSuffix}, nil
	}
}

// systemdRuntimeDir is the directory systemd makes when it is the init of the
// system, which is all sd_booted(3) checks. A container has none. It is a
// variable so a test can point it somewhere else.
var systemdRuntimeDir = "/run/systemd/system"

// bootedWithSystemd answers whether systemd runs the services of this system.
func bootedWithSystemd() (bool, error) {
	info, err := os.Stat(systemdRuntimeDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}

		return false, fmt.Errorf("failed to look at %s: %w", systemdRuntimeDir, err)
	}

	return info.IsDir(), nil
}

const unitSuffix = ".service"

// unitDir is where the unit goes. /etc/systemd/system is left to the operator:
// systemd reads it first, so a drop-in there wins over this file and survives
// the next install.
const unitDir = "/lib/systemd/system"

const (
	unitFileMode fs.FileMode = 0o644
	unitDirMode  fs.FileMode = 0o755
)

// How long the systemctl calls are given. jobTimeout is above the unit's
// TimeoutStopSec=90, so a stop may take those ninety seconds.
const (
	commandTimeout = 30 * time.Second
	jobTimeout     = 2 * time.Minute
)

// How long Start waits for the service to be up: systemctl start returns once
// a Type=simple unit has forked, not once it runs.
const (
	startPollInterval = 200 * time.Millisecond
	startPollLimit    = 50
)

// systemd registers net-finder as a systemd service. The unit name is a field
// so a test can drive it against a unit of its own.
type systemd struct {
	unit string
}

// Current reads the registration out of systemd itself.
func (s systemd) Current() (Installed, error) {
	booted, err := bootedWithSystemd()
	if err != nil {
		return Installed{}, err
	}

	if !booted {
		return Installed{}, ErrNoServiceManager
	}

	// FragmentPath is empty for a unit systemd has no file for, which
	// systemctl answers without failing.
	fragment, err := s.property("FragmentPath")
	if err != nil {
		return Installed{}, err
	}

	if fragment == "" {
		return Installed{}, ErrNotInstalled
	}

	execStart, err := s.property("ExecStart")
	if err != nil {
		return Installed{}, err
	}

	argv, err := execStartArgv(execStart)
	if err != nil {
		return Installed{}, fmt.Errorf("the %s unit at %s is registered but what it starts could not be read: %w",
			s.unit, fragment, err)
	}

	environment, err := s.property("Environment")
	if err != nil {
		return Installed{}, err
	}

	installed := Installed{
		ExecutablePath: argv[0],
		Args:           argv[1:],
		DefinitionPath: fragment,
	}

	if home := environmentHome(environment); home != "" {
		installed.ConfigDir = filepath.Join(home, ".config", serviceName)
	}

	return installed, nil
}

// CheckPlan answers whether plan can be written into a unit and read back.
func (systemd) CheckPlan(plan Plan) error {
	return checkUnitPlan(plan)
}

// Register writes the unit for plan, reloads systemd and enables the unit,
// so it comes back after a reboot. It does not start it.
func (s systemd) Register(plan Plan) error {
	err := checkUnitPlan(plan)
	if err != nil {
		return err
	}

	path := filepath.Join(unitDir, s.unit)

	err = os.MkdirAll(filepath.Dir(path), unitDirMode)
	if err != nil {
		return fmt.Errorf("failed to make the directory the unit goes in, %s: %w", filepath.Dir(path), err)
	}

	err = writeUnit(path, unitFile(plan))
	if err != nil {
		return err
	}

	_, err = s.run(commandTimeout, "daemon-reload")
	if err != nil {
		return err
	}

	_, err = s.run(commandTimeout, "enable", s.unit)
	if err != nil {
		return err
	}

	return nil
}

// Start starts the service and waits until it is up.
func (s systemd) Start() error {
	_, err := s.run(jobTimeout, "start", s.unit)
	if err != nil {
		return err
	}

	return s.waitActive()
}

// Stop stops the service and returns once it has stopped. A unit that is
// already down is not an error to systemctl.
func (s systemd) Stop() error {
	_, err := s.run(jobTimeout, "stop", s.unit)

	return err
}

// MainPID answers the process id systemd runs the service as, 0 when it is
// not running.
func (s systemd) MainPID() (int, error) {
	value, err := s.property("MainPID")
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0, fmt.Errorf("systemctl answered %q for the main process of %s, which is not a number", value, s.unit)
	}
	return pid, nil
}

// OpenFiles answers the files the running service has open. The process id
// comes from systemd, so a copy started by hand is not asked.
func (s systemd) OpenFiles() ([]string, error) {
	value, err := s.property("MainPID")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOpenFilesUnknown, err)
	}

	pid, err := strconv.Atoi(value)
	if err != nil {
		return nil, fmt.Errorf("%w: systemctl answered %q for the main process of %s, which is not a number",
			ErrOpenFilesUnknown, value, s.unit)
	}

	if pid <= 0 {
		return nil, fmt.Errorf("%w: %s is registered but no process of it is running",
			ErrOpenFilesUnknown, s.unit)
	}

	return openFilesOfPID(pid)
}

// waitActive polls until the service is up, has failed, or the poll has been
// made startPollLimit times.
func (s systemd) waitActive() error {
	state := ""

	for range startPollLimit {
		// is-active exits non-zero for every state but active, so the state it
		// prints is read and its exit status is not.
		answer, err := s.run(commandTimeout, "is-active", s.unit)
		if answer == "" && err != nil {
			return err
		}

		state = answer

		switch state {
		case "active":
			return nil
		case "failed":
			return s.notUpError(state)
		}

		time.Sleep(startPollInterval)
	}

	return s.notUpError(state)
}

func (s systemd) notUpError(state string) error {
	return fmt.Errorf("%s was started but is %q. What went wrong is in: systemctl status %s and journalctl -u %s -e",
		s.unit, state, s.unit, s.unit)
}

// property reads one systemctl show property.
func (s systemd) property(name string) (string, error) {
	return s.run(commandTimeout, "show", s.unit, "-p", name, "--value")
}

// run calls systemctl and answers its standard output, with any error.
func (s systemd) run(timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "systemctl", args...)

	stdout := &strings.Builder{}
	stderr := &strings.Builder{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	out := strings.TrimSpace(stdout.String())

	if err != nil {
		command := "systemctl " + strings.Join(args, " ")

		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return out, fmt.Errorf("%s did not finish within %s and was killed", command, timeout)
		}

		return out, fmt.Errorf("%s failed: %w%s", command, err, stderrSuffix(stderr.String()))
	}

	return out, nil
}

func stderrSuffix(stderr string) string {
	stderr = strings.TrimSpace(stderr)
	if stderr == "" {
		return ""
	}

	return ": " + strings.ReplaceAll(stderr, "\n", "; ")
}

// execStartArgvMark marks the command line inside what systemctl show -p
// ExecStart answers:
//
//	{ path=/usr/local/bin/net-finder ; argv[]=/usr/local/bin/net-finder -i=eth0 ; ignore_errors=no ; ... }
const execStartArgvMark = "argv[]="

const execStartSeparator = " ; "

// execStartArgv pulls the executable and its arguments out of that record,
// from the first ExecStart line. checkUnitPlan keeps every word this install
// writes free of spaces, so splitting on them reads back what was written.
func execStartArgv(value string) ([]string, error) {
	line := value
	if end := strings.IndexByte(line, '\n'); end >= 0 {
		line = line[:end]
	}

	start := strings.Index(line, execStartArgvMark)
	if start < 0 {
		return nil, fmt.Errorf("systemctl answered with no %s in %q", execStartArgvMark, value)
	}

	argv := line[start+len(execStartArgvMark):]
	if end := strings.Index(argv, execStartSeparator); end >= 0 {
		argv = argv[:end]
	}

	fields := strings.Fields(argv)
	if len(fields) == 0 {
		return nil, fmt.Errorf("systemctl answered with an empty command line in %q", value)
	}

	return fields, nil
}

// environmentHome is the HOME in what systemctl show -p Environment answers,
// "" where the unit sets none.
func environmentHome(environment string) string {
	for _, field := range strings.Fields(environment) {
		if home, found := strings.CutPrefix(field, "HOME="); found {
			return home
		}
	}

	return ""
}

// checkUnitPlan refuses a plan that would not survive the round trip through
// the unit.
//
// systemd splits ExecStart into words with quoting rules of its own, and
// systemctl show hands it back with the words separated by spaces, so a space
// or a quote cannot be read back. A line break would end the ExecStart line
// and start a directive of its own. % and $ are replaced with specifiers and
// variables. A word that is not valid UTF-8 makes systemd ignore the line.
func checkUnitPlan(plan Plan) error {
	if !filepath.IsAbs(plan.ExecutablePath) {
		return fmt.Errorf("the executable has to be named by an absolute path for a systemd unit, not %q",
			plan.ExecutablePath)
	}

	if !samePath(plan.ConfigDir, ServiceConfigDir) {
		return fmt.Errorf("the service keeps its data in %s, the config folder of HOME=%s, and cannot be "+
			"installed with %s", ServiceConfigDir, ServiceHome, plan.ConfigDir)
	}

	words := []struct {
		what  string
		value string
	}{{what: "executable path", value: plan.ExecutablePath}}

	for _, arg := range plan.Args {
		words = append(words, struct {
			what  string
			value string
		}{what: "argument", value: arg})
	}

	for _, word := range words {
		if !utf8.ValidString(word.value) {
			return fmt.Errorf("the %s %q is not valid UTF-8, which systemd does not read in a unit", word.what, word.value)
		}

		if strings.IndexFunc(word.value, isControlCharacter) >= 0 {
			return fmt.Errorf("the %s %q holds a control character such as a line break or a tab, "+
				"which would end or break the line of the systemd unit it is written into", word.what, word.value)
		}

		if strings.ContainsAny(word.value, "%$") {
			return fmt.Errorf("the %s %q holds a %% or a $, which systemd replaces with something else", word.what, word.value)
		}

		if strings.ContainsAny(word.value, " \"'\\;") {
			return fmt.Errorf("the %s %q holds a space, a quote, a backslash or a semicolon, which a systemd "+
				"unit cannot carry in a way that is read back as it was written. Give it without one "+
				"(subnets as 192.0.2.0/24,198.51.100.0/24)", word.what, word.value)
		}
	}

	return nil
}

// isControlCharacter answers whether r is an ASCII control character.
func isControlCharacter(r rune) bool {
	return r < 0x20 || r == 0x7f
}

// unitFile is the unit written for plan.
//
// HOME is set so the service keeps its data in ServiceConfigDir whatever
// systemd would otherwise give it. It waits for network-online.target because
// net-finder picks its interface and subnets once, at startup.
func unitFile(plan Plan) string {
	b := &strings.Builder{}

	b.WriteString("# Written by " + serviceName + " -install. Anything changed here is written over by\n")
	b.WriteString("# the next install.\n")
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Net Finder\n")
	b.WriteString("Wants=network-online.target\n")
	b.WriteString("After=network-online.target\n")
	b.WriteString("\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	b.WriteString("User=root\n")
	b.WriteString("Environment=HOME=" + ServiceHome + "\n")
	b.WriteString("ExecStart=" + strings.Join(append([]string{plan.ExecutablePath}, plan.Args...), " ") + "\n")
	b.WriteString("Restart=always\n")
	b.WriteString("RestartSec=5\n")
	b.WriteString("TimeoutStopSec=90\n")
	b.WriteString("\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=multi-user.target\n")

	return b.String()
}

// writeUnit puts content at path by writing beside it and renaming over, so
// systemd never reads half a unit.
func writeUnit(path string, content string) error {
	temp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("failed to make a file beside %s to write the unit into: %w", path, err)
	}

	tempPath := temp.Name()

	_, err = temp.WriteString(content)
	if err != nil {
		_ = temp.Close()
		_ = os.Remove(tempPath)

		return fmt.Errorf("failed to write the unit to %s: %w", tempPath, err)
	}

	err = temp.Close()
	if err != nil {
		_ = os.Remove(tempPath)

		return fmt.Errorf("failed to finish writing %s: %w", tempPath, err)
	}

	err = os.Chmod(tempPath, unitFileMode)
	if err != nil {
		_ = os.Remove(tempPath)

		return fmt.Errorf("failed to set the mode of %s: %w", tempPath, err)
	}

	err = os.Rename(tempPath, path)
	if err != nil {
		_ = os.Remove(tempPath)

		return fmt.Errorf("failed to put the unit at %s: %w", path, err)
	}

	return nil
}
