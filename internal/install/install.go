// Package install registers net-finder as a systemd service and puts a
// release of it in place, the way tunnel-manager's internal/install does,
// trimmed to Linux: net-finder sends through raw sockets and runs nowhere
// else.
//
// It also reads the newest GitHub release (Check) and fetches and verifies
// one (Fetch) for the update on the Update tab of Settings.
package install

import (
	"crypto/md5"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The names this installation is made of.
const (
	serviceName    = "net-finder"
	executableName = serviceName
	// unixExecutableDir is /usr/local rather than /usr: what is installed
	// here was not put there by the distribution's package manager.
	unixExecutableDir = "/usr/local/bin"
)

// ServiceHome is the HOME the unit gives the service, and ServiceConfigDir the
// config folder net-finder then keeps its database, key and logs in
// (configDirPath in cmd/net-finder). The install lock and the reason an update
// failed are kept there too, so the install and the service meet in one place
// whoever started the install.
const (
	ServiceHome      = "/root"
	ServiceConfigDir = ServiceHome + "/.config/" + serviceName
)

const executableMode fs.FileMode = 0o755

// ErrNotInstalled is what a backend reports when no net-finder service is
// registered. It is an answer, not a failure to read.
var ErrNotInstalled = errors.New("no " + serviceName + " service is registered on this system")

// ErrNoServiceManager is what the backend reports on a machine that systemd
// does not run, a container among them.
var ErrNoServiceManager = errors.New("systemd does not run the services of this system")

// ErrNoBackend is what an install on a platform without a backend reports.
var ErrNoBackend = errors.New("installing as a service is only implemented for Linux with systemd")

// Plan is where an install puts things, worked out before anything is
// touched.
type Plan struct {
	// ExecutablePath is the file the service is started from.
	ExecutablePath string
	// ConfigDir is the config folder the service keeps its data in. It is
	// ServiceConfigDir, which the unit sets HOME for.
	ConfigDir string
	// Args are the arguments the unit starts the executable with: the flags
	// given beside -install, as -name=value.
	Args []string
}

// Installed is what was read back out of the registration that exists now.
// The unit is the one record: there is no state file of ours.
type Installed struct {
	// ExecutablePath is the file the registration starts.
	ExecutablePath string
	// Args are the arguments it starts it with.
	Args []string
	// ConfigDir is the config folder the service uses: from the HOME the unit
	// sets, or from the database the running service has open. Empty where
	// neither says.
	ConfigDir string
	// DefinitionPath is the unit file.
	DefinitionPath string
}

// service is what the platform provides (service_linux.go).
type service interface {
	// Current reads the registration that exists now. It reports
	// ErrNotInstalled where there is none, and never for a lookup that
	// merely failed.
	Current() (Installed, error)
	// CheckPlan reports whether the paths and arguments of plan can be
	// written into a unit and read back out of one. It is asked before the
	// executable is copied.
	CheckPlan(plan Plan) error
	// Register writes the unit for plan and enables it, without starting it.
	Register(plan Plan) error
	// OpenFiles answers the files the running service holds open, or an
	// error wrapping ErrOpenFilesUnknown.
	OpenFiles() ([]string, error)
	// MainPID answers the process id the service runs as, 0 when it is not
	// running.
	MainPID() (int, error)
	// Start starts the service and returns once it is up or has failed.
	Start() error
	// Stop stops the service and returns once it has stopped.
	Stop() error
}

// newService builds the backend. service_linux.go sets it from its init.
var newService func() (service, error)

// privileged is what the flow asks, so that a test, which is not root, can
// run it.
var privileged = hasPrivilege

// Defaults is where an install puts things when the operator names nothing.
func Defaults() Plan {
	return Plan{
		ExecutablePath: unixExecutableDir + "/" + executableName,
		ConfigDir:      ServiceConfigDir,
	}
}

// RegisteredExecutable answers the executable the registration of this
// system starts, as the unit spells it. It reports ErrNotInstalled where
// nothing is registered.
func RegisteredExecutable() (string, error) {
	current, _, err := Registered()
	if err != nil {
		return "", err
	}

	return current.ExecutablePath, nil
}

// Registered answers what the registered service starts, with which
// arguments, and the process id it runs as now (0 when it is not running).
// An update started from the web UI keeps the unit's own arguments and is
// offered only by the process that is the service's main process: a copy
// started by hand with other flags must not write its flags into the unit.
func Registered() (Installed, int, error) {
	if newService == nil {
		return Installed{}, 0, ErrNoBackend
	}

	svc, err := newService()
	if err != nil {
		return Installed{}, 0, err
	}

	current, err := svc.Current()
	if err != nil {
		return Installed{}, 0, err
	}

	pid, err := svc.MainPID()
	if err != nil {
		return Installed{}, 0, err
	}

	return current, pid, nil
}

// Outcome is what an install did: which file is in place now, whether it is
// the one that was there before, where it came from, and whether the service
// came back up.
type Outcome struct {
	Plan         Plan
	Source       string
	DigestBefore string // md5 of the executable before, empty where none was there
	DigestAfter  string
	Definition   string // the unit file, read back after registering
	Replaced     bool   // a registration was there and was written over
	ArgsBefore   []string
	Started      bool
}

// Report writes the outcome for a person to read, in one write.
func (o Outcome) Report(w io.Writer) error {
	var b strings.Builder

	b.WriteString(serviceName + " install\n")
	reportLine(&b, "executable", o.Plan.ExecutablePath)
	reportLine(&b, "taken from", o.Source)
	reportLine(&b, "md5 before", digestText(o.DigestBefore))
	reportLine(&b, "md5 after", digestText(o.DigestAfter))
	reportLine(&b, "config", o.Plan.ConfigDir)
	reportLine(&b, "arguments", argsText(o.Plan.Args))

	if o.Replaced && !sameArgs(o.ArgsBefore, o.Plan.Args) {
		reportLine(&b, "was", argsText(o.ArgsBefore))
	}

	reportLine(&b, "service", o.Definition)

	if o.Replaced {
		reportLine(&b, "registration", "written over the one that was already there")
	} else {
		reportLine(&b, "registration", "new, nothing was registered before")
	}

	if o.Started {
		reportLine(&b, "state", "started")
	} else {
		reportLine(&b, "state", "not started")
	}

	_, err := io.WriteString(w, b.String())

	return err
}

const reportLineWidth = 13

func reportLine(b *strings.Builder, label string, value string) {
	fmt.Fprintf(b, "  %-*s %s\n", reportLineWidth, label, value)
}

func digestText(digest string) string {
	if digest == "" {
		return "no file was there"
	}

	return digest
}

func argsText(args []string) string {
	if len(args) == 0 {
		return "none, the stored settings decide"
	}

	return strings.Join(args, " ")
}

func sameArgs(a []string, b []string) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

// checkExecutableDir refuses an executable path under a directory somebody
// other than root could rename a file in. execdir_linux.go sets it.
var checkExecutableDir func(executable string) error

// CheckExecutableDir reports whether the executable of plan would be put where
// only root can replace it. The service runs it as root at every start.
func CheckExecutableDir(plan Plan) error {
	if checkExecutableDir == nil {
		return nil
	}

	return checkExecutableDir(plan.ExecutablePath)
}

// CheckPlan reports whether the service can be registered for plan. An
// install of a release asks it before it takes the lock and downloads.
func CheckPlan(plan Plan) error {
	if newService == nil {
		return ErrNoBackend
	}

	svc, err := newService()
	if err != nil {
		return err
	}

	return svc.CheckPlan(plan)
}

// Install puts executable in place, registers the service and starts it.
// source is what the report says the executable came from.
func Install(plan Plan, executable string, source string, out io.Writer) (Outcome, error) {
	if newService == nil {
		return Outcome{}, ErrNoBackend
	}

	svc, err := newService()
	if err != nil {
		return Outcome{}, err
	}

	return install(svc, plan, executable, source, out)
}

// install is Install with the backend handed in, for the tests.
func install(svc service, plan Plan, executable string, source string, out io.Writer) (Outcome, error) {
	err := CheckPrivilege()
	if err != nil {
		return Outcome{}, err
	}

	err = CheckExecutableDir(plan)
	if err != nil {
		return Outcome{}, err
	}

	existing, err := currentOrNone(svc)
	if err != nil {
		return Outcome{}, err
	}

	// Asked before anything is stopped: a stopped process has no open files.
	unknownConfig := fillConfigDir(svc, existing)

	err = refuseElsewhere(plan, existing, unknownConfig)
	if err != nil {
		return Outcome{}, err
	}

	err = svc.CheckPlan(plan)
	if err != nil {
		return Outcome{}, err
	}

	outcome := Outcome{Plan: plan, Source: source, Replaced: existing != nil}
	if existing != nil {
		outcome.ArgsBefore = existing.Args
	}

	outcome.DigestBefore, err = fileDigest(plan.ExecutablePath)
	if err != nil {
		return Outcome{}, err
	}

	// From the stop on, every way out puts the service back up: an explicit
	// stop is not a failure to systemd, so nothing else would.
	stopped := false

	failed := func(err error) (Outcome, error) {
		if stopped {
			_ = svc.Start()
		}

		return Outcome{}, err
	}

	if existing != nil {
		// A file open for execution cannot be written to.
		err = svc.Stop()
		if err != nil {
			return Outcome{}, fmt.Errorf("failed to stop the service before replacing its executable: %w", err)
		}

		stopped = true
	}

	err = os.MkdirAll(plan.ConfigDir, configDirMode)
	if err != nil {
		return failed(fmt.Errorf("failed to make the config folder %s: %w", plan.ConfigDir, err))
	}

	err = os.MkdirAll(filepath.Dir(plan.ExecutablePath), executableMode)
	if err != nil {
		return failed(fmt.Errorf("failed to make the directory the executable goes in, %s: %w",
			filepath.Dir(plan.ExecutablePath), err))
	}

	err = copyExecutable(executable, plan.ExecutablePath)
	if err != nil {
		return failed(err)
	}

	outcome.DigestAfter, err = fileDigest(plan.ExecutablePath)
	if err != nil {
		return failed(err)
	}

	err = svc.Register(plan)
	if err != nil {
		return failed(fmt.Errorf("failed to register the service: %w", err))
	}

	// Read back rather than assumed: it is the only record of where this
	// installation is.
	registered, err := svc.Current()
	if err != nil {
		return failed(fmt.Errorf("the service was registered but reading the registration back failed: %w", err))
	}

	outcome.Definition = registered.DefinitionPath

	err = svc.Start()
	if err != nil {
		_ = outcome.Report(out)

		return outcome, fmt.Errorf("failed to start the service: %w", err)
	}

	outcome.Started = true

	err = outcome.Report(out)
	if err != nil {
		return outcome, fmt.Errorf("the install finished but reporting it failed: %w", err)
	}

	return outcome, nil
}

// currentOrNone reads the registration and turns "there is none" into nil.
func currentOrNone(svc service) (*Installed, error) {
	current, err := svc.Current()

	switch {
	case errors.Is(err, ErrNotInstalled):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("failed to read the service registration of this system: %w", err)
	}

	return &current, nil
}

// fillConfigDir works out the config folder of the registration in existing
// where the unit does not set HOME, from the database the running service has
// open, and answers why it could not.
func fillConfigDir(svc service, existing *Installed) error {
	if existing == nil || existing.ConfigDir != "" {
		return nil
	}

	files, err := svc.OpenFiles()
	if err != nil {
		return err
	}

	database, err := databaseAmong(files)
	if err != nil {
		return err
	}

	existing.ConfigDir = filepath.Dir(database)

	return nil
}

// refuseElsewhere stops an install that would leave another installation
// behind: one registered at another executable, or one whose service keeps its
// data in another config folder. The new unit would start a net-finder that
// sees none of the users, settings and alert rules the old one kept.
func refuseElsewhere(plan Plan, existing *Installed, unknownConfig error) error {
	if existing == nil {
		return nil
	}

	sameExecutable := samePath(plan.ExecutablePath, existing.ExecutablePath)

	if sameExecutable && samePath(plan.ConfigDir, existing.ConfigDir) {
		return nil
	}

	if !sameExecutable {
		return fmt.Errorf("%s is already registered as a service that starts %s, and this install would put "+
			"the executable at %s.\n"+
			"Give -bin %s to update that installation, or take the unit %s away first "+
			"(systemctl disable --now %s, then remove the file)",
			serviceName, existing.ExecutablePath, plan.ExecutablePath,
			existing.ExecutablePath, existing.DefinitionPath, serviceName)
	}

	if existing.ConfigDir == "" {
		return fmt.Errorf("%s is already registered as a service at %s, and which config folder it uses is not "+
			"known: its unit sets no HOME, and %s.\n"+
			"Start the service so it can be asked, or take the unit %s away first. Installing over it could "+
			"start %s with %s, which holds none of its users and settings",
			serviceName, existing.ExecutablePath, unknownConfigText(unknownConfig), existing.DefinitionPath,
			serviceName, plan.ConfigDir)
	}

	return fmt.Errorf("%s is already registered as a service at %s that keeps its data in %s, and this install "+
		"would start it with %s.\n"+
		"Move that folder to %s, or take the unit %s away first",
		serviceName, existing.ExecutablePath, existing.ConfigDir, plan.ConfigDir, plan.ConfigDir,
		existing.DefinitionPath)
}

func unknownConfigText(err error) string {
	if err == nil {
		return "the running service was not asked which files it has open"
	}

	return err.Error()
}

// samePath compares two paths as Linux reads them.
func samePath(a string, b string) bool {
	if a == "" || b == "" {
		return a == b
	}

	return filepath.Clean(a) == filepath.Clean(b)
}

// copyExecutable puts src at dst by writing a file beside dst and renaming it
// over, so dst is never half one build and half another.
func copyExecutable(src string, dst string) error {
	source, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("failed to open the executable to install, %s: %w", src, err)
	}

	defer func() {
		_ = source.Close()
	}()

	temp, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".*")
	if err != nil {
		return fmt.Errorf("failed to make a file beside %s to write the new executable into: %w", dst, err)
	}

	tempPath := temp.Name()

	_, err = io.Copy(temp, source)
	if err != nil {
		_ = temp.Close()
		_ = os.Remove(tempPath)

		return fmt.Errorf("failed to write the new executable to %s: %w", tempPath, err)
	}

	err = temp.Close()
	if err != nil {
		_ = os.Remove(tempPath)

		return fmt.Errorf("failed to finish writing %s: %w", tempPath, err)
	}

	err = os.Chmod(tempPath, executableMode)
	if err != nil {
		_ = os.Remove(tempPath)

		return fmt.Errorf("failed to make %s executable: %w", tempPath, err)
	}

	err = os.Rename(tempPath, dst)
	if err != nil {
		_ = os.Remove(tempPath)

		return fmt.Errorf("failed to put the new executable at %s: %w", dst, err)
	}

	return nil
}

// fileDigest is the md5 of the file at path, "" where there is none. It tells
// one build from another in the report; the release itself is checked
// against SHA256SUMS.
func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}

		return "", fmt.Errorf("failed to open %s to work out its md5: %w", path, err)
	}

	defer func() {
		_ = file.Close()
	}()

	digest := md5.New()

	_, err = io.Copy(digest, file)
	if err != nil {
		return "", fmt.Errorf("failed to read %s to work out its md5: %w", path, err)
	}

	return fmt.Sprintf("%x", digest.Sum(nil)), nil
}
