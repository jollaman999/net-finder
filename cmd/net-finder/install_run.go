package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"

	"net-finder/internal/install"
)

// fromUpdateFlag is the flag installCommand starts -install with, which tells
// an install the service asked for from one somebody typed. Typed, an install
// that cannot use the release puts the running executable in place, which a
// first install on a machine that cannot reach GitHub needs. Started by an
// update, that fallback would reinstall what already runs, once every check
// interval, so an update installs the release or nothing. It is left out of
// the usage.
const fromUpdateFlag = "from-update"

// installControlFlags say what -install does rather than what the service it
// registers runs with; every other flag given beside -install goes into the
// unit.
var installControlFlags = map[string]bool{"install": true, "bin": true, fromUpdateFlag: true}

// installation is what the installation flags were given.
type installation struct {
	install    bool
	bin        string
	binNamed   bool
	fromUpdate bool
	// args are the other flags given, as -name=value, for the unit.
	args []string
	// resetPassword and extra are refused beside -install.
	resetPassword bool
	extra         []string
}

// installationAsked reads the installation flags off the parsed command line.
func installationAsked(installFlag bool, bin string, fromUpdate bool) installation {
	asked := installation{install: installFlag, bin: bin, fromUpdate: fromUpdate, extra: flag.Args()}

	flag.Visit(func(f *flag.Flag) {
		switch {
		case f.Name == "bin":
			asked.binNamed = true
		case f.Name == "reset-password":
			asked.resetPassword = true
		case !installControlFlags[f.Name]:
			asked.args = append(asked.args, "-"+f.Name+"="+f.Value.String())
		}
	})

	return asked
}

// asked says this command line is an installation command, not a start.
// -bin counts so that it is refused rather than ignored on a plain start.
func (a installation) asked() bool {
	return a.install || a.binNamed || a.fromUpdate
}

// check reports the combinations that are refused before anything is done.
func (a installation) check() error {
	if a.binNamed && !a.install {
		return errors.New("-bin names where -install puts the executable. It goes with -install")
	}

	if a.fromUpdate && !a.install {
		return errors.New("-" + fromUpdateFlag + " is how the service starts an -install of an update. It goes with -install")
	}

	if a.resetPassword {
		return errors.New("-reset-password and -install are two separate runs. Give one of them")
	}

	if len(a.extra) > 0 {
		return fmt.Errorf("-install takes flags only, and %q is not one", a.extra[0])
	}

	return nil
}

// plan is where -install puts things: the defaults, -bin where it was given,
// and the other flags for the unit.
func (a installation) plan() install.Plan {
	plan := install.Defaults()

	if a.binNamed {
		plan.ExecutablePath = a.bin
	}

	plan.Args = a.args

	return plan
}

// runInstallation carries out -install and answers the exit status.
func runInstallation(asked installation, out io.Writer) int {
	err := asked.check()
	if err != nil {
		fmt.Fprintf(flag.CommandLine.Output(), "%v\n\n", err)
		flag.Usage()

		return 2
	}

	err = asked.runInstall(out)
	if err != nil {
		fmt.Fprintf(flag.CommandLine.Output(), "%v\n", err)

		return 1
	}

	return 0
}

// checkPrivilege is install.CheckPrivilege, a variable so a test, which is
// not root, follows runInstall past it.
var checkPrivilege = install.CheckPrivilege

// runInstall puts this program in place as the systemd service. What can be
// refused without touching anything is asked before the lock and the
// download, so an update refused over it leaves the service running and says
// why on the Update tab.
func (a installation) runInstall(out io.Writer) error {
	plan := a.plan()

	err := checkPrivilege()
	if err == nil {
		err = install.CheckPlan(plan)
	}

	if err == nil {
		err = install.CheckExecutableDir(plan)
	}

	if err != nil {
		if a.fromUpdate {
			leaveInstallProblem(plan.ConfigDir, err, out)
		}

		return err
	}

	return installRelease(plan, installSteps{fetch: install.Fetch, put: install.Install}, a.fromUpdate, out)
}

// installSteps are the download and the install, handed in so a test follows
// installRelease without the network or systemd.
type installSteps struct {
	fetch func(ctx context.Context, dir string, running string) (*install.Fetched, error)
	put   func(plan install.Plan, executable string, source string, out io.Writer) (install.Outcome, error)
}

// installRelease takes the lock, fetches the release and installs it. An
// update that fails leaves why where the service reads it, before the lock
// is let go: the lock going is how the service learns the install is over.
func installRelease(plan install.Plan, steps installSteps, fromUpdate bool, out io.Writer) (err error) {
	unlock, err := install.LockInstall(plan.ConfigDir)
	if err != nil {
		if fromUpdate {
			leaveInstallProblem(plan.ConfigDir, err, out)
		}

		return err
	}

	// A reason an earlier update left would read as this install's.
	removeErr := os.Remove(installProblemPath(plan.ConfigDir))
	if removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
		fmt.Fprintf(out, "failed to remove %s, the reason an earlier update left for the Update tab: %v\n",
			installProblemPath(plan.ConfigDir), removeErr)
	}

	installed := false

	defer func() {
		if fromUpdate && err != nil {
			leaveInstallProblem(plan.ConfigDir, err, out)
		}

		unlock(installed)
	}()

	dir, err := os.MkdirTemp("", "net-finder-install-")
	if err != nil {
		return fmt.Errorf("failed to make a directory to download the release into: %w", err)
	}

	defer func() {
		_ = os.RemoveAll(dir)
	}()

	fetched, err := steps.fetch(context.Background(), dir, version)
	if err != nil {
		return err
	}

	defer fetched.Close()

	// Before put, which stops the service.
	if fromUpdate && fetched.Source == install.SourceRunning {
		return fmt.Errorf("the update was not installed and nothing was stopped or replaced: "+
			"the release was not used (%s), and an update installs a release or nothing", fetched.Why)
	}

	_, err = steps.put(plan, fetched.Path, installSource(fetched), out)
	installed = err == nil

	return err
}

// leaveInstallProblem writes why an install the service started failed, for
// the Update tab. A reason that cannot be written is said in the report.
func leaveInstallProblem(configDir string, problem error, out io.Writer) {
	path := installProblemPath(configDir)

	err := os.WriteFile(path, []byte(problem.Error()), installReportMode)
	if err != nil {
		fmt.Fprintf(out, "failed to leave the reason the install failed for the Update tab in %s: %v\n", path, err)
	}
}

// installSource is the line the report says the executable came from.
func installSource(fetched *install.Fetched) string {
	if fetched.Source == install.SourceRunning {
		text := "this running process, " + fetched.Path

		if fetched.Why != "" {
			text += " (the release was not used: " + fetched.Why + ")"
		}

		return text
	}

	if !fetched.Verified {
		return "the " + fetched.Tag + " release, checksum verified, signature not checked (a development build)"
	}

	return "the " + fetched.Tag + " release, signature and checksum verified"
}

// printShownFlags is flag.PrintDefaults without fromUpdateFlag.
func printShownFlags(out io.Writer) {
	shown := flag.NewFlagSet(flag.CommandLine.Name(), flag.ContinueOnError)
	shown.SetOutput(out)

	flag.VisitAll(func(f *flag.Flag) {
		if f.Name == fromUpdateFlag {
			return
		}

		shown.Var(f.Value, f.Name, f.Usage)
		shown.Lookup(f.Name).DefValue = f.DefValue
	})

	shown.PrintDefaults()
}
