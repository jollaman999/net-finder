package install

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestExecStartArgv(t *testing.T) {
	value := "{ path=/usr/local/bin/net-finder ; argv[]=/usr/local/bin/net-finder -i=eth0 -s=192.0.2.0/24 ; ignore_errors=no ; start_time=[n/a] }"

	got, err := execStartArgv(value)
	if err != nil || !reflect.DeepEqual(got, []string{"/usr/local/bin/net-finder", "-i=eth0", "-s=192.0.2.0/24"}) {
		t.Fatalf("%q %v", got, err)
	}

	got, err = execStartArgv("{ path=/a ; argv[]=/a ; x }\n{ path=/b ; argv[]=/b -x ; y }")
	if err != nil || !reflect.DeepEqual(got, []string{"/a"}) {
		t.Fatalf("two lines: %q %v", got, err)
	}

	for _, bad := range []string{"", "{ path=/a ; ignore_errors=no }", "{ argv[]= ; x }"} {
		if _, err := execStartArgv(bad); err == nil {
			t.Errorf("execStartArgv(%q) read something", bad)
		}
	}
}

func TestEnvironmentHome(t *testing.T) {
	for value, want := range map[string]string{
		"HOME=/root":           "/root",
		"LANG=C HOME=/srv/nf":  "/srv/nf",
		"":                     "",
		"XHOME=/x HOMEDIR=/y":  "",
		"LANG=C.UTF-8 TERM=xx": "",
	} {
		if got := environmentHome(value); got != want {
			t.Errorf("environmentHome(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestUnitFile(t *testing.T) {
	plan := Defaults()
	plan.Args = []string{"-i=eth0", "-https=false"}

	unit := unitFile(plan)

	for _, line := range []string{
		"User=root",
		"Environment=HOME=/root",
		"ExecStart=/usr/local/bin/net-finder -i=eth0 -https=false",
		"Restart=always",
		"After=network-online.target",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(unit, "\n"+line+"\n") {
			t.Errorf("the unit has no line %q:\n%s", line, unit)
		}
	}

	// What the unit starts is read back as it was written.
	argv, err := execStartArgv("{ path=x ; argv[]=" + strings.TrimPrefix(lineOf(unit, "ExecStart="), "ExecStart=") + " ; x }")
	if err != nil || !reflect.DeepEqual(argv, append([]string{plan.ExecutablePath}, plan.Args...)) {
		t.Fatalf("read back %q %v", argv, err)
	}
}

func lineOf(text string, prefix string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}

	return ""
}

func TestCheckUnitPlan(t *testing.T) {
	good := Defaults()
	good.Args = []string{"-i=eth0", "-s=192.0.2.0/24,198.51.100.0/24", "-p=9090"}

	if err := checkUnitPlan(good); err != nil {
		t.Fatalf("a good plan: %v", err)
	}

	cases := map[string]Plan{
		"relative executable": {ExecutablePath: "bin/net-finder", ConfigDir: ServiceConfigDir},
		"another config":      {ExecutablePath: "/usr/local/bin/net-finder", ConfigDir: "/srv/nf"},
		"space in path":       {ExecutablePath: "/opt/net finder", ConfigDir: ServiceConfigDir},
		"space in argument":   {ExecutablePath: "/usr/local/bin/net-finder", ConfigDir: ServiceConfigDir, Args: []string{"-s=192.0.2.0/24, 198.51.100.0/24"}},
		"line break":          {ExecutablePath: "/usr/local/bin/net-finder", ConfigDir: ServiceConfigDir, Args: []string{"-i=eth0\nExecStartPre=/bin/sh"}},
		"specifier":           {ExecutablePath: "/usr/local/bin/net-finder", ConfigDir: ServiceConfigDir, Args: []string{"-i=%h"}},
		"variable":            {ExecutablePath: "/usr/local/bin/net-finder", ConfigDir: ServiceConfigDir, Args: []string{"-i=$IFACE"}},
		"semicolon":           {ExecutablePath: "/usr/local/bin/net-finder", ConfigDir: ServiceConfigDir, Args: []string{"-i=a;b"}},
		"quote":               {ExecutablePath: "/usr/local/bin/net-finder", ConfigDir: ServiceConfigDir, Args: []string{`-i="eth0"`}},
		"not UTF-8":           {ExecutablePath: "/usr/local/bin/net-\xff", ConfigDir: ServiceConfigDir},
	}

	for name, plan := range cases {
		if err := checkUnitPlan(plan); err == nil {
			t.Errorf("%s: no refusal", name)
		}
	}
}

func TestBootedWithSystemdReadsTheRuntimeDirectory(t *testing.T) {
	restore := systemdRuntimeDir
	t.Cleanup(func() { systemdRuntimeDir = restore })

	systemdRuntimeDir = t.TempDir()

	if booted, err := bootedWithSystemd(); err != nil || !booted {
		t.Fatalf("a directory: %v %v", booted, err)
	}

	systemdRuntimeDir = filepath.Join(t.TempDir(), "none")

	if booted, err := bootedWithSystemd(); err != nil || booted {
		t.Fatalf("no directory: %v %v", booted, err)
	}

	// No systemd is not "nothing registered": the install is not offered.
	if _, err := (systemd{unit: "net-finder-test.service"}).Current(); !errors.Is(err, ErrNoServiceManager) {
		t.Fatalf("Current without systemd: %v", err)
	}

	if _, err := RegisteredExecutable(); !errors.Is(err, ErrNoServiceManager) {
		t.Fatalf("RegisteredExecutable without systemd: %v", err)
	}
}

// fakeSystemctl puts a systemctl first on PATH that records its arguments and
// answers from a table, so the backend is driven without a systemd.
func fakeSystemctl(t *testing.T, answers map[string]string) string {
	t.Helper()

	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")

	script := "#!/bin/sh\necho \"$*\" >> '" + calls + "'\ncase \"$*\" in\n"
	for args, answer := range answers {
		script += "'" + args + "') printf '%s\\n' '" + answer + "' ;;\n"
	}

	script += "esac\nexit 0\n"

	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", bin)

	restore := systemdRuntimeDir
	systemdRuntimeDir = t.TempDir()

	t.Cleanup(func() { systemdRuntimeDir = restore })

	return calls
}

func TestCurrentReadsTheUnit(t *testing.T) {
	const unit = "net-finder.service"

	calls := fakeSystemctl(t, map[string]string{
		"show " + unit + " -p FragmentPath --value": "/lib/systemd/system/net-finder.service",
		"show " + unit + " -p ExecStart --value":    "{ path=/usr/local/bin/net-finder ; argv[]=/usr/local/bin/net-finder -i=eth0 ; ignore_errors=no }",
		"show " + unit + " -p Environment --value":  "HOME=/root",
	})

	got, err := systemd{unit: unit}.Current()
	if err != nil {
		t.Fatal(err)
	}

	want := Installed{ExecutablePath: "/usr/local/bin/net-finder", Args: []string{"-i=eth0"},
		ConfigDir: ServiceConfigDir, DefinitionPath: "/lib/systemd/system/net-finder.service"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	if recorded, _ := os.ReadFile(calls); strings.Contains(string(recorded), "start") {
		t.Fatalf("Current changed something: %s", recorded)
	}
}

func TestCurrentWithNothingRegistered(t *testing.T) {
	fakeSystemctl(t, map[string]string{})

	if _, err := (systemd{unit: "net-finder.service"}).Current(); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("err = %v, want ErrNotInstalled", err)
	}
}

func TestOpenFilesOfPID(t *testing.T) {
	root := t.TempDir()
	restore := procRoot
	procRoot = root

	t.Cleanup(func() { procRoot = restore })

	fd := filepath.Join(root, "42", "fd")
	if err := os.MkdirAll(fd, 0o755); err != nil {
		t.Fatal(err)
	}

	for i, target := range []string{
		"/root/.config/net-finder/net-finder.db",
		"/root/.config/net-finder/net-finder.db-wal",
		"/root/.config/net-finder/net-finder.db",
		"socket:[1234]",
		"/dev/null",
		"/root/old.log (deleted)",
	} {
		if err := os.Symlink(target, filepath.Join(fd, strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}

	got, err := openFilesOfPID(42)
	if err != nil {
		t.Fatal(err)
	}

	if want := []string{"/root/.config/net-finder/net-finder.db", "/root/.config/net-finder/net-finder.db-wal"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}

	if _, err := openFilesOfPID(43); !errors.Is(err, ErrOpenFilesUnknown) {
		t.Fatalf("a process that is not there: %v", err)
	}
}

func TestDatabaseAmong(t *testing.T) {
	got, err := databaseAmong([]string{"/a/net-finder.db", "/a/net-finder.db-shm", "/a/net-finder.db-wal", "/a/x.log"})
	if err != nil || got != "/a/net-finder.db" {
		t.Fatalf("%q %v", got, err)
	}

	for name, files := range map[string][]string{
		"no wal":  {"/a/net-finder.db"},
		"two":     {"/a/x.db", "/a/x.db-wal", "/b/y.db", "/b/y.db-wal"},
		"nothing": nil,
	} {
		if _, err := databaseAmong(files); !errors.Is(err, ErrOpenFilesUnknown) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func fakeLstat(entries map[string]dirEntry) lstatFunc {
	return func(path string) (dirEntry, error) {
		entry, ok := entries[path]
		if !ok {
			return dirEntry{}, fs.ErrNotExist
		}

		return entry, nil
	}
}

func rootDir(perm fs.FileMode) dirEntry {
	return dirEntry{mode: fs.ModeDir | perm}
}

func TestCheckExecutableDirs(t *testing.T) {
	safe := map[string]dirEntry{
		"/":               rootDir(0o755),
		"/usr":            rootDir(0o755),
		"/usr/local":      rootDir(0o755),
		"/usr/local/bin":  rootDir(0o775), // root:root 0775 on some distributions
		"/tmp":            rootDir(0o777 | fs.ModeSticky),
		"/opt":            {uid: 1000, mode: fs.ModeDir | 0o755},
		"/srv":            {mode: fs.ModeDir | 0o775, gid: 50},
		"/var":            {mode: fs.ModeSymlink, target: "/opt"},
		"/home":           rootDir(0o755),
		"/home/acl":       {mode: fs.ModeDir | 0o775, acl: []aclEntry{{tag: aclUserObj, perm: 7}, {tag: aclUser, perm: 7, id: 1000}, {tag: aclGroupObj, perm: 5}, {tag: aclMask, perm: 7}, {tag: aclOther, perm: 5}}},
		"/home/acl-mask":  {mode: fs.ModeDir | 0o755, acl: []aclEntry{{tag: aclUserObj, perm: 7}, {tag: aclUser, perm: 7, id: 1000}, {tag: aclGroupObj, perm: 5}, {tag: aclMask, perm: 5}, {tag: aclOther, perm: 5}}},
		"/home/everybody": rootDir(0o777),
	}

	cases := map[string]string{
		"/usr/local/bin/net-finder":          "",
		"/usr/local/new/dir/net-finder":      "",
		"/tmp/net-finder":                    "",
		"/opt/net-finder":                    "owned by uid 1000",
		"/srv/net-finder":                    "written to by its group, gid 50",
		"/var/net-finder":                    "owned by uid 1000",
		"/home/acl/net-finder":               "through its ACL",
		"/home/acl-mask/net-finder":          "",
		"/home/everybody/net-finder":         "every user",
		"/usr/local/../../opt/nf/net-finder": "owned by uid 1000",
	}

	for exe, want := range cases {
		err := checkExecutableDirs(exe, fakeLstat(safe))

		switch {
		case want == "" && err != nil:
			t.Errorf("%s: %v", exe, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%s: %v, want %q", exe, err, want)
		}
	}
}

func TestParseAccessACL(t *testing.T) {
	value := make([]byte, 4+8)
	binary.LittleEndian.PutUint32(value, aclXattrVersion)
	binary.LittleEndian.PutUint16(value[4:], uint16(aclUser))
	binary.LittleEndian.PutUint16(value[6:], 7)
	binary.LittleEndian.PutUint32(value[8:], 1000)

	got, err := parseAccessACL(value)
	if err != nil || !reflect.DeepEqual(got, []aclEntry{{tag: aclUser, perm: 7, id: 1000}}) {
		t.Fatalf("%v %v", got, err)
	}

	if _, err := parseAccessACL(value[:7]); err == nil {
		t.Error("a cut value was read")
	}

	binary.LittleEndian.PutUint32(value, 3)

	if _, err := parseAccessACL(value); err == nil {
		t.Error("another version was read")
	}
}
