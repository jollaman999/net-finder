package collect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/agentproto"
	"net-finder/internal/models"
	"net-finder/internal/netutil"
	"net-finder/internal/sshtarget"
)

// A Linux target gets nf-agent copied to /tmp under a random name with mode
// 0700 and run through sudo, is sent the settings and every change of the
// exclusion list, and what it reports reaches the sink.
func TestLinuxTargetRunsTheCollector(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	h.sudo = true
	r := newRig(t)
	r.setExclude([]string{"192.0.2.99", ""})
	id := r.add("lin", h, sshtarget.KindLinux, true)
	r.run()

	eventually(t, "two hosts from lin", func() bool { return len(r.sink.seen("lin")) >= 2 }, nil)
	want := []models.SSHObservation{
		{IP: "192.0.2.10", MAC: "02:00:00:00:00:0a", Iface: "eth0", Via: "neigh", OnLink: true},
		{IP: "198.51.100.20", MAC: "02:00:00:00:01:14", Iface: "eth0", Via: "arp", Name: "printer", OnLink: false},
	}
	if got := r.sink.seen("lin"); !reflect.DeepEqual(got, want) {
		t.Errorf("observations\n got %+v\nwant %+v", got, want)
	}
	st := r.waitState(id, StateCollecting)
	eventually(t, "the status to count the hosts", func() bool { st, _ = r.m.Status(id); return st.Hosts == 2 }, nil)
	if st.Kind != "linux" || st.Vendor != "Linux" || !st.Root || st.Arch != "amd64" || st.LastSeen.IsZero() || st.Since.IsZero() {
		t.Errorf("status: %+v", st)
	}

	s := h.snapshot()
	if len(s.uploads) != 1 {
		t.Fatalf("uploads: %v", s.uploads)
	}
	var path string
	for p, data := range s.uploads {
		path = p
		if string(data) != fakeAgent {
			t.Errorf("uploaded %q", data)
		}
	}
	if !regexp.MustCompile(`^/tmp/nf-agent\.[0-9a-f]{16}$`).MatchString(path) {
		t.Errorf("upload path %q", path)
	}
	clean, upload := slices.Index(s.execs, cleanupCmd), slices.IndexFunc(s.execs, func(c string) bool { return strings.HasPrefix(c, "umask 077; cat > ") })
	if clean < 0 || upload < 0 || clean > upload {
		t.Errorf("the leftover copies were not removed before the upload: %q", s.execs)
	}
	hex16 := strings.Repeat("[0-9a-f]", 16)
	if want := `find /tmp -maxdepth 1 -type f -user "$(id -u)" -name 'nf-agent.` + hex16 + `' -mmin +10 -exec rm -f {} +; ` +
		`[ -d "$HOME" ] && find "$HOME/" -maxdepth 1 -type f -user "$(id -u)" -name '.nf-agent.` + hex16 + `' -mmin +10 -exec rm -f {} +`; cleanupCmd != want {
		t.Errorf("cleanup command %q", cleanupCmd)
	}
	if want := []string{"sudo -n '" + path + "'"}; !slices.Equal(s.agentCmds, want) {
		t.Errorf("agent started with %q, want %q", s.agentCmds, want)
	}
	if slices.Contains(s.execs, homeCmd) || len(s.removed) != 0 {
		t.Errorf("a collector that runs from /tmp: asked the home %v, removed %q", slices.Contains(s.execs, homeCmd), s.removed)
	}
	if len(s.configs) != 1 {
		t.Fatalf("configs: %+v", s.configs)
	}
	c := s.configs[0]
	if c.Version != 1 || c.ARPRate != 7 || !c.Sweep || !c.NameQueries || !slices.Equal(c.Exclude, []string{"192.0.2.99"}) || c.MaxSweepPrefix != 0 {
		t.Errorf("config: %+v", c)
	}

	r.setExclude([]string{"192.0.2.99", "198.51.100.0/24"})
	eventually(t, "the changed exclusion list to reach the collector", func() bool { return len(h.snapshot().configs) == 2 }, nil)
	if c := h.snapshot().configs[1]; !slices.Equal(c.Exclude, []string{"192.0.2.99", "198.51.100.0/24"}) || c.ARPRate != 7 {
		t.Errorf("second config: %+v", c)
	}
	if f := r.sink.forgotten(); len(f) != 0 {
		t.Errorf("forgot %v", f)
	}
}

// An account that is root runs nf-agent without sudo; one without root and
// without sudo runs it as itself.
func TestCollectorWithoutSudo(t *testing.T) {
	for _, tc := range []struct {
		root     bool
		wantRoot bool
	}{{root: true, wantRoot: true}, {root: false, wantRoot: false}} {
		h := newFakeHost(t, fakeLinux)
		h.root = tc.root
		r := newRig(t)
		id := r.add("lin", h, sshtarget.KindLinux, true)
		r.run()
		st := r.waitState(id, StateCollecting)
		eventually(t, "the hello", func() bool { return len(h.snapshot().agentCmds) == 1 }, nil)
		cmd := h.snapshot().agentCmds[0]
		if strings.HasPrefix(cmd, "sudo") || !strings.HasPrefix(cmd, "'/tmp/nf-agent.") {
			t.Errorf("root %v: started with %q", tc.root, cmd)
		}
		if tc.root {
			if slices.Contains(h.snapshot().execs, "sudo -n true") {
				t.Errorf("root asked sudo")
			}
		}
		eventually(t, "two hosts", func() bool { return len(r.sink.seen("lin")) >= 2 }, nil)
		st, _ = r.m.Status(id)
		if st.Root != tc.wantRoot {
			t.Errorf("root %v: status %+v", tc.root, st)
		}
	}
}

// Where /tmp does not let programs run, nf-agent that could not be run from
// there is removed and copied to the home directory under a hidden name,
// and runs from there: through sudo, which ends with status 1 and names the
// file, and as root from a shell, which ends with status 126.
func TestNoExecTmpRunsFromHome(t *testing.T) {
	for _, tc := range []struct {
		name string
		root bool
		sudo bool
	}{{name: "sudo", sudo: true}, {name: "root", root: true}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFakeHost(t, fakeLinux)
			h.root, h.sudo, h.noexecTmp = tc.root, tc.sudo, true
			r := newRig(t)
			id := r.add("lin", h, sshtarget.KindLinux, true)
			r.run()

			eventually(t, "two hosts from lin", func() bool { return len(r.sink.seen("lin")) >= 2 }, nil)
			st := r.waitState(id, StateCollecting)
			if st.Message != "" || !st.Root {
				t.Errorf("status: %+v", st)
			}
			s := h.snapshot()
			if len(s.agentCmds) != 2 || len(s.uploads) != 2 {
				t.Fatalf("started %q, uploads %d", s.agentCmds, len(s.uploads))
			}
			prefix := ""
			if tc.sudo {
				prefix = "sudo -n "
			}
			tmp := regexp.MustCompile(`^` + prefix + `'(/tmp/nf-agent\.[0-9a-f]{16})'$`).FindStringSubmatch(s.agentCmds[0])
			home := regexp.MustCompile(`^` + prefix + `'(/home/ops/\.nf-agent\.[0-9a-f]{16})'$`).FindStringSubmatch(s.agentCmds[1])
			if tmp == nil || home == nil {
				t.Fatalf("started %q", s.agentCmds)
			}
			if string(s.uploads[home[1]]) != fakeAgent {
				t.Errorf("uploads: %v", s.uploads)
			}
			if !slices.Equal(s.removed, []string{tmp[1]}) {
				t.Errorf("removed %q, want %q", s.removed, tmp[1])
			}
			if s.conns != 1 || len(s.configs) != 1 {
				t.Errorf("connections %d, configs %d", s.conns, len(s.configs))
			}
		})
	}
}

// Where neither /tmp nor the home directory lets programs run, or the home
// directory is not known, both copies are removed and the neighbour tables
// are read with plain commands, saying why.
func TestNoExecAnywhereReadsTheNeighbourTables(t *testing.T) {
	for _, tc := range []struct {
		name    string
		home    string
		started int
		msg     string
	}{
		{name: "home noexec", home: "/home/ops", started: 2, msg: "the collector cannot run from /tmp nor from the home directory (programs may not run there): reading the neighbour tables only"},
		{name: "no home", home: "", started: 1, msg: "the collector cannot run from /tmp (programs may not run there) and the home directory is not known: reading the neighbour tables only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newFakeHost(t, fakeLinux)
			h.sudo, h.noexecTmp, h.noexecHome, h.home = true, true, true, tc.home
			r := newRig(t)
			id := r.add("lin", h, sshtarget.KindLinux, true)
			r.run()

			st := r.waitState(id, StateCollecting)
			if st.Message != tc.msg || st.Kind != "linux" {
				t.Errorf("status: %+v", st)
			}
			eventually(t, "the tables read twice", func() bool {
				return strings.Count(strings.Join(h.snapshot().execs, "\n"), "cat /proc/net/arp") >= 2
			}, nil)
			if got := r.sink.seen("lin"); len(got) == 0 || got[0].IP != "192.0.2.1" {
				t.Errorf("observations: %+v", got)
			}
			s := h.snapshot()
			if len(s.agentCmds) != tc.started || len(s.uploads) != tc.started || s.conns != 1 {
				t.Errorf("started %q, uploads %d, connections %d", s.agentCmds, len(s.uploads), s.conns)
			}
			var copies []string
			for p := range s.uploads {
				copies = append(copies, p)
			}
			slices.Sort(copies)
			removed := slices.Sorted(slices.Values(s.removed))
			if !slices.Equal(removed, copies) {
				t.Errorf("removed %q, copied %q", removed, copies)
			}
		})
	}
}

// noExec tells a collector that never ran because its file could not be run
// from one that ran and ended, or ended without saying anything for another
// reason.
func TestNoExec(t *testing.T) {
	const path = "/tmp/nf-agent.0123456789abcdef"
	for _, tc := range []struct {
		said   bool
		status int
		stderr string
		want   bool
	}{
		{false, 126, "sh: " + path + ": Permission denied\n", true},
		{false, 126, "", true},
		{false, 1, "sudo: unable to execute " + path + ": Permission denied\n", true},
		{false, 1, "sudo: " + path + "을(를) 실행할 수 없습니다: 허가 거부\n", true},
		{true, 126, "", false},
		{true, 1, "sudo: unable to execute " + path + ": Permission denied\n", false},
		{false, 1, "nf-agent runs on Linux only\n", false},
		{false, 2, "", false},
		{false, -1, "", false},
	} {
		if got := noExec(tc.said, tc.status, tc.stderr, path); got != tc.want {
			t.Errorf("noExec(%v, %d, %q) = %v, want %v", tc.said, tc.status, tc.stderr, got, tc.want)
		}
	}
}

// A target whose host key is not approved is not logged in to: the key it
// presented is stored as waiting, and once it is approved the target is
// connected to without anything else being done.
func TestHostKeyWaitsForApproval(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	r := newRig(t)
	id := r.add("lin", h, sshtarget.KindLinux, false)
	r.run()

	st := r.waitState(id, StateWaitingHostKey)
	if !strings.Contains(st.Message, "SHA256:") || !strings.Contains(st.Message, "lin") {
		t.Errorf("message %q", st.Message)
	}
	tg, err := r.st.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if tg.PendingHostKey != h.hostKey() || tg.HostKey != "" {
		t.Fatalf("pending %q, trusted %q", tg.PendingHostKey, tg.HostKey)
	}
	time.Sleep(200 * time.Millisecond)
	if s := h.snapshot(); s.logins != 0 {
		t.Errorf("%d logins before the key was approved", s.logins)
	}
	if st, _ := r.m.Status(id); st.State != StateWaitingHostKey {
		t.Errorf("state while waiting: %+v", st)
	}

	if err := r.st.ApproveHostKey(id, sshtarget.Fingerprint(tg.PendingHostKey)); err != nil {
		t.Fatal(err)
	}
	r.waitState(id, StateCollecting)
	eventually(t, "hosts after the approval", func() bool { return len(r.sink.seen("lin")) >= 2 }, nil)
}

// A host key that changed is not logged in to either, and waits as well.
func TestChangedHostKeyWaits(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	other := newFakeHost(t, fakeLinux)
	r := newRig(t)
	id := r.add("lin", h, sshtarget.KindLinux, false)
	r.approve(id, other)
	r.run()
	st := r.waitState(id, StateWaitingHostKey)
	if !strings.Contains(st.Message, "not the approved one") {
		t.Errorf("message %q", st.Message)
	}
	tg, _ := r.st.Get(id)
	if tg.PendingHostKey != h.hostKey() || tg.HostKey != other.hostKey() {
		t.Errorf("pending %q, trusted %q", tg.PendingHostKey, tg.HostKey)
	}
	if s := h.snapshot(); s.logins != 0 {
		t.Errorf("%d logins", s.logins)
	}
}

// A refused login is tried again and again, and the target collects once
// the password is put right.
func TestAuthFailureKeepsTrying(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	r := newRig(t)
	tg, err := r.st.Create(sshtarget.Input{Name: "lin", Address: "127.0.0.1", Port: h.port(), User: "ops",
		Password: wrongPassword, Kind: sshtarget.KindLinux, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	r.approve(tg.ID, h)
	r.run()

	st := r.waitState(tg.ID, StateAuthFailed)
	if st.Message != "the server did not accept the credentials" {
		t.Errorf("message %q", st.Message)
	}
	since := st.Since
	// The state stays put through the retries, as watched at every step.
	deadline := time.Now().Add(10 * time.Second)
	for h.snapshot().logins < 3 && time.Now().Before(deadline) {
		if st, _ := r.m.Status(tg.ID); st.State != StateAuthFailed || !st.Since.Equal(since) {
			t.Fatalf("state between tries: %+v", st)
		}
		time.Sleep(time.Millisecond)
	}
	if h.snapshot().logins < 3 {
		t.Fatalf("only %d tries", h.snapshot().logins)
	}

	if _, err := r.st.Update(tg.ID, sshtarget.Input{Name: "lin", Address: "127.0.0.1", Port: h.port(), User: "ops",
		Password: testPassword, Kind: sshtarget.KindLinux, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	r.m.Reload()
	r.waitState(tg.ID, StateCollecting)
}

// A network device is read over its shell, again every interval, and what
// its tables hold reaches the sink as seen by the device.
func TestNetworkDevice(t *testing.T) {
	h := newFakeHost(t, fakeCisco)
	r := newRig(t)
	id := r.add("sw", h, sshtarget.KindNetdev, true)
	r.run()

	st := r.waitState(id, StateCollecting)
	if st.Kind != "netdev" || st.Vendor != "Cisco IOS" || st.Root || st.Arch != "" || !strings.Contains(st.Message, "Version 17.06.04") {
		t.Errorf("status: %+v", st)
	}
	eventually(t, "the device read twice", func() bool {
		n := 0
		for _, c := range h.snapshot().shellCmds {
			if c == "show ip arp" {
				n++
			}
		}
		return n >= 2
	}, nil)
	want := []models.SSHObservation{
		{IP: "192.0.2.1", MAC: "02:00:00:00:00:01", Iface: "Vlan10", Via: "device"},
		{IP: "198.51.100.7", MAC: "02:00:00:00:01:07", Iface: "GigabitEthernet1/0/24", Via: "device"},
		{IP: "2001:db8::a", MAC: "02:00:00:00:00:0a", Iface: "Vl10", Via: "device"},
	}
	r.sink.mu.Lock()
	got := slices.Clone(r.sink.obs["sw"])
	r.sink.mu.Unlock()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("observations\n got %+v\nwant %+v", got, want)
	}
	st, _ = r.m.Status(id)
	if st.Hosts != 3 || st.LastSeen.IsZero() {
		t.Errorf("status: %+v", st)
	}
	if s := h.snapshot(); len(s.execs) != 0 {
		t.Errorf("a netdev target got exec commands: %q", s.execs)
	}
}

// Auto tells a Linux machine from a device. The device ends the connection
// after the exec channel, and the shell is opened on a new one.
func TestAutoKind(t *testing.T) {
	lin := newFakeHost(t, fakeLinux)
	sw := newFakeHost(t, fakeCisco)
	r := newRig(t)
	linID := r.add("lin", lin, sshtarget.KindAuto, true)
	swID := r.add("sw", sw, sshtarget.KindAuto, true)
	quiet := newFakeHost(t, fakeCisco)
	quiet.refuseExec = true
	quietID := r.add("quiet", quiet, sshtarget.KindAuto, true)
	r.run()

	if st := r.waitState(linID, StateCollecting); st.Kind != "linux" {
		t.Errorf("lin: %+v", st)
	}
	if st := r.waitState(swID, StateCollecting); st.Kind != "netdev" || st.Vendor != "Cisco IOS" {
		t.Errorf("sw: %+v", st)
	}
	if s := lin.snapshot(); s.execs[0] != "uname -sm" || slices.Contains(s.execs, "uname -m") {
		t.Errorf("lin execs: %q", s.execs)
	}
	if s := sw.snapshot(); s.conns != 2 {
		t.Errorf("sw connections: %d, want 2", s.conns)
	}
	if st := r.waitState(quietID, StateCollecting); st.Kind != "netdev" || st.Vendor != "Cisco IOS" {
		t.Errorf("a device refusing exec: %+v", st)
	}
}

// A Linux machine that drops the connection while asked `uname -sm` is not
// taken for a device (its bash shell would make it an unsupported one): the
// attempt fails and the next one collects from it as Linux.
func TestAutoKindAfterADroppedConnection(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	h.dropUname, h.linuxShell = 1, true
	r := newRig(t)
	id := r.add("lin", h, sshtarget.KindAuto, true)
	r.run()

	seen := map[string]bool{}
	var st Status
	eventually(t, "collecting", func() bool {
		st, _ = r.m.Status(id)
		seen[st.State] = true
		return st.State == StateCollecting
	}, func() string { return st.State + ": " + st.Message })
	if seen[StateUnsupported] || st.Kind != "linux" {
		t.Errorf("states seen %v, status %+v", seen, st)
	}
	if s := h.snapshot(); s.shells != 0 || s.conns != 2 {
		t.Errorf("shells %d, connections %d (want 0, 2)", s.shells, s.conns)
	}
	eventually(t, "hosts", func() bool { return len(r.sink.seen("lin")) >= 2 }, nil)
}

// The connection test says so when the connection drops while the kind is
// found out, and does not name a kind.
func TestConnectionTestDroppedConnection(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	h.dropUname, h.linuxShell = 1, true
	r := newRig(t)
	id := r.add("lin", h, sshtarget.KindAuto, true)
	res, err := r.m.Test(context.Background(), id)
	if err != nil || res.State != StateError || res.Kind != "" || res.Message != errDetectLost.Error() {
		t.Errorf("first test: %+v %v", res, err)
	}
	res, _ = r.m.Test(context.Background(), id)
	if res.State != TestOK || res.Kind != "linux" {
		t.Errorf("second test: %+v", res)
	}
	if s := h.snapshot(); s.shells != 0 {
		t.Errorf("%d shells opened", s.shells)
	}
}

// A device of an unknown kind is shown as unsupported with its banner.
func TestUnsupportedDevice(t *testing.T) {
	h := newFakeHost(t, fakeUnknown)
	r := newRig(t)
	id := r.add("box", h, sshtarget.KindNetdev, true)
	r.run()
	st := r.waitState(id, StateUnsupported)
	if st.Message != "unsupported device: Welcome to ExampleOS 1.0" || st.Kind != "netdev" {
		t.Errorf("status: %+v", st)
	}
	time.Sleep(200 * time.Millisecond)
	if s := h.snapshot(); s.conns != 1 {
		t.Errorf("connections: %d, want 1 (the next try is much later)", s.conns)
	}
}

// A Linux machine nf-agent is not built for has its neighbour tables read
// with plain commands.
func TestNoCollectorForTheArchitecture(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	h.machine = "riscv64"
	r := newRig(t)
	id := r.add("rv", h, sshtarget.KindLinux, true)
	r.run()

	st := r.waitState(id, StateCollecting)
	if !strings.Contains(st.Message, "no collector for this architecture (riscv64)") || st.Arch != "riscv64" || st.Root {
		t.Errorf("status: %+v", st)
	}
	eventually(t, "the tables read", func() bool { return len(r.sink.seen("rv")) > 0 }, nil)
	r.sink.mu.Lock()
	got := slices.Clone(r.sink.obs["rv"])
	r.sink.mu.Unlock()
	want := []models.SSHObservation{
		{IP: "192.0.2.1", MAC: "02:00:00:00:00:01", Iface: "eth0", Via: "neigh", OnLink: true},
		{IP: "198.51.100.7", MAC: "02:00:00:00:01:07", Iface: "eth1", Via: "neigh", OnLink: true},
		{IP: "2001:db8::1", MAC: "02:00:00:00:00:01", Iface: "eth0", Via: "neigh", OnLink: true},
		{IP: "fe80::ff:fe00:1", MAC: "02:00:00:00:00:01", Iface: "eth0", Via: "neigh", OnLink: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("observations\n got %+v\nwant %+v", got, want)
	}
	if s := h.snapshot(); len(s.uploads) != 0 || len(s.agentCmds) != 0 {
		t.Errorf("uploads %v, agent %q", s.uploads, s.agentCmds)
	}
}

func setExcludeRules(t *testing.T, lines ...string) {
	t.Helper()
	rules, err := netutil.ParseExcludeRules(lines)
	if err != nil {
		t.Fatal(err)
	}
	netutil.SetExcludeRules(rules)
	t.Cleanup(func() { netutil.SetExcludeRules(nil) })
}

// A target on the exclusion list is not connected to, and one that comes
// onto it is disconnected.
func TestExcludedTarget(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	r := newRig(t)
	setExcludeRules(t, "127.0.0.1")
	id := r.add("lin", h, sshtarget.KindLinux, true)
	r.run()

	st := r.waitState(id, StateExcluded)
	if st.Message != "127.0.0.1 is on the scan exclusion list; not connected to" {
		t.Errorf("message %q", st.Message)
	}
	time.Sleep(150 * time.Millisecond)
	if s := h.snapshot(); s.conns != 0 {
		t.Fatalf("%d connections to an excluded target", s.conns)
	}

	netutil.SetExcludeRules(nil)
	r.waitState(id, StateCollecting)

	setExcludeRules(t, "127.0.0.0/8")
	r.setExclude([]string{"127.0.0.0/8"})
	r.waitState(id, StateExcluded)
	eventually(t, "the connection to end", func() bool { return h.snapshot().live == 0 }, nil)
}

// A jump host on the exclusion list keeps the target behind it from being
// connected to.
func TestExcludedJumpHost(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	r := newRig(t)
	setExcludeRules(t, "127.0.0.1")
	jump, err := r.st.Create(sshtarget.Input{Name: "jump", Address: "127.0.0.1", Port: h.port(), User: "ops", Password: testPassword, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	jumps := []uint{jump.ID}
	inner, err := r.st.Create(sshtarget.Input{Name: "inner", Address: "localhost", Port: h.port(), User: "ops", Password: testPassword,
		Kind: sshtarget.KindLinux, Enabled: true, Jumps: &jumps})
	if err != nil {
		t.Fatal(err)
	}
	r.run()
	st := r.waitState(inner.ID, StateExcluded)
	if st.Message != "jump host jump (127.0.0.1) is on the scan exclusion list; not connected to" {
		t.Errorf("message %q", st.Message)
	}
}

// The targets are connected to only while the scanner is active.
func TestFollowsTheScan(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	r := newRig(t)
	r.active.Store(false)
	id := r.add("lin", h, sshtarget.KindLinux, true)
	off, err := r.st.Create(sshtarget.Input{Name: "off", Address: "127.0.0.1", Port: h.port(), User: "ops", Password: testPassword, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	r.run()
	offReason := func() {
		t.Helper()
		if st, _ := r.m.Status(off.ID); st.State != StateStopped || st.Message != "the target is turned off" {
			t.Errorf("turned off target: %+v", st)
		}
	}

	st := r.waitState(id, StateStopped)
	if st.Message != "the scan is stopped" {
		t.Errorf("message %q", st.Message)
	}
	offReason()
	time.Sleep(100 * time.Millisecond)
	if s := h.snapshot(); s.conns != 0 {
		t.Fatalf("%d connections while the scan is stopped", s.conns)
	}
	r.active.Store(true)
	r.waitState(id, StateCollecting)
	offReason()
	r.active.Store(false)
	r.waitState(id, StateStopped)
	offReason()
	eventually(t, "the connection to end", func() bool { return h.snapshot().live == 0 }, nil)
	if f := r.sink.forgotten(); len(f) != 0 {
		t.Errorf("stopping the scan forgot %v", f)
	}
	r.active.Store(true)
	r.waitState(id, StateCollecting)
	if s := h.snapshot(); s.conns != 2 {
		t.Errorf("connections: %d, want 2", s.conns)
	}
}

// Reload stops and forgets the targets deleted or turned off, starts the
// ones added, and starts over the ones that changed; an import gives every
// target a new id.
func TestReload(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	r := newRig(t)
	a := r.add("a", h, sshtarget.KindLinux, true)
	b := r.add("b", h, sshtarget.KindLinux, true)
	r.run()
	r.waitState(a, StateCollecting)
	r.waitState(b, StateCollecting)
	eventually(t, "hosts from b", func() bool { return len(r.sink.seen("b")) >= 2 }, nil)

	if err := r.st.Delete(b); err != nil {
		t.Fatal(err)
	}
	r.m.Reload()
	if _, ok := r.m.Status(b); ok {
		t.Errorf("a deleted target has a status")
	}
	if f := r.sink.forgotten(); !slices.Equal(f, []string{"b"}) {
		t.Errorf("forgot %v", f)
	}
	time.Sleep(100 * time.Millisecond)
	if len(r.sink.seen("b")) != 0 {
		t.Errorf("hosts of the deleted target came back: %v", r.sink.seen("b"))
	}

	in := sshtarget.Input{Name: "a", Address: "127.0.0.1", Port: h.port(), User: "ops", Kind: sshtarget.KindLinux, Enabled: false}
	if _, err := r.st.Update(a, in); err != nil {
		t.Fatal(err)
	}
	r.m.Reload()
	if st, _ := r.m.Status(a); st.State != StateStopped || st.Message != "the target is turned off" {
		t.Errorf("turned off: %+v", st)
	}
	if f := r.sink.forgotten(); !slices.Equal(f, []string{"b", "a"}) {
		t.Errorf("forgot %v", f)
	}

	in.Enabled, in.Name = true, "a2"
	if _, err := r.st.Update(a, in); err != nil {
		t.Fatal(err)
	}
	r.m.Reload()
	r.waitState(a, StateCollecting)
	eventually(t, "hosts under the new name", func() bool { return len(r.sink.seen("a2")) >= 2 }, nil)

	// Renaming a target that collects forgets the old name.
	in.Name = "a3"
	if _, err := r.st.Update(a, in); err != nil {
		t.Fatal(err)
	}
	r.m.Reload()
	if f := r.sink.forgotten(); !slices.Equal(f, []string{"b", "a", "a2"}) {
		t.Errorf("forgot %v", f)
	}
	r.waitState(a, StateCollecting)

	// Reload without a change leaves the connection alone.
	conns := h.snapshot().conns
	r.m.Reload()
	time.Sleep(100 * time.Millisecond)
	if s := h.snapshot(); s.conns != conns {
		t.Errorf("an unchanged target was connected to again: %d -> %d", conns, s.conns)
	}

	exported, err := r.st.Export()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.st.Import(exported); err != nil {
		t.Fatal(err)
	}
	r.m.Reload()
	list, _ := r.st.List()
	if len(list) != 1 || list[0].ID == a {
		t.Fatalf("after the import: %+v", list)
	}
	if _, ok := r.m.Status(a); ok {
		t.Errorf("the old id has a status")
	}
	r.waitState(list[0].ID, StateCollecting)
}

// Two Reloads that overlap, one that read the targets before a target was
// turned off and one that read them after, leave the target off: the older
// one must not put back what it read once the newer one is done.
func TestOverlappingReloadsKeepTheStoredState(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	r := newRig(t)
	id := r.add("a", h, sshtarget.KindLinux, true)
	r.run()
	r.waitState(id, StateCollecting)

	var reads atomic.Int32
	release := make(chan struct{})
	secondRead := make(chan struct{}, 1)
	r.m.afterRead = func() {
		if reads.Add(1) == 1 {
			<-release
			return
		}
		select {
		case secondRead <- struct{}{}:
		default:
		}
	}

	older := make(chan struct{})
	go func() {
		defer close(older)
		r.m.Reload()
	}()
	eventually(t, "the first Reload to read the targets", func() bool { return reads.Load() == 1 }, nil)

	in := sshtarget.Input{Name: "a", Address: "127.0.0.1", Port: h.port(), User: "ops",
		Password: testPassword, Kind: sshtarget.KindLinux, Enabled: false}
	if _, err := r.st.Update(id, in); err != nil {
		t.Fatal(err)
	}
	newer := make(chan struct{})
	go func() {
		defer close(newer)
		r.m.Reload()
	}()
	// Let the second Reload finish first when nothing makes it wait for
	// the first one.
	select {
	case <-secondRead:
		<-newer
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	<-older
	<-newer

	stored, err := r.st.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Enabled {
		t.Fatalf("the store has the target on")
	}
	r.m.mu.Lock()
	e := r.m.entries[id]
	enabled, running := e.enabled, e.w != nil
	r.m.mu.Unlock()
	if enabled || running {
		t.Errorf("stored off, the Manager has enabled=%v and a goroutine running=%v", enabled, running)
	}
	if st, _ := r.m.Status(id); st.State != StateStopped || st.Message != "the target is turned off" {
		t.Errorf("status: %+v", st)
	}
}

// Test finds out what a target is without running anything on it.
func TestConnectionTest(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()

	lin := newFakeHost(t, fakeLinux)
	lin.sudo = true
	id := r.add("lin", lin, sshtarget.KindAuto, true)
	res, err := r.m.Test(ctx, id)
	want := TestResult{State: TestOK, Kind: "linux", OS: "Linux 6.1.0-test", Vendor: "Linux", Sudo: true, Arch: "x86_64", Collector: true}
	if err != nil || res != want {
		t.Errorf("linux:\n got %+v %v\nwant %+v", res, err, want)
	}
	if s := lin.snapshot(); len(s.uploads) != 0 || len(s.agentCmds) != 0 {
		t.Errorf("the test ran the collector")
	}

	rv := newFakeHost(t, fakeLinux)
	rv.machine, rv.root = "riscv64", true
	rvID := r.add("rv", rv, sshtarget.KindLinux, true)
	res, _ = r.m.Test(ctx, rvID)
	if res.State != TestOK || !res.Root || res.Sudo || res.Collector || res.Arch != "riscv64" {
		t.Errorf("riscv64: %+v", res)
	}

	sw := newFakeHost(t, fakeCisco)
	swID := r.add("sw", sw, sshtarget.KindAuto, true)
	res, _ = r.m.Test(ctx, swID)
	if res.State != TestOK || res.Kind != "netdev" || res.Vendor != "Cisco IOS" || !strings.Contains(res.Version, "Version 17.06.04") {
		t.Errorf("device: %+v", res)
	}

	box := newFakeHost(t, fakeUnknown)
	boxID := r.add("box", box, sshtarget.KindNetdev, true)
	res, _ = r.m.Test(ctx, boxID)
	if res.State != StateUnsupported || res.Message != "unsupported device: Welcome to ExampleOS 1.0" {
		t.Errorf("unknown device: %+v", res)
	}

	nk := newFakeHost(t, fakeLinux)
	nkID := r.add("nk", nk, sshtarget.KindLinux, false)
	res, _ = r.m.Test(ctx, nkID)
	fp := ""
	if tg, _ := r.st.Get(nkID); tg.PendingHostKey == nk.hostKey() {
		fp = sshtarget.Fingerprint(tg.PendingHostKey)
	}
	if res.State != StateWaitingHostKey || fp == "" || res.Fingerprint != fp || res.Hop != "nk" {
		t.Errorf("no key: %+v (pending fingerprint %q)", res, fp)
	}

	bad, err := r.st.Create(sshtarget.Input{Name: "bad", Address: "127.0.0.1", Port: lin.port(), User: "ops", Password: wrongPassword, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	r.approve(bad.ID, lin)
	res, _ = r.m.Test(ctx, bad.ID)
	if res.State != StateAuthFailed || res.Message != "the server did not accept the credentials" {
		t.Errorf("wrong password: %+v", res)
	}
	if strings.Contains(res.Message, wrongPassword) {
		t.Errorf("the result holds the password")
	}

	setExcludeRules(t, "127.0.0.1")
	res, _ = r.m.Test(ctx, id)
	if res.State != StateExcluded {
		t.Errorf("excluded: %+v", res)
	}

	if _, err := r.m.Test(ctx, 999); !errors.Is(err, sshtarget.ErrNotFound) {
		t.Errorf("missing target: %v", err)
	}
}

func TestParseNeighbourTables(t *testing.T) {
	got := parseProcARP(fakeProcARP)
	want := []models.SSHObservation{
		{IP: "192.0.2.1", MAC: "02:00:00:00:00:01", Iface: "eth0", Via: "neigh", OnLink: true},
		{IP: "198.51.100.7", MAC: "02:00:00:00:01:07", Iface: "eth1", Via: "neigh", OnLink: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("/proc/net/arp\n got %+v\nwant %+v", got, want)
	}
	got = parseIPNeigh(fakeIPNeigh + "2001:db8::5 dev eth0 lladdr 01:00:5e:00:00:01 NOARP\n2001:db8::6 dev eth0 INCOMPLETE\n::1 dev lo lladdr 02:00:00:00:00:09 PERMANENT\n")
	want = []models.SSHObservation{
		{IP: "2001:db8::1", MAC: "02:00:00:00:00:01", Iface: "eth0", Via: "neigh", OnLink: true},
		{IP: "fe80::ff:fe00:1", MAC: "02:00:00:00:00:01", Iface: "eth0", Via: "neigh", OnLink: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ip -6 neigh\n got %+v\nwant %+v", got, want)
	}
}

func TestBackoff(t *testing.T) {
	b := &backoff{min: 5 * time.Second, max: 5 * time.Minute}
	var got []time.Duration
	for range 9 {
		got = append(got, b.next())
	}
	want := []time.Duration{5e9, 10e9, 20e9, 40e9, 80e9, 160e9, 300e9, 300e9, 300e9}
	if !slices.Equal(got, want) {
		t.Errorf("waits %v", got)
	}
	b.reset()
	if d := b.next(); d != 5*time.Second {
		t.Errorf("after reset: %v", d)
	}
}

func TestClip(t *testing.T) {
	if got := clip("  first line\x1b[0m\r\nsecond", 80); got != "first line[0m" {
		t.Errorf("clip: %q", got)
	}
	if got := clip(strings.Repeat("x", 10), 4); got != "xxxx..." {
		t.Errorf("clip long: %q", got)
	}
}

// The exclusion list is stored before its rules are put in effect. A poll
// between the two sees the new list with the old rules; the target is still
// checked on the next polls and stops once the rules catch up.
func TestExcludeRulesAppliedAfterTheList(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	r := newRig(t)
	id := r.add("lin", h, sshtarget.KindLinux, true)
	r.run()
	r.waitState(id, StateCollecting)

	r.setExclude([]string{"127.0.0.1"})
	eventually(t, "the new list to reach the collector", func() bool { return len(h.snapshot().configs) == 2 }, nil)
	time.Sleep(100 * time.Millisecond)
	if st, _ := r.m.Status(id); st.State != StateCollecting {
		t.Fatalf("stopped before the rules were in effect: %+v", st)
	}
	setExcludeRules(t, "127.0.0.1")
	r.waitState(id, StateExcluded)
	eventually(t, "the connection to end", func() bool { return h.snapshot().live == 0 }, nil)
	if n := len(h.snapshot().configs); n != 2 {
		t.Errorf("%d configs sent, want 2", n)
	}
}

// A target given by host name is checked by the addresses the name resolves
// to, and one whose name does not resolve is not connected to.
func TestExcludedHostName(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	r := newRig(t)
	setExcludeRules(t, "127.0.0.0/8")
	tg, err := r.st.Create(sshtarget.Input{Name: "named", Address: "localhost", Port: h.port(), User: "ops", Password: testPassword,
		Kind: sshtarget.KindLinux, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	r.approve(tg.ID, h)
	r.run()
	st := r.waitState(tg.ID, StateExcluded)
	if !strings.HasPrefix(st.Message, "localhost (") || !strings.HasSuffix(st.Message, ") is on the scan exclusion list; not connected to") {
		t.Errorf("message %q", st.Message)
	}
	time.Sleep(100 * time.Millisecond)
	if s := h.snapshot(); s.conns != 0 {
		t.Errorf("%d connections", s.conns)
	}
	if res, _ := r.m.Test(context.Background(), tg.ID); res.State != StateExcluded {
		t.Errorf("test: %+v", res)
	}
}

func TestUnresolvedHostName(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	r := newRig(t)
	asked := make(chan string, 100)
	lookupHost = func(_ context.Context, host string) ([]string, error) {
		asked <- host
		return nil, errors.New("no such host")
	}
	t.Cleanup(func() { lookupHost = net.DefaultResolver.LookupHost })
	tg, err := r.st.Create(sshtarget.Input{Name: "named", Address: "nf-test.invalid", Port: h.port(), User: "ops", Password: testPassword,
		Kind: sshtarget.KindLinux, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	r.run()
	st := r.waitState(tg.ID, StateError)
	if st.Message != "could not find the address of nf-test.invalid, so the exclusion list cannot be checked; not connected to" {
		t.Errorf("message %q", st.Message)
	}
	eventually(t, "a second lookup", func() bool { return len(asked) >= 2 }, nil)
	if s := h.snapshot(); s.conns != 0 {
		t.Errorf("%d connections", s.conns)
	}
}

// A jump host whose key is not approved keeps the target behind it waiting,
// and the key is stored on the jump host's own target. Once it is approved,
// the target is reached through it.
func TestJumpHostKeyWaits(t *testing.T) {
	jump := newFakeHost(t, fakeLinux)
	inner := newFakeHost(t, fakeLinux)
	r := newRig(t)
	j, err := r.st.Create(sshtarget.Input{Name: "jump", Address: "127.0.0.1", Port: jump.port(), User: "ops", Password: testPassword, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	jumps := []uint{j.ID}
	in, err := r.st.Create(sshtarget.Input{Name: "inner", Address: "127.0.0.1", Port: inner.port(), User: "ops", Password: testPassword,
		Kind: sshtarget.KindLinux, Enabled: true, Jumps: &jumps})
	if err != nil {
		t.Fatal(err)
	}
	r.approve(in.ID, inner)
	r.run()

	st := r.waitState(in.ID, StateWaitingHostKey)
	if !strings.Contains(st.Message, " of jump waits for approval") {
		t.Errorf("message %q", st.Message)
	}
	jt, _ := r.st.Get(j.ID)
	it, _ := r.st.Get(in.ID)
	if jt.PendingHostKey != jump.hostKey() || it.PendingHostKey != "" {
		t.Fatalf("pending on the jump host %q, on the target %q", jt.PendingHostKey, it.PendingHostKey)
	}
	if s := inner.snapshot(); s.conns != 0 {
		t.Errorf("the target was reached before the jump host was approved")
	}

	if err := r.st.ApproveHostKey(j.ID, sshtarget.Fingerprint(jt.PendingHostKey)); err != nil {
		t.Fatal(err)
	}
	r.m.Reload()
	r.waitState(in.ID, StateCollecting)
	if s := jump.snapshot(); !slices.Contains(s.directs, inner.addr) {
		t.Errorf("the jump host forwarded to %q, want %q", s.directs, inner.addr)
	}
}

func TestCountRecent(t *testing.T) {
	recent := map[string]time.Time{}
	t0 := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	obs := func(ips ...string) []models.SSHObservation {
		var out []models.SSHObservation
		for _, ip := range ips {
			out = append(out, models.SSHObservation{IP: ip})
		}
		return out
	}
	window := 30 * time.Minute
	if n := countRecent(recent, obs("192.0.2.1", "192.0.2.2"), t0, window); n != 2 {
		t.Errorf("first: %d", n)
	}
	if n := countRecent(recent, obs("192.0.2.2", "192.0.2.3"), t0.Add(20*time.Minute), window); n != 3 {
		t.Errorf("second: %d", n)
	}
	if n := countRecent(recent, nil, t0.Add(30*time.Minute), window); n != 3 {
		t.Errorf("at the edge of the window: %d", n)
	}
	if n := countRecent(recent, nil, t0.Add(31*time.Minute), window); n != 2 {
		t.Errorf("after 192.0.2.1 aged out: %d", n)
	}
	if n := countRecent(recent, nil, t0.Add(51*time.Minute), window); n != 0 {
		t.Errorf("after all aged out: %d", n)
	}
}

// jumpRig stores a jump host target (off, so it only serves as a jump) and
// a target behind it at address, port of inner.
func jumpRig(t *testing.T, r *rig, jump, inner *fakeHost, address string) uint {
	t.Helper()
	j, err := r.st.Create(sshtarget.Input{Name: "jump", Address: "127.0.0.1", Port: jump.port(), User: "ops", Password: testPassword, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	r.approve(j.ID, jump)
	jumps := []uint{j.ID}
	in, err := r.st.Create(sshtarget.Input{Name: "inner", Address: address, Port: inner.port(), User: "ops", Password: testPassword,
		Kind: sshtarget.KindLinux, Enabled: true, Jumps: &jumps})
	if err != nil {
		t.Fatal(err)
	}
	r.approve(in.ID, inner)
	return in.ID
}

// fakeLookup makes the names in table resolve here, and every other name
// fail; asked records what was looked up.
func fakeLookup(t *testing.T, table map[string][]string) *[]string {
	var mu sync.Mutex
	asked := &[]string{}
	lookupHost = func(_ context.Context, host string) ([]string, error) {
		mu.Lock()
		*asked = append(*asked, host)
		mu.Unlock()
		if a, ok := table[host]; ok {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
	t.Cleanup(func() { lookupHost = net.DefaultResolver.LookupHost })
	return asked
}

// The name of a target behind a jump host is looked up on the jump host,
// which is where the connection to it is made, and not here.
func TestJumpResolvesTheNameBehindIt(t *testing.T) {
	const name = "inner.nf-test.invalid"
	asked := fakeLookup(t, nil)
	jump, inner := newFakeHost(t, fakeLinux), newFakeHost(t, fakeLinux)
	jump.getent = map[string][]string{name: {"127.0.0.1"}}
	r := newRig(t)
	id := jumpRig(t, r, jump, inner, name)
	r.run()

	r.waitState(id, StateCollecting)
	s := jump.snapshot()
	if !slices.Contains(s.execs, "getent ahosts '"+name+"'") {
		t.Errorf("the jump host was not asked: %q", s.execs)
	}
	if !slices.Contains(s.directs, net.JoinHostPort(name, strconv.Itoa(inner.port()))) {
		t.Errorf("forwarded to %q", s.directs)
	}
	if len(*asked) != 0 {
		t.Errorf("looked up here: %q", *asked)
	}
	if res, _ := r.m.Test(context.Background(), id); res.State != TestOK {
		t.Errorf("test: %+v", res)
	}
}

// An address the jump host finds for the name that is on the exclusion list
// keeps the target from being connected to.
func TestJumpResolvedAddressExcluded(t *testing.T) {
	const name = "inner.nf-test.invalid"
	fakeLookup(t, nil)
	jump, inner := newFakeHost(t, fakeLinux), newFakeHost(t, fakeLinux)
	jump.getent = map[string][]string{name: {"2001:db8::30", "198.51.100.30"}}
	setExcludeRules(t, "198.51.100.30")
	r := newRig(t)
	id := jumpRig(t, r, jump, inner, name)
	r.run()

	st := r.waitState(id, StateExcluded)
	if st.Message != name+" (198.51.100.30) is on the scan exclusion list; not connected to" {
		t.Errorf("message %q", st.Message)
	}
	time.Sleep(100 * time.Millisecond)
	if s := jump.snapshot(); len(s.directs) != 0 {
		t.Errorf("the jump host was asked to connect to %q", s.directs)
	}
	if res, _ := r.m.Test(context.Background(), id); res.State != StateExcluded {
		t.Errorf("test: %+v", res)
	}
}

// A jump host without getent has the name looked up here instead, and a name
// found nowhere is not connected to.
func TestJumpWithoutGetent(t *testing.T) {
	const name = "inner.nf-test.invalid"
	table := map[string][]string{name: {"127.0.0.1"}}
	asked := fakeLookup(t, table)
	jump, inner := newFakeHost(t, fakeLinux), newFakeHost(t, fakeLinux)
	jump.getent, jump.noGetent = map[string][]string{name: {"127.0.0.1"}}, true
	r := newRig(t)
	id := jumpRig(t, r, jump, inner, name)
	r.run()
	r.waitState(id, StateCollecting)
	if !slices.Contains(*asked, name) {
		t.Errorf("not looked up here: %q", *asked)
	}

	delete(table, name)
	if res, _ := r.m.Test(context.Background(), id); res.State != StateError ||
		res.Message != "could not find the address of "+name+", so the exclusion list cannot be checked; not connected to" {
		t.Errorf("test with the name found nowhere: %+v", res)
	}
}

// A name with two addresses, only the second on the exclusion list, is
// excluded.
func TestHostNameWithTwoAddresses(t *testing.T) {
	fakeLookup(t, map[string][]string{"two.nf-test.invalid": {"198.51.100.9", "192.0.2.77"}})
	setExcludeRules(t, "192.0.2.77")
	h := newFakeHost(t, fakeLinux)
	r := newRig(t)
	tg, err := r.st.Create(sshtarget.Input{Name: "two", Address: "two.nf-test.invalid", Port: h.port(), User: "ops", Password: testPassword,
		Kind: sshtarget.KindLinux, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	r.run()
	st := r.waitState(tg.ID, StateExcluded)
	if st.Message != "two.nf-test.invalid (192.0.2.77) is on the scan exclusion list; not connected to" {
		t.Errorf("message %q", st.Message)
	}
}

// An nf-agent that reports no host but keeps sending alive events keeps
// the time the target was last heard from moving, and an event of a type
// this side does not know neither ends the collection nor is taken as a
// host.
func TestAliveMovesLastSeen(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	h.root = true
	h.aliveOnly = true
	r := newRig(t)
	id := r.add("lin", h, sshtarget.KindLinux, true)
	r.run()
	r.waitState(id, StateCollecting)

	// The hello and the unknown event move it at most twice; the rest is
	// the alive events.
	var times []time.Time
	var st Status
	eventually(t, "five different last-heard times", func() bool {
		st, _ = r.m.Status(id)
		if !st.LastSeen.IsZero() && (len(times) == 0 || st.LastSeen.After(times[len(times)-1])) {
			times = append(times, st.LastSeen)
		}
		return len(times) >= 5
	}, func() string { return fmt.Sprintf("%d times, status %+v", len(times), st) })
	if st.State != StateCollecting || st.Hosts != 0 {
		t.Errorf("status: %+v", st)
	}
	if got := r.sink.seen("lin"); len(got) != 0 {
		t.Errorf("observations from alive events: %+v", got)
	}
	if n := len(h.snapshot().agentCmds); n != 1 {
		t.Errorf("the collector was started %d times", n)
	}
}

// The hosts count of the status counts an address seen in two batches once.
func TestObserveCountsRecentHosts(t *testing.T) {
	r := newRig(t)
	h := newFakeHost(t, fakeLinux)
	id := r.add("lin", h, sshtarget.KindLinux, true)
	r.m.Reload()
	w := &worker{m: r.m, id: id, name: "lin"}
	r.m.mu.Lock()
	r.m.entries[id].w = w
	r.m.mu.Unlock()

	r.m.observe(w, []models.SSHObservation{{IP: "192.0.2.1"}, {IP: "192.0.2.2"}})
	r.m.observe(w, []models.SSHObservation{{IP: "192.0.2.2"}, {IP: "192.0.2.3"}})
	st, _ := r.m.Status(id)
	if st.Hosts != 3 || st.LastSeen.IsZero() {
		t.Errorf("status: %+v", st)
	}
	if n := len(r.sink.seen("lin")); n != 4 {
		t.Errorf("the sink got %d observations, want 4", n)
	}
	r.m.observe(w, nil)
	if st, _ := r.m.Status(id); st.Hosts != 3 {
		t.Errorf("after an empty batch: %+v", st)
	}
}

// A target that keeps dropping the connection while its kind is found out
// is told how to skip the check.
func TestAutoKindKeepsDropping(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	h.dropUname = 1000
	r := newRig(t)
	id := r.add("lin", h, sshtarget.KindAuto, true)
	r.run()
	var st Status
	eventually(t, "the hint", func() bool {
		st, _ = r.m.Status(id)
		return strings.HasSuffix(st.Message, "; if this is a network device, set its kind to network device to skip this check")
	}, func() string { return st.State + ": " + st.Message })
	if st.State != StateError || !strings.HasPrefix(st.Message, errDetectLost.Error()) {
		t.Errorf("status %+v", st)
	}
}

// A login script that prints before `uname -sm` does not make a Linux
// machine look like a device.
func TestUnameAfterLoginNoise(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	h.noise = "Welcome to lin\nLinux is up since Monday\n\n"
	h.linuxShell = true
	r := newRig(t)
	id := r.add("lin", h, sshtarget.KindAuto, true)
	if res, _ := r.m.Test(context.Background(), id); res.State != TestOK || res.Kind != "linux" || res.Arch != "x86_64" {
		t.Errorf("test: %+v", res)
	}
	r.run()
	if st := r.waitState(id, StateCollecting); st.Kind != "linux" {
		t.Errorf("status %+v", st)
	}
	if s := h.snapshot(); s.shells != 0 {
		t.Errorf("%d shells", s.shells)
	}
}

func TestUnameMachine(t *testing.T) {
	for out, want := range map[string]string{
		"Linux x86_64": "x86_64",
		"Welcome\nLinux is up since Monday\nLinux aarch64": "aarch64",
		"Linux armv7l\nlogout":                             "armv7l",
		"% Invalid input detected at '^' marker.":          "",
		"Linux is up since Monday":                         "",
		"":                                                 "",
	} {
		if got := unameMachine(out); got != want {
			t.Errorf("%q: %q, want %q", out, got, want)
		}
	}
}

// A same-host request reaches the nf-agent of a Linux target that runs as
// root, and its answer comes back to the sink as one line, a verdict it
// does not know read as unknown. A target whose collector does not run as
// root, one whose collector does not take the request, and one that does
// not exist are not asked.
func TestSameHostRequest(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	h.sudo = true
	h.sameHostVerdict = agentproto.VerdictDifferent
	user := newFakeHost(t, fakeLinux)
	old := newFakeHost(t, fakeLinux)
	old.root = true
	old.oldAgent = true
	r := newRig(t)
	id := r.add("lin", h, sshtarget.KindLinux, true)
	userID := r.add("user", user, sshtarget.KindLinux, true)
	oldID := r.add("old", old, sshtarget.KindLinux, true)
	r.run()
	r.waitState(id, StateCollecting)
	r.waitState(userID, StateCollecting)
	r.waitState(oldID, StateCollecting)

	macs := []string{"02:00:00:00:00:01", "02:00:00:00:00:02"}
	var why string
	eventually(t, "lin to take a request", func() bool {
		why = r.m.RequestSameHost("lin", "203.0.113.50", macs, []int{8080})
		return why == ""
	}, func() string { return why })
	want := [4]string{"lin", "203.0.113.50", agentproto.VerdictDifferent, "eth0: tcp/22: fake check"}
	eventually(t, "the answer", func() bool { return len(r.sink.sameHostResults()) == 1 }, nil)
	if got := r.sink.sameHostResults()[0]; got != want {
		t.Fatalf("answer %q, want %q", got, want)
	}
	reqs := h.snapshot().sameHosts
	if len(reqs) != 1 || reqs[0].IP != "203.0.113.50" || !slices.Equal(reqs[0].MACs, macs) || !slices.Equal(reqs[0].Ports, []int{8080}) {
		t.Fatalf("requests on lin: %+v", reqs)
	}
	if c := h.snapshot().configs; len(c) != 1 {
		t.Fatalf("the request was read as a Config: %+v", c)
	}

	h.mu.Lock()
	h.sameHostVerdict = "maybe"
	h.mu.Unlock()
	if why := r.m.RequestSameHost("lin", "203.0.113.51", macs, nil); why != "" {
		t.Fatalf("second request: %s", why)
	}
	eventually(t, "the second answer", func() bool { return len(r.sink.sameHostResults()) == 2 }, nil)
	if got := r.sink.sameHostResults()[1]; got[1] != "203.0.113.51" || got[2] != agentproto.VerdictUnknown {
		t.Fatalf("an unknown verdict came back as %q", got)
	}

	for _, tc := range []struct{ target, why string }{
		{"user", "the collector does not run as root"},
		{"old", "the collector does not take same-host checks"},
		{"nowhere", "no such SSH target"},
	} {
		if got := r.m.RequestSameHost(tc.target, "203.0.113.50", macs, nil); got != tc.why {
			t.Errorf("%s: %q, want %q", tc.target, got, tc.why)
		}
	}
	if n := len(user.snapshot().sameHosts) + len(old.snapshot().sameHosts); n != 0 {
		t.Fatalf("%d requests reached targets that may not be asked", n)
	}
}
