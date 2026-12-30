package scanner

import (
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"net-finder/internal/alert"
	"net-finder/internal/db"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/netutil"
	"net-finder/internal/protocol"
)

// fakeSameHost answers the same-host check from a table and counts the
// checks per address.
type fakeSameHost struct {
	mu       sync.Mutex
	verdicts map[string]string
	calls    map[string]int
}

func (f *fakeSameHost) check(ip string, macs []string, ports []int, stop <-chan struct{}) (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[ip]++
	return f.verdicts[ip], "tcp/22: fake " + f.verdicts[ip]
}

func (f *fakeSameHost) count(ip string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[ip]
}

// waitFor polls cond for up to five seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// A conflict on our link is checked once, in the background, and its verdict
// classifies it: one machine becomes "likely" (same_host) and is not mailed,
// separate machines become a genuine conflict and are mailed once, no answer
// leaves the guess from the MACs as it was. A conflict off our link is not
// checked. A changed MAC set drops the verdict, and is not checked again
// within sameHostRetry.
func TestSameHostCheckClassifiesAndMails(t *testing.T) {
	port, mails := fakeMailServer(t)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	am, err := alert.NewAlertManager(store, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := am.AddConfig(models.AlertConfig{Type: "email", SmtpHost: "127.0.0.1", SmtpPort: port, SmtpFrom: "nf@example.com", SmtpTo: "ops@example.com"}); err != nil {
		t.Fatal(err)
	}
	s, _ := sshScanner(t, am, nil)
	fake := &fakeSameHost{
		verdicts: map[string]string{
			"192.0.2.10": protocol.SameHostSame,
			"192.0.2.11": protocol.SameHostDifferent,
			"192.0.2.12": protocol.SameHostUnknown,
		},
		calls: make(map[string]int),
	}
	s.sameHost.check = fake.check

	const subnet = "192.0.2.0/24"
	added := s.addConflicts(0, []models.ConflictEntry{
		// Two unrelated global vendors: a genuine conflict by the MACs alone.
		{IP: "192.0.2.10", MACs: []string{"00:11:22:00:00:10", "00:aa:bb:00:00:10"}, Subnet: subnet},
		// All locally administered: a likely VM or bond by the MACs alone.
		{IP: "192.0.2.11", MACs: []string{"02:00:00:00:11:01", "06:00:00:00:11:02"}, Subnet: subnet},
		{IP: "192.0.2.12", MACs: []string{"0a:00:00:00:12:01", "0e:00:00:00:12:02"}, Subnet: subnet},
		// Behind a router: our frames do not reach its MACs.
		{IP: "198.51.100.20", MACs: []string{"00:cc:dd:00:00:20", "00:aa:bb:00:00:20"}, Subnet: "198.51.100.0/24"},
	})
	if len(added) != 4 {
		t.Fatalf("added %d conflicts", len(added))
	}
	before := conflictsByIP(s)
	if c := before["192.0.2.10"]; c.Kind != "conflict" {
		t.Fatalf("192.0.2.10 before the check: %+v", c)
	}
	if c := before["192.0.2.11"]; c.Kind != "likely" || c.Reason != "all_laa" {
		t.Fatalf("192.0.2.11 before the check: %+v", c)
	}

	bg := make(chan struct{})
	t.Cleanup(func() { close(bg) })
	go s.sameHostLoop(0, bg)

	waitFor(t, "the checks", func() bool {
		cs := conflictsByIP(s)
		return cs["192.0.2.10"].SameHost != "" && cs["192.0.2.11"].SameHost != "" && cs["192.0.2.12"].SameHost != ""
	})
	waitFor(t, "the conflict mail", func() bool { return len(mails()) > 0 })
	time.Sleep(200 * time.Millisecond)

	cs := conflictsByIP(s)
	want := map[string][3]string{
		"192.0.2.10":    {protocol.SameHostSame, "likely", "same_host"},
		"192.0.2.11":    {protocol.SameHostDifferent, "conflict", ""},
		"192.0.2.12":    {protocol.SameHostUnknown, "likely", "all_laa"},
		"198.51.100.20": {protocol.SameHostUnknown, "conflict", ""},
	}
	for ip, w := range want {
		c := cs[ip]
		if c.SameHost != w[0] || c.Kind != w[1] || c.Reason != w[2] {
			t.Errorf("%s: sameHost=%q kind=%q reason=%q, want %q %q %q", ip, c.SameHost, c.Kind, c.Reason, w[0], w[1], w[2])
		}
	}
	if n := cs["192.0.2.11"].SameHostNote; !strings.Contains(n, "tcp/22") {
		t.Errorf("192.0.2.11 note %q", n)
	}
	if n := cs["198.51.100.20"].SameHostNote; n != "not on this link" {
		t.Errorf("198.51.100.20 note %q", n)
	}
	if n := fake.count("198.51.100.20"); n != 0 {
		t.Errorf("an address off our link was checked %d times", n)
	}

	got := mails()
	if len(got) != 1 || !strings.Contains(got[0], "192.0.2.11") || strings.Contains(got[0], "192.0.2.10") {
		t.Fatalf("want one mail for 192.0.2.11 alone, got %d: %q", len(got), got)
	}

	// Classifying again reuses the verdicts: no new check, no new mail.
	s.reclassifyAndAlert(0, map[string]bool{})
	time.Sleep(200 * time.Millisecond)
	for _, ip := range []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"} {
		if n := fake.count(ip); n != 1 {
			t.Errorf("%s checked %d times, want 1", ip, n)
		}
	}
	if n := len(mails()); n != 1 {
		t.Errorf("%d mails after classifying again, want 1", n)
	}

	// Another MAC joins 192.0.2.10: the verdict was about two MACs only.
	s.state.Mu.Lock()
	for i := range s.state.Conflicts {
		if s.state.Conflicts[i].IP == "192.0.2.10" {
			s.state.Conflicts[i].MACs = append(s.state.Conflicts[i].MACs, "00:cc:dd:00:00:10")
		}
	}
	s.classifyLocked(s.state.Conflicts, s.state.Hosts)
	s.state.Mu.Unlock()
	time.Sleep(200 * time.Millisecond)
	c := conflictsByIP(s)["192.0.2.10"]
	if c.SameHost != "" || c.Kind != "conflict" {
		t.Errorf("192.0.2.10 after a new MAC: sameHost=%q kind=%q", c.SameHost, c.Kind)
	}
	if n := fake.count("192.0.2.10"); n != 1 {
		t.Errorf("192.0.2.10 checked again within %v: %d checks", sameHostRetry, n)
	}
}

// A same-host verdict outranks every guess from the MACs; without one the
// guesses stand.
func TestClassifyConflictsSameHostVerdict(t *testing.T) {
	conflicts := []models.ConflictEntry{
		{IP: "192.0.2.20", MACs: []string{"00:11:22:00:00:20", "00:aa:bb:00:00:20"}, SameHost: protocol.SameHostSame},
		{IP: "192.0.2.21", MACs: []string{"02:00:00:00:21:01", "06:00:00:00:21:02"}, SameHost: protocol.SameHostDifferent},
		{IP: "192.0.2.22", MACs: []string{"0a:00:00:00:22:01", "0e:00:00:00:22:02"}, SameHost: protocol.SameHostUnknown},
	}
	classifyConflicts(conflicts, nil, nil)
	want := [][2]string{{"likely", "same_host"}, {"conflict", ""}, {"likely", "all_laa"}}
	for i, c := range conflicts {
		if c.Kind != want[i][0] || c.Reason != want[i][1] {
			t.Errorf("%s: kind=%q reason=%q, want %v", c.IP, c.Kind, c.Reason, want[i])
		}
	}
}

func TestMacSetKey(t *testing.T) {
	a := macSetKey([]string{"AA:00:00:00:00:02", "aa:00:00:00:00:01", "aa:00:00:00:00:02"})
	b := macSetKey([]string{"aa:00:00:00:00:01", "aa:00:00:00:00:02"})
	if a != b || a != "aa:00:00:00:00:01,aa:00:00:00:00:02" {
		t.Fatalf("%q != %q", a, b)
	}
}

// A conflict whose MACs, less those on the exclusion list and those that are
// not unicast, are fewer than two is marked unknown and never queued; so is
// one SSH sightings opened. A plain one is queued.
func TestSameHostSyncLeavesOutUncheckable(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	r, err := netutil.ParseExcludeRules([]string{"0e:00:00"})
	if err != nil {
		t.Fatal(err)
	}
	netutil.SetExcludeRules(r)
	conflicts := []models.ConflictEntry{
		{IP: "192.0.2.30", MACs: []string{"0a:00:00:00:30:01", "0e:00:00:00:30:02"}},
		{IP: "192.0.2.31", MACs: []string{"01:00:5e:00:00:31", "0a:00:00:00:31:01"}},
		{IP: "192.0.2.32", MACs: []string{"0a:00:00:00:32:01", "ff:ff:ff:ff:ff:ff"}},
		{IP: "192.0.2.33", MACs: []string{"0a:00:00:00:33:01", "06:00:00:00:33:02"}},
		{IP: "192.0.2.34", MACs: []string{"0a:00:00:00:34:01", "06:00:00:00:34:02"}},
	}
	s.state.Mu.Lock()
	s.ssh.init()
	s.ssh.opened["192.0.2.33"] = true
	s.classifyLocked(conflicts, nil)
	s.state.Mu.Unlock()

	want := map[string][2]string{
		"192.0.2.30": {protocol.SameHostUnknown, "on the scan exclusion list"},
		"192.0.2.31": {protocol.SameHostUnknown, "fewer than two unicast MACs"},
		"192.0.2.32": {protocol.SameHostUnknown, "fewer than two unicast MACs"},
		"192.0.2.33": {protocol.SameHostUnknown, "seen over SSH, not on this link"},
		"192.0.2.34": {"", ""},
	}
	for _, c := range conflicts {
		if w := want[c.IP]; c.SameHost != w[0] || c.SameHostNote != w[1] {
			t.Errorf("%s: sameHost=%q note=%q, want %q %q", c.IP, c.SameHost, c.SameHostNote, w[0], w[1])
		}
	}
	s.sameHost.mu.Lock()
	queued := slices.Clone(s.sameHost.queue)
	s.sameHost.mu.Unlock()
	if !slices.Equal(queued, []string{"192.0.2.34"}) {
		t.Fatalf("queued %v, want only 192.0.2.34", queued)
	}
}

// The check loop ends when its generation's background work stops, with
// nothing queued.
func TestSameHostLoopEndsWithBackground(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	bg := make(chan struct{})
	done := make(chan struct{})
	go func() {
		s.sameHostLoop(0, bg)
		close(done)
	}()
	close(bg)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the loop did not end")
	}
}

// A worker of an earlier generation takes nothing from the queue of the
// current one and clears none of its marks.
func TestSameHostOldGenerationLeavesQueue(t *testing.T) {
	s, _ := sshScanner(t, nil, nil)
	fake := &fakeSameHost{verdicts: map[string]string{}, calls: make(map[string]int)}
	s.sameHost.check = fake.check
	const ip = "192.0.2.40"
	s.sameHost.mu.Lock()
	s.sameHost.gen = 2
	s.sameHost.queue = []string{ip}
	s.sameHost.queued[ip] = true
	s.sameHost.mu.Unlock()

	bg := make(chan struct{})
	defer close(bg)
	s.sameHostRun(1, ip, bg)
	done := make(chan struct{})
	go func() {
		s.sameHostLoop(1, bg)
		close(done)
	}()
	s.sameHost.sig <- struct{}{}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the old generation's loop did not end")
	}
	s.sameHost.mu.Lock()
	defer s.sameHost.mu.Unlock()
	if !s.sameHost.queued[ip] || !slices.Equal(s.sameHost.queue, []string{ip}) {
		t.Fatalf("queue %v, marks %v after an old worker", s.sameHost.queue, s.sameHost.queued)
	}
}

// The scan goroutine of a replaced generation can start after the one that
// replaced it. It used to set the same-host generation back to its own and
// drop the queue of the current one, so the current worker ended at its
// first wake-up and nothing was checked until the next scan.
func TestLateOldRunLeavesSameHostGeneration(t *testing.T) {
	s := loopbackScanner(t)
	s.Start()
	s.Stop()
	s.Start()
	waitStatus(t, s, "done")
	s.runMu.Lock()
	cur := s.gen
	s.runMu.Unlock()
	const ip = "192.0.2.40"
	s.sameHost.mu.Lock()
	s.sameHost.queue = []string{ip}
	s.sameHost.queued[ip] = true
	s.sameHost.mu.Unlock()

	closedCh := make(chan struct{})
	close(closedCh)
	s.run(cur-1, closedCh, closedCh)

	s.sameHost.mu.Lock()
	defer s.sameHost.mu.Unlock()
	if s.sameHost.gen != cur {
		t.Fatalf("same-host generation %d after a late run of %d, want %d", s.sameHost.gen, cur-1, cur)
	}
	if !s.sameHost.queued[ip] || !slices.Equal(s.sameHost.queue, []string{ip}) {
		t.Fatalf("queue %v, marks %v after a late run of an old generation", s.sameHost.queue, s.sameHost.queued)
	}
}

// A conflict found to be separate machines again within repeatMailWindow is
// not mailed a second time.
func TestSameHostDifferentMailedOnce(t *testing.T) {
	port, mails := fakeMailServer(t)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	am, err := alert.NewAlertManager(store, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := am.AddConfig(models.AlertConfig{Type: "email", SmtpHost: "127.0.0.1", SmtpPort: port, SmtpFrom: "nf@example.com", SmtpTo: "ops@example.com"}); err != nil {
		t.Fatal(err)
	}
	s, _ := sshScanner(t, am, nil)
	const ip = "192.0.2.50"
	fake := &fakeSameHost{verdicts: map[string]string{ip: protocol.SameHostDifferent}, calls: make(map[string]int)}
	s.sameHost.check = fake.check
	s.addConflicts(0, []models.ConflictEntry{{IP: ip, MACs: []string{"02:00:00:00:50:01", "06:00:00:00:50:02"}, Subnet: "192.0.2.0/24"}})
	bg := make(chan struct{})
	defer close(bg)

	for round := 0; round < 2; round++ {
		if c := conflictsByIP(s)[ip]; c.Kind != "likely" {
			t.Fatalf("round %d: %s starts as %q", round, ip, c.Kind)
		}
		s.sameHostRun(0, ip, bg)
		if c := conflictsByIP(s)[ip]; c.Kind != "conflict" || c.SameHost != protocol.SameHostDifferent {
			t.Fatalf("round %d: %s is %q/%q after the check", round, ip, c.Kind, c.SameHost)
		}
		if round == 0 {
			waitFor(t, "the conflict mail", func() bool { return len(mails()) > 0 })
		}
		// Forget the verdict, as when the MACs change and come back: the
		// guess from the MACs makes it likely again.
		s.sameHost.mu.Lock()
		delete(s.sameHost.found, ip)
		s.sameHost.mu.Unlock()
		s.state.Mu.Lock()
		s.classifyLocked(s.state.Conflicts, s.state.Hosts)
		s.state.Mu.Unlock()
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(mails()); n != 1 {
		t.Fatalf("%d mails, want 1", n)
	}
}

// fakeSSHSameHost plays collect.Manager for the same-host requests: a
// target in why refuses with that reason, any other answers in the
// background with the verdict of the address.
type fakeSSHSameHost struct {
	s       *Scanner
	mu      sync.Mutex
	why     map[string]string
	verdict map[string]string
	calls   []string
}

func (f *fakeSSHSameHost) RequestSameHost(target, ip string, macs []string, ports []int) string {
	f.mu.Lock()
	f.calls = append(f.calls, target+" "+ip)
	why, v := f.why[target], f.verdict[ip]
	f.mu.Unlock()
	if why != "" {
		return why
	}
	go f.s.SameHostResult(target, ip, v, "eth0: tcp/22: fake "+v)
	return ""
}

func (f *fakeSSHSameHost) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// A conflict off our link that SSH sightings opened is checked by the
// targets that see it, in name order, until one gives a verdict, never from
// here. The verdict classifies it as one on our link would be: separate
// machines are a genuine conflict, mailed once; one machine is likely and
// not mailed. The note names the target. When no target gives a verdict it
// stays unknown with what each said.
func TestSameHostCheckedBySSHTarget(t *testing.T) {
	port, mails := fakeMailServer(t)
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	am, err := alert.NewAlertManager(store, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := am.AddConfig(models.AlertConfig{Type: "email", SmtpHost: "127.0.0.1", SmtpPort: port, SmtpFrom: "nf@example.com", SmtpTo: "ops@example.com"}); err != nil {
		t.Fatal(err)
	}
	s, _ := sshScanner(t, am, nil)
	local := &fakeSameHost{verdicts: map[string]string{}, calls: make(map[string]int)}
	s.sameHost.check = local.check
	remote := &fakeSSHSameHost{
		s:   s,
		why: map[string]string{"t1": "the collector does not run as root"},
		verdict: map[string]string{
			"203.0.113.50": protocol.SameHostDifferent,
			"203.0.113.60": protocol.SameHostSame,
			"203.0.113.70": protocol.SameHostUnknown,
		},
	}
	s.SetSSHSameHost(remote)

	// All locally administered MACs: likely by the MACs alone, so only the
	// verdict can make a mail.
	for _, tg := range []string{"t1", "t2"} {
		s.ObserveSSH(tg, []models.SSHObservation{
			obs("203.0.113.50", "02:00:00:00:50:01", ""), obs("203.0.113.50", "06:00:00:00:50:02", ""),
			obs("203.0.113.60", "02:00:00:00:60:01", ""), obs("203.0.113.60", "06:00:00:00:60:02", ""),
			obs("203.0.113.70", "02:00:00:00:70:01", ""), obs("203.0.113.70", "06:00:00:00:70:02", ""),
		})
	}
	bg := make(chan struct{})
	t.Cleanup(func() { close(bg) })
	go s.sameHostLoop(0, bg)
	conflictMails := func() []string {
		var out []string
		for _, m := range mails() {
			if strings.Contains(m, "Subject: [Net Finder] IP Conflict - ") {
				out = append(out, m)
			}
		}
		return out
	}
	waitFor(t, "the checks", func() bool {
		cs := conflictsByIP(s)
		return cs["203.0.113.50"].SameHost != "" && cs["203.0.113.60"].SameHost != "" && cs["203.0.113.70"].SameHost != ""
	})
	waitFor(t, "the conflict mail", func() bool { return len(conflictMails()) > 0 })
	time.Sleep(200 * time.Millisecond)

	cs := conflictsByIP(s)
	want := map[string][4]string{
		"203.0.113.50": {protocol.SameHostDifferent, "conflict", "", "via SSH target t2: eth0: tcp/22: fake different"},
		"203.0.113.60": {protocol.SameHostSame, "likely", "same_host", "via SSH target t2: eth0: tcp/22: fake same"},
		"203.0.113.70": {protocol.SameHostUnknown, "likely", "", "via SSH target t1: the collector does not run as root; via SSH target t2: eth0: tcp/22: fake unknown"},
	}
	for ip, w := range want {
		c := cs[ip]
		if c.SameHost != w[0] || c.Kind != w[1] || (w[2] != "" && c.Reason != w[2]) || c.SameHostNote != w[3] {
			t.Errorf("%s: sameHost=%q kind=%q reason=%q note=%q, want %q", ip, c.SameHost, c.Kind, c.Reason, c.SameHostNote, w)
		}
		if n := local.count(ip); n != 0 {
			t.Errorf("%s was checked from here %d times", ip, n)
		}
	}
	calls := remote.callList()
	slices.Sort(calls)
	if wantCalls := []string{"t1 203.0.113.50", "t1 203.0.113.60", "t1 203.0.113.70", "t2 203.0.113.50", "t2 203.0.113.60", "t2 203.0.113.70"}; !slices.Equal(calls, wantCalls) {
		t.Errorf("requests %v, want %v", calls, wantCalls)
	}
	got := conflictMails()
	if len(got) != 1 || !strings.Contains(got[0], "203.0.113.50") || strings.Contains(got[0], "203.0.113.60") {
		t.Fatalf("want one mail for 203.0.113.50 alone, got %d: %q", len(got), got)
	}

	// An answer no check waits for is dropped.
	s.SameHostResult("t2", "203.0.113.99", protocol.SameHostSame, "late")
}

// A check that gives the same verdict for the same MACs as the last one is
// logged at debug, so the recheck every sameHostRetry does not repeat the
// same info line. The first verdict, a changed verdict and a changed MAC set
// are logged at info.
func TestSameHostLogsVerdictChangesAtInfo(t *testing.T) {
	var buf lockedBuf
	logx.SetOutput(&buf)
	defer logx.SetOutput(os.Stderr)
	lv := logx.GetLevel()
	logx.SetLevel(logx.LevelDebug)
	defer logx.SetLevel(lv)

	s, _ := sshScanner(t, nil, nil)
	const ip = "192.0.2.60"
	fake := &fakeSameHost{verdicts: map[string]string{ip: protocol.SameHostUnknown}, calls: make(map[string]int)}
	s.sameHost.check = fake.check
	s.addConflicts(0, []models.ConflictEntry{{IP: ip, MACs: []string{"02:00:00:00:60:01", "06:00:00:00:60:02"}, Subnet: "192.0.2.0/24"}})
	bg := make(chan struct{})
	defer close(bg)

	setVerdict := func(v string) {
		fake.mu.Lock()
		fake.verdicts[ip] = v
		fake.mu.Unlock()
	}
	setMACs := func(macs ...string) {
		s.state.Mu.Lock()
		defer s.state.Mu.Unlock()
		k := slices.IndexFunc(s.state.Conflicts, func(c models.ConflictEntry) bool { return c.IP == ip })
		if k < 0 {
			t.Fatalf("no conflict for %s", ip)
		}
		s.state.Conflicts[k].MACs = macs
	}
	levels := func() []string {
		buf.mu.Lock()
		defer buf.mu.Unlock()
		var out []string
		for _, l := range strings.Split(buf.b.String(), "\n") {
			if !strings.Contains(l, "same-host check of "+ip+" ") {
				continue
			}
			switch {
			case strings.Contains(l, "[INFO]"):
				out = append(out, "info")
			case strings.Contains(l, "[DEBUG]"):
				out = append(out, "debug")
			default:
				out = append(out, l)
			}
		}
		return out
	}

	steps := []struct {
		what    string
		verdict string
		macs    []string
	}{
		{"first check", protocol.SameHostUnknown, nil},
		{"same verdict again", protocol.SameHostUnknown, nil},
		{"verdict changed", protocol.SameHostSame, nil},
		{"changed verdict again", protocol.SameHostSame, nil},
		{"MAC set changed", protocol.SameHostSame, []string{"02:00:00:00:60:01", "06:00:00:00:60:03"}},
		{"changed MAC set again", protocol.SameHostSame, nil},
	}
	want := []string{"info", "debug", "info", "debug", "info", "debug"}
	for i, st := range steps {
		setVerdict(st.verdict)
		if st.macs != nil {
			setMACs(st.macs...)
		}
		s.sameHostRun(0, ip, bg)
		if got := levels(); !slices.Equal(got, want[:i+1]) {
			t.Fatalf("after %s: log levels %v, want %v", st.what, got, want[:i+1])
		}
	}
	if n := fake.count(ip); n != len(steps) {
		t.Fatalf("%d checks, want %d", n, len(steps))
	}
}
