package collect

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"net-finder/internal/agentproto"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/netdev"
	"net-finder/internal/sshconn"
	"net-finder/internal/sshtarget"
)

// worker is the goroutine that stays connected to one target.
type worker struct {
	m      *Manager
	id     uint
	name   string
	kind   string // as stored: auto, linux or netdev
	cancel context.CancelFunc

	// tick carries the exclusion list on every poll; lines is the last one
	// taken. Only the goroutine reads tick and touches lines.
	tick  chan []string
	lines []string

	// detected is the kind an auto target turned out to be, kept once a
	// connection got as far as collecting.
	detected string
	// collecting is set once the current connection collects.
	collecting bool
	// hops is the route of the current attempt and addrs the addresses
	// each hop's host was found at, nil for a hop not reached.
	hops  []sshtarget.Hop
	addrs [][]string
	// lostDetects counts the attempts in a row whose connection ended while
	// the kind of an auto target was being found out.
	lostDetects int

	// sameHost carries the same-host requests to the running nf-agent.
	sameHost chan agentproto.SameHostRequest
	// sameHostOK is whether an nf-agent that takes them runs. The
	// Manager's lock guards it.
	sameHostOK bool
}

// notify hands w the exclusion list, in place of one it has not taken yet.
// The Manager's lock is held.
func (w *worker) notify(lines []string) {
	select {
	case <-w.tick:
	default:
	}
	w.tick <- lines
}

// How a wait reacts to the poll.
const (
	// waitPlain waits the whole time.
	waitPlain = iota
	// waitUntilClear ends early once the target is off the exclusion list.
	waitUntilClear
	// waitUnlessExcluded ends early once the target is on it.
	waitUnlessExcluded
)

// wait waits d, taking the exclusion list of every poll on the way and
// ending early as mode says. It reports false once ctx ends.
func (w *worker) wait(ctx context.Context, d time.Duration, mode int) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		case lines := <-w.tick:
			w.lines = lines
			switch {
			case mode == waitUntilClear && !w.excluded():
				return true
			case mode == waitUnlessExcluded && w.excluded():
				return true
			}
		}
	}
}

func (w *worker) run(ctx context.Context) {
	tm := w.m.timing
	retry := &backoff{min: tm.retryMin, max: tm.retryMax}
	authRetry := &backoff{min: tm.authRetryMin, max: tm.authRetryMax}
	for ctx.Err() == nil {
		d, mode := w.attempt(ctx, retry, authRetry)
		if !w.wait(ctx, d, mode) {
			return
		}
	}
}

// attempt connects once and collects for as long as the connection holds.
// It returns how long to wait before the next attempt, and how that wait
// reacts to the poll.
func (w *worker) attempt(ctx context.Context, retry, authRetry *backoff) (time.Duration, int) {
	m, tm := w.m, w.m.timing
	hops, err := m.store.Resolve(w.id)
	if err != nil {
		if errors.Is(err, sshtarget.ErrNotFound) {
			m.setState(w, StateStopped, "the target was deleted")
			return tm.retryMax, waitPlain
		}
		m.setState(w, StateError, clip(err.Error(), 200))
		return retry.next(), waitPlain
	}
	// The status stays as the last attempt left it until this one gets
	// somewhere: a retry after a refused login is still a refused login.
	w.hops = hops
	w.collecting = false

	kind := w.kind
	if kind == sshtarget.KindAuto && w.detected != "" {
		kind = w.detected
	}
	c, d, mode, ok := w.dial(ctx, hops, authRetry, retry)
	if !ok {
		return d, mode
	}
	machine := ""
	if kind == sshtarget.KindAuto {
		kind, machine, err = detectKind(c, tm.command)
		if err != nil {
			_ = c.Close()
			if ctx.Err() != nil {
				return 0, waitPlain
			}
			w.lostDetects++
			msg := err.Error()
			if w.lostDetects >= 2 {
				msg += "; if this is a network device, set its kind to network device to skip this check"
			}
			m.setState(w, StateError, msg)
			d := retry.next()
			logx.Infof("SSH target %q: %v; trying again in %s", w.name, err, d)
			return d, waitPlain
		}
		w.lostDetects = 0
		if kind == sshtarget.KindNetdev {
			// Some devices end the whole connection once an exec channel
			// closes, so the shell gets a connection of its own.
			_ = c.Close()
			if c, d, mode, ok = w.dial(ctx, hops, authRetry, retry); !ok {
				return d, mode
			}
		}
	}

	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	if kind == sshtarget.KindLinux {
		err = w.linux(ctx, c, machine)
	} else {
		err = w.netdev(ctx, c)
	}
	stop()
	_ = c.Close()
	if ctx.Err() != nil {
		return 0, waitPlain
	}
	if w.collecting {
		retry.reset()
		authRetry.reset()
		if w.kind == sshtarget.KindAuto {
			w.detected = kind
		}
	}
	var unsupported *unsupportedError
	switch {
	case errors.Is(err, errExcluded):
		m.setState(w, StateExcluded, excludedHop(w.hops, w.addrs))
		return tm.excludedRecheck, waitUntilClear
	case errors.As(err, &unsupported):
		m.update(w, func(s *Status) {
			s.State = StateUnsupported
			s.Message = "unsupported device: " + unsupported.banner
			s.Kind = sshtarget.KindNetdev
		})
		return tm.unsupported, waitPlain
	}
	msg := "the connection ended"
	if err != nil {
		msg = clip(err.Error(), 200)
	}
	m.setState(w, StateError, msg)
	logx.Infof("SSH target %q: %s; connecting again", w.name, msg)
	return retry.next(), waitPlain
}

// errDetectLost is a connection that ended or stopped answering while the
// kind of an auto target was being found out.
var errDetectLost = errors.New("the connection ended before the kind of target was known")

// detectKind finds out whether the target is a Linux machine, and its
// machine name when it is, from `uname -sm`. A target that answers with
// anything else, or refuses the exec channel or the command, is a network
// device. A connection that ends or stops answering on the way is an error:
// it says nothing about the kind, and a Linux machine taken for a device
// would be shown as unsupported for a long time.
func detectKind(c *ssh.Client, timeout time.Duration) (kind, machine string, err error) {
	out, err := sshconn.Output(c, "uname -sm", timeout)
	text := strings.TrimSpace(string(out))
	if m := unameMachine(text); err == nil && m != "" {
		return sshtarget.KindLinux, m, nil
	}
	var (
		exit *ssh.ExitError
		open *ssh.OpenChannelError
	)
	switch {
	case err == nil, errors.As(err, &exit), errors.As(err, &open), execRefused(err):
		return sshtarget.KindNetdev, "", nil
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "", "", errDetectLost
	}
	// The channel ended without an exit status. A device that printed
	// something did answer; with nothing printed, the connection tells
	// whether the far end dropped.
	if text != "" || alive(c, timeout) {
		return sshtarget.KindNetdev, "", nil
	}
	return "", "", errDetectLost
}

// unameMachine returns the machine name from what `uname -sm` printed on
// Linux, "Linux <machine>", or "" when it did not print that. The line is
// looked for from the end: a login script may print lines of its own before
// the command runs, even on a shell that is not interactive.
func unameMachine(out string) string {
	lines := strings.Split(out, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if f := strings.Fields(lines[i]); len(f) == 2 && f[0] == "Linux" {
			return f[1]
		}
	}
	return ""
}

// execRefused reports whether err is the server refusing an exec request,
// which x/crypto/ssh words as "ssh: command <cmd> failed".
func execRefused(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "ssh: command ") && strings.HasSuffix(err.Error(), " failed")
}

// alive reports whether the connection still answers a keepalive request.
func alive(c *ssh.Client, timeout time.Duration) bool {
	done := make(chan error, 1)
	go func() {
		_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
		done <- err
	}()
	select {
	case err := <-done:
		return err == nil
	case <-time.After(timeout):
		return false
	}
}

// dial connects along hops, checking each hop against the exclusion list
// just before it is reached. On a failure it sets the status, waits for the
// approval of a host key when that is what failed, and returns how long to
// wait before trying again and how that wait reacts to the poll.
func (w *worker) dial(ctx context.Context, hops []sshtarget.Hop, authRetry, retry *backoff) (*ssh.Client, time.Duration, int, bool) {
	m := w.m
	check := newHopChecker(ctx, hops, m.timing.resolve)
	w.addrs = check.addrs
	c, err := sshconn.DialWith(ctx, route(hops), m.timing.dial, check.before)
	if err == nil {
		return c, 0, waitPlain, true
	}
	if ctx.Err() != nil {
		return nil, 0, waitPlain, false
	}
	var (
		keyErr   *sshconn.HostKeyError
		authErr  *sshconn.AuthError
		exclErr  *excludedError
		unresErr *unresolvedError
	)
	switch {
	case errors.As(err, &exclErr):
		m.setState(w, StateExcluded, exclErr.why)
		return nil, m.timing.excludedRecheck, waitUntilClear, false
	case errors.As(err, &unresErr):
		m.setState(w, StateError, unresErr.Error())
		d := retry.next()
		logx.Infof("SSH target %q: %s; trying again in %s", w.name, unresErr.Error(), d)
		return nil, d, waitPlain, false
	case errors.As(err, &keyErr) && keyErr.Hop < len(hops):
		hop := hops[keyErr.Hop]
		if serr := m.store.SetPendingHostKey(hop.TargetID, keyErr.Presented); serr != nil {
			logx.Errorf("SSH target %q: storing the host key %s of %q: %v", w.name, keyErr.Fingerprint, hop.Name, serr)
		}
		msg := fmt.Sprintf("the host key %s of %s waits for approval", keyErr.Fingerprint, hop.Name)
		if keyErr.Mismatch {
			msg = fmt.Sprintf("%s presented the host key %s, which is not the approved one; it waits for approval", hop.Name, keyErr.Fingerprint)
		}
		m.setState(w, StateWaitingHostKey, msg)
		logx.Warnf("SSH target %q: %s", w.name, msg)
		w.awaitHostKey(ctx, hop)
		return nil, 0, waitPlain, false
	case errors.As(err, &authErr):
		msg := authErr.Reason
		if authErr.Hop < len(hops)-1 {
			msg = fmt.Sprintf("jump host %s: %s", authErr.Name, authErr.Reason)
		}
		m.setState(w, StateAuthFailed, msg)
		d := authRetry.next()
		logx.Warnf("SSH target %q: login failed (%s); trying again in %s", w.name, msg, d)
		return nil, d, waitPlain, false
	}
	msg := clip(err.Error(), 200)
	m.setState(w, StateError, msg)
	d := retry.next()
	logx.Infof("SSH target %q: %s; trying again in %s", w.name, msg, d)
	return nil, d, waitPlain, false
}

// awaitHostKey waits until the host key of hop is approved or forgotten,
// or the waiting key is cleared, looking every hostKeyRecheck.
func (w *worker) awaitHostKey(ctx context.Context, hop sshtarget.Hop) {
	for w.wait(ctx, w.m.timing.hostKeyRecheck, waitPlain) {
		t, err := w.m.store.Get(hop.TargetID)
		if err != nil || t.HostKey != hop.HostKey || t.PendingHostKey == "" {
			return
		}
	}
}

func route(hops []sshtarget.Hop) []sshconn.Hop {
	out := make([]sshconn.Hop, len(hops))
	for i, h := range hops {
		out[i] = sshconn.Hop{
			Name: h.Name, Addr: h.Addr, User: h.User, Password: h.Password,
			PrivateKey: h.PrivateKey, Passphrase: h.Passphrase, HostKey: h.HostKey,
		}
	}
	return out
}

// excluded reports whether the target of the current attempt is now on the
// exclusion list, with the rules in effect.
func (w *worker) excluded() bool { return excludedHop(w.hops, w.addrs) != "" }

// unsupportedError is a network device of a kind netdev does not know.
type unsupportedError struct{ banner string }

func (e *unsupportedError) Error() string { return "unsupported device: " + e.banner }

// linux collects from a Linux target. machine is what `uname -m` says, or ""
// when not asked yet.
func (w *worker) linux(ctx context.Context, c *ssh.Client, machine string) error {
	m, tm := w.m, w.m.timing
	if machine == "" {
		out, err := sshconn.Output(c, "uname -m", tm.command)
		if err != nil {
			return errors.New("the command uname -m failed")
		}
		machine = strings.TrimSpace(string(out))
	}
	out, err := sshconn.Output(c, "id -u", tm.command)
	root := err == nil && strings.TrimSpace(string(out)) == "0"
	data, arch, ok := m.agentFor(machine)
	if arch == "" {
		arch = clip(machine, 32)
	}
	m.update(w, func(s *Status) {
		s.Kind, s.Vendor, s.Arch, s.Root = sshtarget.KindLinux, "Linux", arch, root
	})
	if !ok {
		return w.neighbours(ctx, c, fmt.Sprintf("no collector for this architecture (%s): reading the neighbour tables only", arch))
	}
	return w.agent(ctx, c, data, root)
}

// agentGlob matches the names nf-agent is copied to in /tmp: "nf-agent."
// and 16 lower case hex digits. In the home directory the name starts with
// a dot as well, so that it stays out of the account's way.
var agentGlob = "nf-agent." + strings.Repeat("[0-9a-f]", 16)

// cleanupCmd removes the copies of nf-agent the account left in /tmp and in
// its home directory. A running nf-agent removes its own file at once, so
// one still there is a copy cut off before it ran. A file written to in the
// last 10 minutes is left alone, since it may be an upload of another
// connection in progress (an upload gives up after 5). "$HOME/" ends in a
// slash so that find also looks into a home directory that is a symbolic
// link.
var cleanupCmd = "find /tmp -maxdepth 1 -type f -user \"$(id -u)\" -name '" + agentGlob + "' -mmin +10 -exec rm -f {} +; " +
	"[ -d \"$HOME\" ] && find \"$HOME/\" -maxdepth 1 -type f -user \"$(id -u)\" -name '." + agentGlob + "' -mmin +10 -exec rm -f {} +"

// homeCmd prints the home directory of the account.
const homeCmd = `printf '%s\n' "$HOME"`

// errNoExec is nf-agent copied to a directory it could not be run from.
var errNoExec = errors.New("the collector could not be run")

// agent copies nf-agent to the target, runs it (with sudo when that works
// without a password) and hands on what it reports until it ends.
//
// nf-agent goes to /tmp first: any account may write there, and it leaves
// the account's own files alone. Hardened servers often mount /tmp noexec,
// and a program there then cannot run, so where it could not be run from
// /tmp it is copied to the home directory, under a name that starts with a
// dot, and run from there. Where it cannot run from either, the neighbour
// tables are read with plain commands instead.
func (w *worker) agent(ctx context.Context, c *ssh.Client, data []byte, root bool) error {
	tm := w.m.timing
	_, _ = sshconn.Output(c, cleanupCmd, tm.command)
	sudo := false
	if !root {
		_, err := sshconn.Output(c, "sudo -n true", tm.command)
		sudo = err == nil
	}
	path, err := w.upload(c, "/tmp/nf-agent.", "/tmp", data)
	if err != nil {
		return errors.New("could not copy the collector to /tmp")
	}
	if err := w.runAgent(ctx, c, path, sudo); !errors.Is(err, errNoExec) {
		return err
	}
	logx.Infof("SSH target %q: the collector could not be run from /tmp (is it mounted noexec?); trying the home directory", w.name)

	out, err := sshconn.Output(c, homeCmd, tm.command)
	home := strings.TrimSuffix(string(out), "\n")
	if err != nil || !strings.HasPrefix(home, "/") || strings.Contains(home, "\n") {
		return w.neighbours(ctx, c, "the collector cannot run from /tmp (programs may not run there) and the home directory is not known: reading the neighbour tables only")
	}
	path, err = w.upload(c, strings.TrimRight(home, "/")+"/.nf-agent.", "the home directory", data)
	if err != nil {
		return w.neighbours(ctx, c, "the collector cannot run from /tmp (programs may not run there) and could not be copied to the home directory: reading the neighbour tables only")
	}
	if err := w.runAgent(ctx, c, path, sudo); !errors.Is(err, errNoExec) {
		return err
	}
	logx.Warnf("SSH target %q: the collector could not be run from /tmp nor from the home directory (are both mounted noexec?); reading the neighbour tables only", w.name)
	return w.neighbours(ctx, c, "the collector cannot run from /tmp nor from the home directory (programs may not run there): reading the neighbour tables only")
}

// upload copies nf-agent to prefix followed by 16 random hex digits and
// returns that path. where names the directory in the log.
func (w *worker) upload(c *ssh.Client, prefix, where string, data []byte) (string, error) {
	tm := w.m.timing
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	path := prefix + hex.EncodeToString(rnd[:])
	if err := sshconn.Upload(c, path, 0o700, data, tm.upload); err != nil {
		logx.Warnf("SSH target %q: copying the collector (%d bytes) to %s failed%s", w.name, len(data), where, howFailed(err))
		_, _ = sshconn.Output(c, "rm -f "+sshconn.Quote(path), tm.command)
		return "", err
	}
	return path, nil
}

// noExec reports whether nf-agent, started from path, ended without having
// run at all because the file could not be run: it said nothing on its
// standard output (nf-agent says hello first thing), and either it ended
// with status 126, which a POSIX shell returns for a file it found but
// could not run ("sh: <path>: Permission denied" on a noexec mount), or
// its standard error names the file, as sudo does when it cannot run it
// ("sudo: unable to execute <path>: Permission denied", status 1). sudo
// words that in the language of the server, but the file is always named;
// nf-agent itself never writes its own path to its standard error.
func noExec(said bool, status int, stderr, path string) bool {
	return !said && (status == 126 || strings.Contains(stderr, path))
}

// runAgent runs the nf-agent at path and hands on what it reports until it
// ends. It returns errNoExec, with the file removed, when nf-agent could not
// be run from there.
func (w *worker) runAgent(ctx context.Context, c *ssh.Client, path string, sudo bool) error {
	m, tm := w.m, w.m.timing
	cmd := sshconn.Quote(path)
	if sudo {
		cmd = "sudo -n " + cmd
	}
	p, err := sshconn.Start(c, cmd, tm.command)
	if err != nil {
		_, _ = sshconn.Output(c, "rm -f "+sshconn.Quote(path), tm.command)
		return errors.New("could not start the collector")
	}
	defer p.Close()
	stderr := make(chan string, 1)
	go func() { stderr <- w.drainStderr(p.Stderr) }()

	done := make(chan struct{})
	defer close(done)
	events := make(chan agentproto.Event, 64)
	go func() {
		defer close(events)
		sc := agentproto.NewScanner(p.Stdout)
		for sc.Scan() {
			ev, err := agentproto.ParseEvent(sc.Bytes())
			if err != nil {
				continue
			}
			select {
			case events <- ev:
			case <-done:
				return
			}
		}
	}()

	// pending holds the same-host requests sent and not answered yet, by
	// ID. Those still pending when nf-agent ends, or still waiting to be
	// sent, are answered unknown.
	pending := map[uint64]string{}
	defer func() {
		m.mu.Lock()
		w.sameHostOK = false
		m.mu.Unlock()
		for {
			select {
			case req := <-w.sameHost:
				pending[req.ID] = req.IP
				continue
			default:
			}
			break
		}
		for _, ip := range pending {
			m.sameHostResult(w, ip, agentproto.VerdictUnknown, "the collector ended before it answered")
		}
	}()

	// The status says collecting once nf-agent is heard from, not when it
	// is started: one that cannot run is never heard from.
	said := false
	// end tells how nf-agent ended, once its output has.
	end := func() error {
		err := within(tm.command, p.Wait)
		status := -1
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			status = exit.ExitStatus()
		}
		if !said {
			// A file that never ran is still there.
			_, _ = sshconn.Output(c, "rm -f "+sshconn.Quote(path), tm.command)
			var text string
			select {
			case text = <-stderr:
			case <-time.After(tm.command):
			}
			if noExec(said, status, text, path) {
				return errNoExec
			}
		}
		if status >= 0 {
			return fmt.Errorf("the collector ended with status %d", status)
		}
		return errors.New("the collector ended")
	}

	send := func(v any) error {
		return within(tm.command, func() error { return agentproto.Write(p.Stdin, v) })
	}
	sent := w.lines
	if err := send(w.config()); err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return errors.New("could not send the settings to the collector")
		}
		// One that could not be run may have ended before the settings
		// were written; how it ended tells why.
		t := time.NewTimer(tm.command)
		defer t.Stop()
		for {
			select {
			case _, ok := <-events:
				if !ok {
					return end()
				}
				said = true
			case <-t.C:
				return errors.New("could not send the settings to the collector")
			}
		}
	}

	var batch []models.SSHObservation
	flush := func() {
		if len(batch) > 0 {
			m.observe(w, batch)
			batch = nil
		}
	}
	tick := time.NewTicker(tm.batch)
	defer tick.Stop()
	// A target behind a jump host that loses power closes nothing: the jump
	// host keeps the channel open and no more events come.
	silent := time.NewTimer(tm.silent)
	defer silent.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-silent.C:
			flush()
			return fmt.Errorf("the collector said nothing for %v", tm.silent)
		case <-tick.C:
			flush()
		case lines := <-w.tick:
			w.lines = lines
			if w.excluded() {
				return errExcluded
			}
			if !slices.Equal(lines, sent) {
				if err := send(w.config()); err != nil {
					return errors.New("could not send the settings to the collector")
				}
				sent = lines
			}
		case req := <-w.sameHost:
			if err := send(req); err != nil {
				pending[req.ID] = req.IP
				return errors.New("could not send a same-host request to the collector")
			}
			pending[req.ID] = req.IP
		case ev, ok := <-events:
			if !ok {
				flush()
				return end()
			}
			silent.Reset(tm.silent)
			if !said {
				said = true
				m.setState(w, StateCollecting, "")
				w.collecting = true
			}
			if ev.Type != agentproto.TypeHost {
				m.observe(w, nil)
			}
			switch ev.Type {
			case agentproto.TypeHello:
				if h := ev.Hello; h != nil {
					m.update(w, func(s *Status) {
						s.Root = h.Root
						if h.Arch != "" {
							s.Arch = clip(h.Arch, 32)
						}
						w.sameHostOK = h.SameHost
					})
				}
			case agentproto.TypeSameHost:
				a := ev.SameHost
				if a == nil {
					continue
				}
				ip, ok := pending[a.ID]
				if !ok {
					continue
				}
				delete(pending, a.ID)
				m.sameHostResult(w, ip, a.Verdict, a.Note)
			case agentproto.TypeHost:
				h := ev.Host
				if h == nil || h.IP == "" {
					continue
				}
				batch = append(batch, models.SSHObservation{
					IP: h.IP, MAC: h.MAC, Name: h.Name, Iface: h.Iface, Via: h.Via, OnLink: h.OnLink,
				})
				if len(batch) >= tm.batchMax {
					flush()
				}
			case agentproto.TypeError:
				logx.Debugf("SSH target %q: the collector reported an error (%d bytes)", w.name, len(ev.Message))
			}
		}
	}
}

// within runs fn, which waits on the target, and gives up on it after d. A
// target that stopped reading, or never ends a session, would hold it for as
// long as the connection stands. An fn given up on ends once the connection
// is closed.
func within(d time.Duration, fn func() error) error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case err := <-done:
		return err
	case <-t.C:
		return os.ErrDeadlineExceeded
	}
}

// howFailed says how a command or an upload failed without anything the
// remote end wrote: its exit status, or that it timed out.
func howFailed(err error) string {
	var exit *ssh.ExitError
	switch {
	case errors.As(err, &exit):
		return fmt.Sprintf(" (exit status %d)", exit.ExitStatus())
	case errors.Is(err, os.ErrDeadlineExceeded):
		return " (timed out)"
	}
	return " (the connection failed)"
}

// config is what nf-agent is told to do.
func (w *worker) config() agentproto.Config {
	return agentproto.Config{
		Version:     agentproto.Version,
		ARPRate:     w.m.opts.ARPRate,
		Sweep:       true,
		NameQueries: true,
		Exclude:     w.lines,
	}
}

// drainStderr reads what nf-agent writes to its standard error, which must
// be read for it to go on, and returns the start of it once it ends. What it
// says is not logged, only how much.
func (w *worker) drainStderr(r io.Reader) string {
	head := make([]byte, 1024)
	k, _ := io.ReadFull(r, head)
	n, _ := io.Copy(io.Discard, r)
	if n += int64(k); n > 0 {
		logx.Debugf("SSH target %q: the collector wrote %d bytes to its standard error", w.name, n)
	}
	return string(head[:k])
}

// neighbours reads the neighbour tables of a Linux target with plain
// commands, every neighbours interval, for a target nf-agent cannot run on.
func (w *worker) neighbours(ctx context.Context, c *ssh.Client, msg string) error {
	m, tm := w.m, w.m.timing
	for {
		out, err := sshconn.Output(c, "cat /proc/net/arp", tm.command)
		if err != nil {
			return errors.New("could not read /proc/net/arp")
		}
		obs := parseProcARP(string(out))
		if out6, err := sshconn.Output(c, "ip -6 neigh show", tm.command); err == nil {
			obs = append(obs, parseIPNeigh(string(out6))...)
		}
		if !w.collecting {
			m.setState(w, StateCollecting, msg)
			w.collecting = true
		}
		m.observe(w, obs)
		if !w.wait(ctx, tm.neighbours, waitUnlessExcluded) {
			return ctx.Err()
		}
		if w.excluded() {
			return errExcluded
		}
	}
}

// netdev collects from a network device over its shell.
func (w *worker) netdev(ctx context.Context, c *ssh.Client) error {
	m, tm := w.m, w.m.timing
	sh, err := sshconn.Shell(c, tm.command)
	if err != nil {
		return errors.New("could not open a shell")
	}
	defer sh.Close()
	s, err := netdev.NewSession(sh, tm.command)
	if err != nil {
		return errors.New("no prompt came from the device")
	}
	v, version, err := netdev.Detect(s)
	if err != nil {
		return errors.New("the device did not answer while being identified")
	}
	if v == netdev.Unknown {
		return &unsupportedError{banner: clip(version, 120)}
	}
	m.update(w, func(st *Status) {
		st.Kind, st.Vendor, st.Arch, st.Root = sshtarget.KindNetdev, string(v), "", false
	})
	for {
		ns, err := netdev.Collect(s, v)
		obs := make([]models.SSHObservation, 0, len(ns))
		for _, n := range ns {
			obs = append(obs, models.SSHObservation{IP: n.IP, MAC: n.MAC, Iface: n.Iface, Via: "device"})
		}
		if err != nil {
			if len(obs) > 0 {
				m.observe(w, obs)
			}
			return errors.New("the device stopped answering")
		}
		if !w.collecting {
			m.setState(w, StateCollecting, clip(version, 120))
			w.collecting = true
		}
		m.observe(w, obs)
		if !w.wait(ctx, tm.device, waitUnlessExcluded) {
			return ctx.Err()
		}
		if w.excluded() {
			return errExcluded
		}
	}
}
