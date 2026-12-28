// Package collect keeps net-finder logged in to its SSH targets while a scan
// runs and hands what each target sees on its own links to the scanner.
//
// Every enabled target has one goroutine that stays connected: on a Linux
// target it runs nf-agent (or reads the neighbour tables when there is no
// nf-agent for the machine), on a network device it reads the ARP and IPv6
// neighbour tables over the device's shell. A target whose host key is not
// approved waits for the approval, and any other failure is tried again
// after a wait that grows.
package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"net-finder/internal/agentbin"
	"net-finder/internal/agentproto"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/sshtarget"
)

// Sink is what the observations go to: the scanner. Its methods are called
// with the Manager's lock held, so they must not call back into the
// Manager.
type Sink interface {
	// ObserveSSH tells what the target named target sees now. It is called
	// again and again while the target is connected.
	ObserveSSH(target string, obs []models.SSHObservation)
	// ForgetSSH drops what the target named target was seeing: the target
	// was deleted, turned off or renamed.
	ForgetSSH(target string)
	// SameHostResult is the answer of the target named target to a
	// RequestSameHost for ip: verdict is agentproto.VerdictSame,
	// VerdictDifferent or VerdictUnknown, and note what it rests on.
	SameHostResult(target, ip, verdict, note string)
}

// The states of a target.
const (
	StateConnecting     = "connecting"
	StateCollecting     = "collecting"
	StateWaitingHostKey = "waiting_host_key"
	StateAuthFailed     = "auth_failed"
	StateError          = "error"
	StateExcluded       = "excluded"
	StateUnsupported    = "unsupported"
	StateStopped        = "stopped"
)

// Status is where the connection to a target stands. Message never holds a
// secret or what the remote end wrote to its standard error.
type Status struct {
	State   string `json:"state"`
	Message string `json:"message,omitempty"`
	// Kind is linux or netdev once the target was told apart.
	Kind string `json:"kind,omitempty"`
	// Vendor is "Linux" or the family of the network device.
	Vendor string `json:"vendor,omitempty"`
	// Root is whether the collection runs as root on a Linux target.
	Root bool `json:"root"`
	// Arch is the architecture of a Linux target.
	Arch string `json:"arch,omitempty"`
	// Hosts is how many different addresses the target reported within the
	// last 30 minutes, which is as long as the scanner keeps them.
	Hosts int `json:"hosts"`
	// LastSeen is when the target was last heard from: the last line
	// nf-agent wrote (hosts are counted when their batch goes out, within
	// timing.batch), or the last read of the neighbour tables or of the
	// device that came back, with or without hosts in it.
	LastSeen time.Time `json:"lastSeen,omitzero"`
	// Since is when the target entered State.
	Since time.Time `json:"since,omitzero"`
}

// Options are what the collection takes from the rest of net-finder.
type Options struct {
	// ARPRate is how many ARP requests a second nf-agent may send.
	ARPRate int
	// Exclude returns the scan exclusion list, one rule a line. It is
	// looked at every few seconds, and a change is sent to every nf-agent
	// running. nil is an empty list.
	Exclude func() []string
	// Active says whether the scanner is running. The targets are
	// connected to only while it is. nil is always.
	Active func() bool
}

// timing holds the waits of the collection; tests shorten them.
type timing struct {
	poll            time.Duration // how often Active, Exclude and the exclusion of each target are looked at
	resolve         time.Duration // bound on looking up the address of a host name
	dial            time.Duration // bound on each hop of a connection
	command         time.Duration // bound on one command
	upload          time.Duration // bound on copying nf-agent over
	retryMin        time.Duration // first wait after a failure
	retryMax        time.Duration
	authRetryMin    time.Duration // first wait after a refused login
	authRetryMax    time.Duration
	hostKeyRecheck  time.Duration // how often a waiting host key is looked at
	excludedRecheck time.Duration // how often an excluded target is looked at
	neighbours      time.Duration // how often a Linux target without nf-agent is read
	device          time.Duration // how often a network device is read
	unsupported     time.Duration // wait before trying an unknown device again
	batch           time.Duration // how long nf-agent hosts are gathered before they go out
	batchMax        int           // how many nf-agent hosts go out at once at most
	test            time.Duration // bound on a whole connection test
	hostWindow      time.Duration // how long a host counts in Status.Hosts after it was last seen
	silent          time.Duration // how long nf-agent, which says it is alive every 30 s, may say nothing
}

var defaultTiming = timing{
	poll:            2 * time.Second,
	resolve:         5 * time.Second,
	dial:            20 * time.Second,
	command:         20 * time.Second,
	upload:          5 * time.Minute,
	retryMin:        5 * time.Second,
	retryMax:        5 * time.Minute,
	authRetryMin:    time.Minute,
	authRetryMax:    30 * time.Minute,
	hostKeyRecheck:  30 * time.Second,
	excludedRecheck: 30 * time.Second,
	neighbours:      30 * time.Second,
	device:          60 * time.Second,
	unsupported:     10 * time.Minute,
	batch:           2 * time.Second,
	batchMax:        100,
	test:            time.Minute,
	hostWindow:      30 * time.Minute,
	silent:          2 * time.Minute,
}

// Manager runs the collection from every enabled target.
type Manager struct {
	store *sshtarget.Store
	sink  Sink
	opts  Options

	timing   timing
	agentFor func(unameM string) ([]byte, string, bool)
	// afterRead, when set, runs in Reload between reading the targets and
	// putting them in effect. Tests use it to hold a Reload there.
	afterRead func()

	// reloadMu makes one Reload wait for another to finish, so the targets
	// read last are also the ones put in effect last. It is taken before mu
	// and held while the store is read; mu is not.
	reloadMu sync.Mutex

	mu      sync.Mutex
	ctx     context.Context // set by Run; nil before it
	active  bool
	exclude []string
	entries map[uint]*entry
	wg      sync.WaitGroup
	// sameHostID numbers the same-host requests.
	sameHostID uint64
}

// entry is one stored target.
type entry struct {
	id      uint
	name    string
	kind    string
	sig     string
	enabled bool
	w       *worker // the goroutine connected to it, nil when none runs
	status  Status
	// recent is when each address the target reported was last seen, for
	// Status.Hosts.
	recent map[string]time.Time
}

// New returns a Manager for the targets in store. Nothing is connected to
// before Run.
func New(store *sshtarget.Store, sink Sink, opts Options) *Manager {
	return &Manager{
		store:    store,
		sink:     sink,
		opts:     opts,
		timing:   defaultTiming,
		agentFor: agentbin.For,
		entries:  map[uint]*entry{},
	}
}

// Run connects to the targets while the scanner is active, until ctx ends.
// It returns once every connection is closed.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	m.ctx = ctx
	m.exclude = m.excludeLines()
	m.mu.Unlock()
	m.Reload()
	m.poll()
	t := time.NewTicker(m.timing.poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			m.mu.Lock()
			for _, e := range m.entries {
				m.stopLocked(e, "")
			}
			m.mu.Unlock()
			m.wg.Wait()
			return
		case <-t.C:
			m.poll()
		}
	}
}

func (m *Manager) excludeLines() []string {
	if m.opts.Exclude == nil {
		return nil
	}
	var out []string
	for _, l := range m.opts.Exclude() {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// poll follows the scanner starting and stopping, and hands every running
// goroutine the exclusion list as it is now. Each goroutine checks its
// target against the exclusion rules in effect on every poll, not only when
// the list changes: the list is stored before the rules are put in effect,
// and a check between the two would see the old rules.
func (m *Manager) poll() {
	active := m.opts.Active == nil || m.opts.Active()
	lines := m.excludeLines()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx == nil || m.ctx.Err() != nil {
		return
	}
	m.exclude = lines
	for _, e := range m.entries {
		if e.w != nil {
			e.w.notify(lines)
		}
	}
	if active == m.active {
		return
	}
	m.active = active
	for _, e := range m.entries {
		if active {
			m.startLocked(e)
		} else {
			m.stopLocked(e, m.idleReason(e))
		}
	}
}

// idleReason says why e is not connected to while no goroutine runs for it.
func (m *Manager) idleReason(e *entry) string {
	if !e.enabled {
		return "the target is turned off"
	}
	return "the scan is stopped"
}

// Reload reads the targets again and starts over the connection of every
// target that was added or changed, stops the ones deleted or turned off and
// has the scanner forget what those saw. It is to be called after anything
// changes the stored targets.
func (m *Manager) Reload() {
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	list, err := m.store.List()
	if err != nil {
		logx.Errorf("SSH collection: %v", err)
		return
	}
	routes, err := m.store.AllJumps()
	if err != nil {
		logx.Errorf("SSH collection: %v", err)
		return
	}
	byID := make(map[uint]sshtarget.Target, len(list))
	for _, t := range list {
		byID[t.ID] = t
	}
	if m.afterRead != nil {
		m.afterRead()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	for id, e := range m.entries {
		if _, ok := byID[id]; ok {
			continue
		}
		m.stopLocked(e, "")
		if e.enabled {
			m.sink.ForgetSSH(e.name)
		}
		delete(m.entries, id)
	}
	for _, t := range list {
		sig := signature(t, routes[t.ID], byID)
		e := m.entries[t.ID]
		if e != nil && e.sig == sig && e.enabled == t.Enabled {
			continue
		}
		if e != nil {
			m.stopLocked(e, "")
			if e.enabled && (!t.Enabled || e.name != t.Name) {
				m.sink.ForgetSSH(e.name)
				e.recent = nil
			}
		} else {
			e = &entry{id: t.ID}
			m.entries[t.ID] = e
		}
		e.name, e.kind, e.sig, e.enabled = t.Name, t.Kind, sig, t.Enabled
		e.status = Status{State: StateStopped, Since: time.Now()}
		m.startLocked(e)
	}
}

// signature changes whenever anything a connection to t uses changes: t
// itself and every target on its jump route. The pending host key is left
// out, since the collection writes it itself.
func signature(t sshtarget.Target, route []uint, all map[uint]sshtarget.Target) string {
	h := sha256.New()
	put := func(x sshtarget.Target) {
		fmt.Fprintf(h, "%d\x00%s\x00%s\x00%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00",
			x.ID, x.Name, x.Address, x.Port, x.User, x.Password, x.PrivateKey, x.KeyPassphrase, x.HostKey)
	}
	fmt.Fprintf(h, "%s\x00", t.Kind)
	for _, j := range route {
		if jt, ok := all[j]; ok {
			put(jt)
		} else {
			fmt.Fprintf(h, "missing %d\x00", j)
		}
	}
	put(t)
	return hex.EncodeToString(h.Sum(nil))
}

// startLocked starts the goroutine of e when it is enabled and the scanner
// is active, and otherwise says why it is not connected.
func (m *Manager) startLocked(e *entry) {
	if e.w != nil {
		return
	}
	if !e.enabled || m.ctx == nil || m.ctx.Err() != nil || !m.active {
		m.setLocked(e, StateStopped, m.idleReason(e))
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	w := &worker{
		m:      m,
		id:     e.id,
		name:   e.name,
		kind:   e.kind,
		cancel: cancel,
		tick:   make(chan []string, 1),
		lines:  m.exclude,

		sameHost: make(chan agentproto.SameHostRequest, maxSameHostQueued),
	}
	e.w = w
	e.status = Status{State: StateConnecting, Since: time.Now()}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		w.run(ctx)
	}()
}

// stopLocked ends the goroutine of e, if any. A non-empty why is put in the
// status as the reason it stopped.
func (m *Manager) stopLocked(e *entry, why string) {
	if e.w != nil {
		e.w.cancel()
		e.w = nil
	}
	if why != "" {
		m.setLocked(e, StateStopped, why)
	}
}

func (m *Manager) setLocked(e *entry, state, msg string) {
	if e.status.State != state {
		e.status.Since = time.Now()
	}
	e.status.State = state
	e.status.Message = msg
}

// Status returns the status of the target id, and false when there is no
// such target.
func (m *Manager) Status(id uint) (Status, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[id]
	if e == nil {
		return Status{}, false
	}
	return e.status, true
}

// Statuses returns the status of every target, by id.
func (m *Manager) Statuses() map[uint]Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[uint]Status, len(m.entries))
	for id, e := range m.entries {
		out[id] = e.status
	}
	return out
}

// current returns the entry of w while w is still the goroutine of it.
func (m *Manager) current(w *worker) *entry {
	e := m.entries[w.id]
	if e == nil || e.w != w {
		return nil
	}
	return e
}

// update changes the status of the target of w, unless w was replaced.
func (m *Manager) update(w *worker, fn func(*Status)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.current(w); e != nil {
		before := e.status.State
		fn(&e.status)
		if e.status.State != before {
			e.status.Since = time.Now()
		}
	}
}

func (m *Manager) setState(w *worker, state, msg string) {
	m.update(w, func(s *Status) {
		s.State = state
		s.Message = msg
	})
}

// observe hands obs to the sink, counts the hosts and notes the target as
// heard from now, unless w was replaced: a goroutine stopped by Reload must
// not bring back what the sink was told to forget. An empty obs only does
// the last two.
func (m *Manager) observe(w *worker, obs []models.SSHObservation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.current(w)
	if e == nil {
		return
	}
	if len(obs) > 0 {
		m.sink.ObserveSSH(w.name, obs)
	}
	now := time.Now()
	if e.recent == nil {
		e.recent = map[string]time.Time{}
	}
	e.status.Hosts = countRecent(e.recent, obs, now, m.timing.hostWindow)
	e.status.LastSeen = now
}

// maxRecent is how many addresses of one target countRecent keeps: as many as
// the scanner lists from one.
const maxRecent = 65536

// countRecent notes the addresses of obs as seen at now, drops the ones not
// seen within window, and returns how many are left: the hosts the scanner
// still lists from the target, which it keeps as long.
func countRecent(recent map[string]time.Time, obs []models.SSHObservation, now time.Time, window time.Duration) int {
	for _, o := range obs {
		if _, ok := recent[o.IP]; ok || len(recent) < maxRecent {
			recent[o.IP] = now
		}
	}
	for ip, t := range recent {
		if now.Sub(t) > window {
			delete(recent, ip)
		}
	}
	return len(recent)
}

// maxSameHostQueued is how many same-host requests wait for one target at
// most.
const maxSameHostQueued = 16

// RequestSameHost asks the collector on the SSH target named target to tell
// whether macs, the MACs that answer for ip, are one machine, by the
// same-host check run on the target's own link. The answer comes back
// through Sink.SameHostResult. ports are TCP ports of ip known to be open.
// It returns why the target cannot be asked, or "" once the request is on
// its way: the target must be a Linux machine whose collector runs as root
// and takes the request.
func (m *Manager) RequestSameHost(target, ip string, macs []string, ports []int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var e *entry
	for _, x := range m.entries {
		if x.enabled && x.name == target {
			e = x
			break
		}
	}
	switch {
	case e == nil:
		return "no such SSH target"
	case e.w == nil || e.status.State != StateCollecting:
		return "not collecting"
	case e.status.Kind != sshtarget.KindLinux:
		return "not a Linux target"
	case !e.status.Root:
		return "the collector does not run as root"
	case !e.w.sameHostOK:
		return "the collector does not take same-host checks"
	}
	m.sameHostID++
	req := agentproto.SameHostRequest{Type: agentproto.TypeSameHost, ID: m.sameHostID, IP: ip, MACs: macs, Ports: ports}
	select {
	case e.w.sameHost <- req:
		return ""
	default:
		return "too many same-host checks waiting"
	}
}

// sameHostResult hands the answer of the target of w to the sink. note is
// text from the target: it is cut to one short line.
func (m *Manager) sameHostResult(w *worker, ip, verdict, note string) {
	switch verdict {
	case agentproto.VerdictSame, agentproto.VerdictDifferent, agentproto.VerdictUnknown:
	default:
		verdict = agentproto.VerdictUnknown
	}
	note = clip(note, 400)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sink.SameHostResult(w.name, clip(ip, 64), verdict, note)
}

// backoff is a wait that doubles on every failure, up to max.
type backoff struct {
	min, max, cur time.Duration
}

func (b *backoff) next() time.Duration {
	if b.cur == 0 {
		b.cur = b.min
	} else {
		b.cur = min(b.cur*2, b.max)
	}
	return b.cur
}

func (b *backoff) reset() { b.cur = 0 }

// errExcluded ends a connection whose target came onto the exclusion list.
var errExcluded = errors.New("the target is on the scan exclusion list")

// clip shortens a text from the remote end to one line of at most n runes,
// with control characters dropped.
func clip(s string, n int) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		s = string(r[:n]) + "..."
	}
	return s
}
