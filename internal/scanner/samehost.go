package scanner

import (
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// sameHostRetry is how long an address is not checked again after a check.
const sameHostRetry = 10 * time.Minute

// sshSameHostWait is how long a check an SSH target runs is waited for.
const sshSameHostWait = 2 * time.Minute

// SSHSameHost asks an SSH target to run the same-host check on its own link
// (collect.Manager). RequestSameHost returns why the target cannot be
// asked, or "" once the request is on its way; the answer comes back
// through Scanner.SameHostResult.
type SSHSameHost interface {
	RequestSameHost(target, ip string, macs []string, ports []int) string
}

// SetSSHSameHost has the conflicts off our link checked by the SSH targets
// that see them, through r.
func (s *Scanner) SetSSHSameHost(r SSHSameHost) {
	s.sameHost.mu.Lock()
	s.sameHost.remote = r
	s.sameHost.mu.Unlock()
}

// sameHostState keeps what the same-host check (protocol.CheckSameHost)
// found for each IPv4 conflict, and the addresses waiting for it. Lock order:
// state.Mu, then mu; mu is never held while waiting on the network.
type sameHostState struct {
	mu sync.Mutex
	// found is the last check of each address and the MAC set it covered.
	found map[string]sameHostFound
	// queue holds the addresses waiting for a check, queued marks them; gen
	// is the scan generation they belong to. A worker of another generation
	// neither takes from them nor clears a mark.
	queue  []string
	queued map[string]bool
	gen    uint64
	// openPorts are the TCP ports the service scan found open per address,
	// tried first.
	openPorts map[string][]int
	// sig wakes the worker of generation gen. Each generation has its own,
	// so that a worker of an earlier one cannot take the signal.
	sig chan struct{}
	// checkMu lets one check run at a time, also across generations.
	checkMu sync.Mutex
	// check asks the MACs of an address; tests replace it.
	check func(ip string, macs []string, ports []int, stop <-chan struct{}) (verdict, note string)
	// remote asks an SSH target to check an address off our link, nil for
	// none; pending holds the answer each request waits for, by target and
	// address, and remoteWait how long it waits.
	remote     SSHSameHost
	pending    map[string]chan [2]string
	remoteWait time.Duration
}

type sameHostFound struct {
	key     string // macSetKey of the MACs checked
	verdict string
	note    string
	at      time.Time
}

func (sh *sameHostState) init() {
	sh.found = make(map[string]sameHostFound)
	sh.openPorts = make(map[string][]int)
	sh.begin(0)
	sh.pending = make(map[string]chan [2]string)
	sh.remoteWait = sshSameHostWait
}

// begin drops the queue and hands it over to generation gen.
func (sh *sameHostState) begin(gen uint64) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.queue = nil
	sh.queued = make(map[string]bool)
	sh.sig = make(chan struct{}, 1)
	sh.gen = gen
}

// macSetKey is the MAC set of a conflict, independent of order and case.
func macSetKey(macs []string) string {
	l := lowerMACs(macs)
	sort.Strings(l)
	return strings.Join(slices.Compact(l), ",")
}

// onLinkV4 reports whether ip is in one of our subnets that holds our own
// address, so that a frame sent on the interface reaches it directly.
func (s *Scanner) onLinkV4(ip net.IP) bool {
	me := s.me()
	if me.ip == nil || ip.To4() == nil {
		return false
	}
	s.subnetsMu.RLock()
	defer s.subnetsMu.RUnlock()
	for _, sn := range s.subnets {
		if sn.Contains(ip) && sn.Contains(me.ip) {
			return true
		}
	}
	return false
}

// sameHostSync writes the same-host verdict found for its current MAC set
// into each IPv4 entry of conflicts, before classifyConflicts reads it, and
// returns the addresses whose MACs were not checked yet, for sameHostQueue
// once the conflicts are in the list: a check finds its MACs there. Our
// frames do not reach every MAC of an address off our link, or of one whose
// conflict SSH sightings opened (sshOpened): such an address is checked by an
// SSH target that sees it (seenBy, from sshSeenByLocked), and marked unknown
// when there is none. sshOpened and seenBy may be nil. The caller may hold
// state.Mu.
func (s *Scanner) sameHostSync(conflicts []models.ConflictEntry, sshOpened map[string]bool, seenBy map[string][]string) (unchecked []string) {
	if len(conflicts) == 0 {
		return nil
	}
	s.sameHost.mu.Lock()
	remote := s.sameHost.remote != nil
	s.sameHost.mu.Unlock()
	type entry struct {
		i      int
		key    string
		reason string // why it cannot be checked, or ""
	}
	var todo []entry
	for i, c := range conflicts {
		ip := net.ParseIP(c.IP)
		if ip == nil || ip.To4() == nil {
			continue
		}
		e := entry{i: i, key: macSetKey(c.MACs)}
		viaSSH := remote && len(seenBy[c.IP]) > 0
		switch {
		case sshOpened[c.IP] && !viaSSH:
			e.reason = "seen over SSH, not on this link"
		case !viaSSH && !s.onLinkV4(ip):
			e.reason = "not on this link"
		default:
			hw := make([]net.HardwareAddr, len(c.MACs))
			for k, m := range c.MACs {
				hw[k], _ = net.ParseMAC(m)
			}
			_, e.reason = protocol.SameHostSendable(ip, hw)
		}
		todo = append(todo, e)
	}
	if len(todo) == 0 {
		return nil
	}
	sh := &s.sameHost
	now := time.Now()
	sh.mu.Lock()
	defer sh.mu.Unlock()
	for _, e := range todo {
		c := &conflicts[e.i]
		if e.reason != "" {
			c.SameHost, c.SameHostNote = protocol.SameHostUnknown, e.reason
			continue
		}
		f, ok := sh.found[c.IP]
		if ok && f.key == e.key {
			c.SameHost, c.SameHostNote = f.verdict, f.note
			if f.verdict != protocol.SameHostUnknown {
				continue
			}
		} else {
			c.SameHost, c.SameHostNote = "", ""
		}
		if ok && now.Sub(f.at) < sameHostRetry {
			continue
		}
		unchecked = append(unchecked, c.IP)
	}
	return unchecked
}

// sameHostQueue queues a check of the conflict at each of ips that is not
// queued yet. The conflicts are in the list by then, and the caller holds
// state.Mu, so a check that starts at once finds them.
func (s *Scanner) sameHostQueue(ips []string) {
	sh := &s.sameHost
	wake := false
	sh.mu.Lock()
	defer sh.mu.Unlock()
	for _, ip := range ips {
		if sh.queued[ip] {
			continue
		}
		sh.queued[ip] = true
		sh.queue = append(sh.queue, ip)
		wake = true
	}
	if wake {
		select {
		case sh.sig <- struct{}{}:
		default:
		}
	}
}

// classifyLocked classifies the listed conflicts with the same-host verdicts
// in place and queues the checks they need. The caller holds state.Mu.
func (s *Scanner) classifyLocked(conflicts []models.ConflictEntry, hosts []models.HostEntry) {
	s.sameHostQueue(s.sameHostSync(conflicts, s.ssh.opened, s.sshSeenByLocked(conflicts)))
	classifyConflicts(conflicts, hosts, s.isSelfAt)
}

// sshSeenByLocked returns the SSH targets that see the address of each
// IPv4 conflict, sorted by name. The caller holds state.Mu.
func (s *Scanner) sshSeenByLocked(conflicts []models.ConflictEntry) map[string][]string {
	out := make(map[string][]string)
	for _, c := range conflicts {
		if t := s.sshTargetsLocked(c.IP); len(t) > 0 {
			out[c.IP] = t
		}
	}
	return out
}

// sshTargetsLocked returns the SSH targets that see ip, sorted by name.
// The caller holds state.Mu.
func (s *Scanner) sshTargetsLocked(ip string) []string {
	var out []string
	for target, m := range s.ssh.seen {
		if m[ip] != nil {
			out = append(out, target)
		}
	}
	slices.Sort(out)
	return out
}

// noteOpenPorts records the open TCP ports the service scan found.
func (s *Scanner) noteOpenPorts(ips []string, open map[string][]int) {
	sh := &s.sameHost
	sh.mu.Lock()
	defer sh.mu.Unlock()
	for _, ip := range ips {
		if p := open[ip]; len(p) > 0 {
			sh.openPorts[ip] = slices.Clone(p)
		} else {
			delete(sh.openPorts, ip)
		}
	}
}

// sameHostLoop checks the queued addresses one at a time until bg closes.
func (s *Scanner) sameHostLoop(gen uint64, bg <-chan struct{}) {
	sh := &s.sameHost
	sh.mu.Lock()
	current, sig := sh.gen == gen, sh.sig
	sh.mu.Unlock()
	if !current {
		return
	}
	for {
		select {
		case <-bg:
			return
		case <-sig:
		}
		for !closed(bg) {
			sh.mu.Lock()
			if sh.gen != gen {
				sh.mu.Unlock()
				return
			}
			if len(sh.queue) == 0 {
				sh.mu.Unlock()
				break
			}
			ip := sh.queue[0]
			sh.queue = sh.queue[1:]
			sh.mu.Unlock()
			s.sameHostRun(gen, ip, bg)
		}
	}
}

// sameHostRun checks the conflict at ip as it stands now, then classifies
// the conflicts again with the verdict. A conflict that becomes a genuine
// one by it is mailed as a new conflict is (once per repeatMailWindow);
// one found to be a single machine is not mailed.
func (s *Scanner) sameHostRun(gen uint64, ip string, bg <-chan struct{}) {
	sh := &s.sameHost
	unqueue := func() {
		sh.mu.Lock()
		if sh.gen == gen {
			delete(sh.queued, ip)
		}
		sh.mu.Unlock()
	}
	s.state.Mu.RLock()
	var macs []string
	if k := slices.IndexFunc(s.state.Conflicts, func(c models.ConflictEntry) bool { return c.IP == ip }); k >= 0 {
		macs = slices.Clone(s.state.Conflicts[k].MACs)
	}
	current := gen == s.dataGen
	offLink := s.ssh.opened[ip] || !s.onLinkV4(net.ParseIP(ip))
	var targets []string
	if offLink {
		targets = s.sshTargetsLocked(ip)
	}
	if !current || len(macs) < 2 {
		// Before state.Mu is let go: a conflict listed here right after
		// would see the mark and not be queued.
		unqueue()
		s.state.Mu.RUnlock()
		return
	}
	s.state.Mu.RUnlock()
	sh.mu.Lock()
	ports := slices.Clone(sh.openPorts[ip])
	check := sh.check
	sh.mu.Unlock()

	sh.checkMu.Lock()
	var verdict, note string
	if offLink {
		verdict, note = s.checkViaSSH(ip, targets, macs, ports, bg)
	} else {
		verdict, note = check(ip, macs, ports, bg)
	}
	sh.checkMu.Unlock()
	if closed(bg) {
		unqueue()
		return
	}
	key := macSetKey(macs)
	sh.mu.Lock()
	prev, seen := sh.found[ip]
	sh.found[ip] = sameHostFound{key: key, verdict: verdict, note: note, at: time.Now()}
	sh.mu.Unlock()
	logf := logx.Infof
	if seen && prev.key == key && prev.verdict == verdict {
		logf = logx.Debugf
	}
	logf("same-host check of %s (%s): %s, %s", ip, strings.Join(macs, " "), verdict, note)
	unqueue()

	s.state.Mu.Lock()
	if gen != s.dataGen {
		s.state.Mu.Unlock()
		return
	}
	k := slices.IndexFunc(s.state.Conflicts, func(c models.ConflictEntry) bool { return c.IP == ip })
	if k < 0 || macSetKey(s.state.Conflicts[k].MACs) != key {
		s.state.Mu.Unlock()
		return
	}
	mail := map[string]bool{}
	if verdict == protocol.SameHostDifferent && s.state.Conflicts[k].Kind == "likely" {
		now := time.Now()
		pruneMailed(s.emailedFlipKeys, now)
		if mailDue(s.emailedFlipKeys, ip+"|"+key, now) {
			mail[ip] = true
		}
	}
	s.state.Mu.Unlock()
	s.reclassifyAndAlert(gen, mail)
}

// probeSameHost is the check sameHostLoop runs: it asks each MAC over the
// scan interface.
func (s *Scanner) probeSameHost(ip string, macs []string, ports []int, stop <-chan struct{}) (string, string) {
	me := s.me()
	var hw []net.HardwareAddr
	for _, m := range macs {
		if h, err := net.ParseMAC(m); err == nil {
			hw = append(hw, h)
		}
	}
	r := protocol.CheckSameHost(me.iface, me.ip, me.mac, net.ParseIP(ip), hw, ports, stop)
	return r.Verdict, r.Note
}

// checkViaSSH has the SSH targets that see ip check its MACs on their own
// links, one after another until one gives a verdict. The note says which
// target it came from.
func (s *Scanner) checkViaSSH(ip string, targets, macs []string, ports []int, stop <-chan struct{}) (string, string) {
	sh := &s.sameHost
	sh.mu.Lock()
	remote, wait := sh.remote, sh.remoteWait
	sh.mu.Unlock()
	if remote == nil || len(targets) == 0 {
		return protocol.SameHostUnknown, "not on this link"
	}
	var notes []string
	for _, t := range targets {
		key := t + "\x00" + ip
		ch := make(chan [2]string, 1)
		sh.mu.Lock()
		sh.pending[key] = ch
		sh.mu.Unlock()
		verdict, note := protocol.SameHostUnknown, ""
		if why := remote.RequestSameHost(t, ip, macs, ports); why != "" {
			note = why
		} else {
			timer := time.NewTimer(wait)
			select {
			case r := <-ch:
				verdict, note = r[0], r[1]
			case <-timer.C:
				note = "no answer within " + wait.String()
			case <-stop:
				note = "stopped"
			}
			timer.Stop()
		}
		sh.mu.Lock()
		if sh.pending[key] == ch {
			delete(sh.pending, key)
		}
		sh.mu.Unlock()
		note = "via SSH target " + t + ": " + note
		if verdict == protocol.SameHostSame || verdict == protocol.SameHostDifferent {
			return verdict, note
		}
		notes = append(notes, note)
		if closed(stop) {
			break
		}
	}
	return protocol.SameHostUnknown, strings.Join(notes, "; ")
}

// SameHostResult takes the answer of the SSH target named target to a
// same-host request for ip (collect.Sink). An answer no check waits for is
// dropped.
func (s *Scanner) SameHostResult(target, ip, verdict, note string) {
	sh := &s.sameHost
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if ch := sh.pending[target+"\x00"+ip]; ch != nil {
		select {
		case ch <- [2]string{verdict, note}:
		default:
		}
	}
}
