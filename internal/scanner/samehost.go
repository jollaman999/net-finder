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
	sig       chan struct{}
	// checkMu lets one check run at a time, also across generations.
	checkMu sync.Mutex
	// check asks the MACs of an address; tests replace it.
	check func(ip string, macs []string, ports []int, stop <-chan struct{}) (verdict, note string)
}

type sameHostFound struct {
	key     string // macSetKey of the MACs checked
	verdict string
	note    string
	at      time.Time
}

func (sh *sameHostState) init() {
	sh.found = make(map[string]sameHostFound)
	sh.queued = make(map[string]bool)
	sh.openPorts = make(map[string][]int)
	sh.sig = make(chan struct{}, 1)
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
	if s.localIP == nil || ip.To4() == nil {
		return false
	}
	s.subnetsMu.RLock()
	defer s.subnetsMu.RUnlock()
	for _, sn := range s.subnets {
		if sn.Contains(ip) && sn.Contains(s.localIP) {
			return true
		}
	}
	return false
}

// sameHostSync writes the same-host verdict found for its current MAC set
// into each IPv4 entry of conflicts, before classifyConflicts reads it, and
// queues a check for an entry whose MACs were not checked yet. An address
// not on our link, or whose conflict SSH sightings opened (sshOpened), is
// marked unknown: our frames do not reach every MAC. sshOpened may be nil.
// The caller may hold state.Mu.
func (s *Scanner) sameHostSync(conflicts []models.ConflictEntry, sshOpened map[string]bool) {
	if len(conflicts) == 0 {
		return
	}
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
		switch {
		case sshOpened[c.IP]:
			e.reason = "seen over SSH, not on this link"
		case !s.onLinkV4(ip):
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
		return
	}
	sh := &s.sameHost
	now := time.Now()
	wake := false
	sh.mu.Lock()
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
		if sh.queued[c.IP] || (ok && now.Sub(f.at) < sameHostRetry) {
			continue
		}
		sh.queued[c.IP] = true
		sh.queue = append(sh.queue, c.IP)
		wake = true
	}
	sh.mu.Unlock()
	if wake {
		select {
		case sh.sig <- struct{}{}:
		default:
		}
	}
}

// classifyLocked classifies the conflicts with the same-host verdicts in
// place. The caller holds state.Mu.
func (s *Scanner) classifyLocked(conflicts []models.ConflictEntry, hosts []models.HostEntry) {
	s.sameHostSync(conflicts, s.ssh.opened)
	classifyConflicts(conflicts, hosts)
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
	for {
		select {
		case <-bg:
			return
		case <-sh.sig:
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
	s.state.Mu.RUnlock()
	if !current || len(macs) < 2 {
		unqueue()
		return
	}
	sh.mu.Lock()
	ports := slices.Clone(sh.openPorts[ip])
	check := sh.check
	sh.mu.Unlock()

	sh.checkMu.Lock()
	verdict, note := check(ip, macs, ports, bg)
	sh.checkMu.Unlock()
	if closed(bg) {
		unqueue()
		return
	}
	logx.Infof("same-host check of %s (%s): %s, %s", ip, strings.Join(macs, " "), verdict, note)
	key := macSetKey(macs)
	sh.mu.Lock()
	sh.found[ip] = sameHostFound{key: key, verdict: verdict, note: note, at: time.Now()}
	sh.mu.Unlock()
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
	var hw []net.HardwareAddr
	for _, m := range macs {
		if h, err := net.ParseMAC(m); err == nil {
			hw = append(hw, h)
		}
	}
	r := protocol.CheckSameHost(s.iface, s.localIP, s.localMAC, net.ParseIP(ip), hw, ports, stop)
	return r.Verdict, r.Note
}
