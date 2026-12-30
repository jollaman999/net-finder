package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"net-finder/internal/alert"
	"net-finder/internal/hostname"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/netutil"
	"net-finder/internal/oui"
	"net-finder/internal/protocol"
)

// Scanner orchestrates all scanning operations
type Scanner struct {
	// self is what the scan sends from (identity.go).
	self      atomic.Pointer[identity]
	subnets   []*net.IPNet
	subnetsMu sync.RWMutex // guards subnets (it changes at runtime) and family4
	// maxLearnedSubnets is per IP version.
	// Set before Start and only read after it.
	maxLearnedSubnets int
	// family4 and family6 hold where the subnets come from and what became of
	// those that left (subnets.go), guarded by subnetsMu and subnetsV6Mu.
	// Those mutexes are taken after state.Mu, and under them only that of
	// subnetIDs is.
	family4, family6 subnetFamily
	// onlyGiven: the user gave the subnets (-s), so none is learned. follow4
	// and follow6: the subnets of that IP version follow the interface and
	// the routing table. Set by SetSubnets, before Start.
	onlyGiven        bool
	follow4, follow6 bool
	ownAddrs         atomic.Pointer[[]net.IP] // all of the interface's, see senderAddrs and isSelf
	// machineMACs are the MACs of all interfaces of this machine, read by
	// readMachineMACs from interfaceMACs, which tests replace.
	machineMACs   atomic.Pointer[map[string]bool]
	interfaceMACs func() map[string]bool
	times         subnetTimes
	// linkMu lets one matchLink run at a time. It is taken before the others,
	// and guards link.
	linkMu sync.Mutex
	link   linkWatch
	// follow: the interface is watched for changes. use4 and use6 are the IP
	// versions the scanner was started with. Set by SetSubnets, before Start.
	follow, use4, use6 bool
	// genSelf is what the live generation started with, guarded by runMu.
	genSelf *identity
	// linkHolds is holdsLink; tests replace it.
	linkHolds func(me *identity) bool
	// limits says which addresses have left the scan with their subnet, nil
	// while none has; sshHeld holds those the SSH targets see all the same.
	limits  atomic.Pointer[scanLimits]
	sshHeld sync.Map
	// sweepJobs counts the sweeps of added subnets, so tests can wait for them.
	sweepJobs sync.WaitGroup
	// ouiDB is replaced by each scan while a replaced scan may still be
	// reading it: read it through ouiDB().
	ouiPtr     atomic.Pointer[oui.OUIDatabase]
	ouiRefresh ouiRefresh
	alertMgr   *alert.AlertManager

	// IPv6 fields
	subnetsV6   []*net.IPNet
	subnetsV6Mu sync.RWMutex  // guards subnetsV6 (it changes at runtime) and family6
	ipMode      models.IPMode // read through mode(); SetIPMode can race old goroutines
	ipModeMu    sync.Mutex
	ndpResult   *protocol.NDPResult

	state models.ScanState
	// When the current or last scan phase started and ended (by finishing or
	// by Stop), guarded by state.Mu. finishedAt is zero while it runs.
	startedAt  time.Time
	finishedAt time.Time
	// progressGen is the generation whose run may write state.Progress,
	// guarded by state.Mu; 0 after Stop. A run of an older generation that
	// has not seen its stop yet must not write over the newer one's steps.
	progressGen uint64
	// dataGen is the generation whose scan may write its results (hosts,
	// conflicts, DHCP servers, HSRP/VRRP/LLDP/CDP), guarded by state.Mu. Only
	// Start moves it: a stopped scan's late results still land while nothing
	// replaced it, as before, but not in the scan started after it.
	dataGen uint64

	// One Start..Stop is a generation. stopCh ends its scan phase, bgStopCh
	// its background work (monitors, listeners, note scan). Each goroutine is
	// handed its generation's channels when it is started and never reads
	// these fields, so a Stop followed by a Start cannot leave an old loop
	// running on the new generation's open channel.
	stopCh   chan struct{}
	bgStopCh chan struct{}
	running  bool   // the scan phase is in progress
	active   bool   // the generation is alive: scan phase or background work
	gen      uint64 // bumped by every Start
	runMu    sync.Mutex

	arpResult   *protocol.ARPResult
	hostnameMap map[string]string
	hostnameMu  sync.RWMutex
	// certNames holds the host name the TLS certificate on one of a host's
	// ports gave in the service scan. It names a host only when no lookup
	// in hostnameMap does. Under hostnameMu.
	certNames map[string]string
	// hostnameMiss records when a lookup for an IP came back empty. Such an
	// IP is not asked again until hostnameRetry has passed: every new host
	// used to re-query all unnamed ones (PTR, NetBIOS, mDNS, TLS, SMTP), which
	// on a LAN of silent hosts took minutes and held up the ARP monitor.
	hostnameMiss map[string]time.Time
	// A name lookup or service probe asks the device that is at an address
	// when it starts; what it finds is dropped when the address was
	// forgotten (forgetHosts) or the names cleared (clearNames) since.
	// nameClock is moved by both and never goes back. A lookup takes it when
	// it starts (nameLookupBeginLocked) and nameLookups counts the lookups
	// out by that value. nameGen holds the clock of the last forget of an
	// address, only while a lookup that started before it is out, and
	// namesCleared the clock of the last clearNames. Under hostnameMu.
	nameClock    uint64
	nameGen      map[string]uint64
	namesCleared uint64
	nameLookups  map[uint64]int
	// nameJobs counts the name lookups started on goroutines of their own,
	// so tests can wait for them before they end.
	nameJobs sync.WaitGroup
	// watchNames looks up the names of the hosts the ARP and NDP watches
	// add, sshNames of those SSH sightings add, and learnedNames of those of
	// learned subnets.
	watchNames   nameLoop
	sshNames     nameLoop
	learnedNames nameLoop
	// When a spoofing alert (IP:new MAC) or a conflict resolution was last
	// mailed, guarded by state.Mu. The same one is mailed again only after
	// repeatMailWindow: an IP handed to another device (DHCP, a replaced
	// box) is flagged, re-verified as resolved and flagged again every cycle,
	// and used to mail both every time.
	emailedARPKeys      map[string]time.Time
	emailedNDPKeys      map[string]time.Time
	emailedResolvedKeys map[string]time.Time
	// emailedFlipKeys: conflicts mailed when a re-check found them genuine
	// after all (reclassifyLive).
	emailedFlipKeys map[string]time.Time

	// Background note scanning progress. noteScanGen is the generation
	// whose note scan may write them (and the notes): one of an older
	// generation can still be finishing a probe after the next Start.
	// noteScanCommon counts the hosts whose common ports are done, which a
	// SYN scan reaches well before the hosts are done.
	noteScanTotal   int
	noteScanDone    int
	noteScanCommon  int
	noteScanRunning bool
	noteScanGen     uint64
	noteScanMu      sync.RWMutex
	// Hosts added after the note scan started, waiting for the note scan of
	// noteScanGen; noteQueueSig is nil while no note scan takes them.
	noteQueue    []models.HostEntry
	noteQueueSig chan struct{}
	// noteForget: addresses whose device changed or went away, to be
	// service-scanned again when they are next queued.
	noteForget map[string]bool

	// Count of in-flight background scan tasks (passive-discovery sweeps and
	// periodic host/conflict reverification) surfaced in the UI status.
	bgScanActive int
	bgScanMu     sync.Mutex

	// Per-host miss count for liveness tracking (IPv4)
	hostMissCount map[string]int
	hostMissMu    sync.Mutex

	// L2 MAC harvesting for same-broadcast-domain secondary subnets (Case A):
	// remote (non-attached) subnets are ARP-scanned from a stable per-subnet
	// synthetic identity to recover real MACs.
	subnetIDs *protocol.SubnetIdentityStore

	// What the SSH targets see (ssh_observe.go), guarded by state.Mu.
	ssh sshState

	// Same-host checks of IPv4 conflicts (samehost.go).
	sameHost sameHostState

	// listen holds the HSRP/VRRP/LLDP/CDP captures; tests replace them.
	listen protocolListeners
	// routes returns the subnets routed past an interface, for noteOrder;
	// tests replace it.
	routes func(iface string) []*net.IPNet
	// readLink and watchLink are netutil's; tests replace them.
	readLink  func(iface string) (netutil.LinkState, error)
	watchLink func(ctx context.Context, iface string, changed func()) error
}

// protocolListenWindow is how long one HSRP/VRRP/LLDP/CDP capture listens.
const protocolListenWindow = 30 * time.Second

// protocolListeners are the captures of the HSRP/VRRP/LLDP/CDP listeners
// and where their new entries go.
type protocolListeners struct {
	hsrp func(iface string, d time.Duration, stop <-chan struct{}, mode ...models.IPMode) ([]models.HSRPEntry, error)
	vrrp func(iface string, d time.Duration, stop <-chan struct{}, mode ...models.IPMode) ([]models.VRRPEntry, error)
	lldp func(iface string, d time.Duration, stop <-chan struct{}) ([]models.LLDPNeighbor, error)
	cdp  func(iface string, d time.Duration, stop <-chan struct{}) ([]models.CDPNeighbor, error)
	// mail is handed the entries a round heard that were not known before.
	mail func(hsrp []models.HSRPEntry, vrrp []models.VRRPEntry, lldp []models.LLDPNeighbor, cdp []models.CDPNeighbor)
}

// bgScanBegin/bgScanEnd bracket a background scan task; bgScanning reports
// whether any such task is currently running.
func (s *Scanner) bgScanBegin() {
	s.bgScanMu.Lock()
	s.bgScanActive++
	s.bgScanMu.Unlock()
}

func (s *Scanner) bgScanEnd() {
	s.bgScanMu.Lock()
	if s.bgScanActive > 0 {
		s.bgScanActive--
	}
	s.bgScanMu.Unlock()
}

func (s *Scanner) bgScanning() bool {
	s.bgScanMu.Lock()
	defer s.bgScanMu.Unlock()
	return s.bgScanActive > 0
}

// NewScanner creates a new Scanner instance
func NewScanner(iface *net.Interface, localIP, localIPv6, linkLocalIPv6 net.IP,
	localMAC net.HardwareAddr, subnets, subnetsV6 []*net.IPNet,
	ipMode models.IPMode, alertMgr *alert.AlertManager) *Scanner {
	s := &Scanner{
		subnets:   subnets,
		subnetsV6: subnetsV6,
		ipMode:    ipMode,
		alertMgr:  alertMgr,

		maxLearnedSubnets: 64,
		state: models.ScanState{
			Status: "idle",
			IPMode: ipMode,
		},
		hostnameMap:         make(map[string]string),
		certNames:           make(map[string]string),
		hostnameMiss:        make(map[string]time.Time),
		nameGen:             make(map[string]uint64),
		nameLookups:         make(map[uint64]int),
		emailedARPKeys:      make(map[string]time.Time),
		emailedNDPKeys:      make(map[string]time.Time),
		emailedResolvedKeys: make(map[string]time.Time),
		emailedFlipKeys:     make(map[string]time.Time),
		hostMissCount:       make(map[string]int),
		subnetIDs:           protocol.NewSubnetIdentityStore(),
	}
	s.self.Store(&identity{iface: iface, ip: localIP, ip6: localIPv6, ll6: linkLocalIPv6, mac: localMAC})
	s.linkHolds = s.holdsLink
	s.sameHost.init()
	s.sameHost.check = s.probeSameHost
	s.routes = netutil.RoutedSubnets
	s.interfaceMACs = netutil.InterfaceMACs
	s.readLink = netutil.ReadLink
	s.watchLink = netutil.WatchLink
	s.times = defaultSubnetTimes
	s.listen = protocolListeners{
		hsrp: protocol.ListenHSRP,
		vrrp: protocol.ListenVRRP,
		lldp: protocol.ListenLLDP,
		cdp:  protocol.ListenCDP,
		mail: s.mailProtocolEntries,
	}
	return s
}

// SetMaxLearnedSubnets sets the most subnets passive ARP has added at any
// time, and the most passive NDP has. Call it before Start.
func (s *Scanner) SetMaxLearnedSubnets(n int) { s.maxLearnedSubnets = n }

// Start begins a new scan. A scan phase already in progress is left alone; a
// finished scan's background work is stopped and replaced by the new scan.
// The subnets are matched with the interface and the routing table first.
func (s *Scanner) Start() {
	if s.IsRunning() {
		return
	}
	defer s.matchForScan()()
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if s.running && s.genSelf == s.self.Load() {
		return
	}
	s.startLocked()
}

// Restart stops whatever runs, switches to mode and starts a new scan, all
// under runMu: done as Stop, SetIPMode and Start one after another, a Start
// from elsewhere landing in between began a scan in the old mode and the
// Start after the switch did nothing.
func (s *Scanner) Restart(mode models.IPMode) {
	defer s.matchForScan()()
	s.runMu.Lock()
	defer s.runMu.Unlock()
	s.stopLocked()
	s.SetIPMode(mode)
	s.startLocked()
}

// startLocked starts a new generation. runMu must be held.
func (s *Scanner) startLocked() {
	s.stopLocked()
	s.gen++
	s.running = true
	s.active = true
	s.stopCh = make(chan struct{})
	s.bgStopCh = make(chan struct{})
	s.genSelf = s.self.Load()
	s.state.Mu.Lock()
	s.state.Status = "running"
	s.state.Progress = models.ProgressInfo{}
	s.progressGen = s.gen
	s.dataGen = s.gen
	s.startedAt = time.Now()
	s.finishedAt = time.Time{}
	s.state.Mu.Unlock()
	// Checks queued by an earlier generation are dropped with it; the
	// conflicts found anew queue theirs again. Done here rather than in run:
	// the run of a replaced generation may start after this one's.
	s.sameHost.begin(s.gen)
	s.noteScanMu.Lock()
	s.noteScanTotal, s.noteScanDone, s.noteScanCommon = 0, 0, 0
	s.noteScanRunning = false
	s.noteScanGen = s.gen
	s.noteQueue = nil
	s.noteQueueSig = nil
	s.noteForget = nil
	s.noteScanMu.Unlock()
	go s.run(s.gen, s.stopCh, s.bgStopCh)
}

// Stop halts the scan and everything it left running in the background.
func (s *Scanner) Stop() {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if !s.active {
		return
	}
	s.stopLocked()
	s.state.Mu.Lock()
	s.state.Status = "idle"
	s.state.Progress = models.ProgressInfo{}
	s.progressGen = 0
	if s.finishedAt.IsZero() && !s.startedAt.IsZero() {
		s.finishedAt = time.Now()
	}
	s.state.Mu.Unlock()
}

// stopLocked ends the current generation. runMu must be held.
func (s *Scanner) stopLocked() {
	if !s.active {
		return
	}
	for _, ch := range []chan struct{}{s.stopCh, s.bgStopCh} {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
	s.running = false
	s.active = false
}

// IsRunning reports whether the scan phase is in progress.
func (s *Scanner) IsRunning() bool {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	return s.running
}

// IsActive reports whether a scan or its background work is running, i.e.
// whether Stop has anything to stop.
func (s *Scanner) IsActive() bool {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	return s.active
}

// retryBackoff paces a background loop whose capture keeps failing (the
// interface went away, file descriptors ran out). Without it the loop spins
// at full speed and writes thousands of identical log lines a second.
type retryBackoff struct {
	wait time.Duration
}

const (
	retryMin = time.Second
	retryMax = 30 * time.Second
)

// fail logs err the first time in a row and waits before the next attempt.
// It reports false when stop closed while waiting.
func (b *retryBackoff) fail(stop <-chan struct{}, what string, err error) bool {
	if b.wait == 0 {
		logx.Warnf("%s: %v (retrying with backoff)", what, err)
		b.wait = retryMin
	} else if b.wait *= 2; b.wait > retryMax {
		b.wait = retryMax
	}
	select {
	case <-stop:
		return false
	case <-time.After(b.wait):
		return true
	}
}

// ok resets the backoff after an attempt that worked.
func (b *retryBackoff) ok(what string) {
	if b.wait != 0 {
		logx.Infof("%s: working again", what)
	}
	b.wait = 0
}

func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// stopContext returns a context that is done once stop is closed or cancel is
// called. A nil stop never closes.
func stopContext(stop <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), stopKey{}, stop))
	if stop != nil {
		go func() {
			select {
			case <-stop:
				cancel()
			case <-ctx.Done():
			}
		}()
	}
	return ctx, cancel
}

// genContext returns a context for work of generation gen that is done once
// the generation ends, by Stop or by the Start of the next one: at once when
// it has ended already. Before the first Start it is never done. The caller
// must not hold state.Mu.
func (s *Scanner) genContext(gen uint64) (context.Context, context.CancelFunc) {
	s.runMu.Lock()
	current, bg := s.gen == gen, s.bgStopCh
	s.runMu.Unlock()
	if !current || (bg != nil && closed(bg)) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx, cancel
	}
	if bg == nil {
		return context.WithCancel(context.Background())
	}
	return stopContext(bg)
}

// liveContext returns a context for work no generation handed over: done
// once the generation live now ends, and never done while none is live, as
// before the first Start or after Stop.
func (s *Scanner) liveContext() (context.Context, context.CancelFunc) {
	return stopContext(s.liveStop())
}

// liveStop returns the channel that ends the generation live now, or nil
// while none is.
func (s *Scanner) liveStop() <-chan struct{} {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if !s.active {
		return nil
	}
	return s.bgStopCh
}

// writeResult runs write under state.Mu when generation gen's results are
// still wanted, and reports whether it did.
func (s *Scanner) writeResult(gen uint64, write func()) bool {
	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	if gen != s.dataGen {
		return false
	}
	write()
	return true
}

// setProgress records the step of generation gen's scan. It does nothing
// for a generation that is no longer the current one.
func (s *Scanner) setProgress(gen uint64, phase string, percent, count int) {
	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	if gen != s.progressGen {
		return
	}
	s.state.Progress = models.ProgressInfo{
		Phase:   phase,
		Percent: percent,
		Count:   count,
	}
}

// GetStatus returns current scan status and progress
func (s *Scanner) GetStatus() map[string]interface{} {
	var subnetStrs []string
	for _, sn := range s.snapshotSubnets() {
		subnetStrs = append(subnetStrs, sn.String())
	}
	for _, sn := range s.snapshotSubnetsV6() {
		subnetStrs = append(subnetStrs, sn.String())
	}
	netutil.SortCIDRStrings(subnetStrs)

	bgScanning := s.bgScanning()
	active := s.IsActive()

	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	s.noteScanMu.RLock()
	noteProgress := map[string]interface{}{
		"running":    s.noteScanRunning || len(s.noteQueue) > 0,
		"total":      s.noteScanTotal,
		"done":       s.noteScanDone,
		"commonDone": s.noteScanCommon,
	}
	s.noteScanMu.RUnlock()

	var startedAt, finishedAt string
	var elapsed time.Duration
	if !s.startedAt.IsZero() {
		startedAt = s.startedAt.Format(time.RFC3339)
		end := s.finishedAt
		if end.IsZero() {
			end = time.Now()
		} else {
			finishedAt = end.Format(time.RFC3339)
		}
		elapsed = end.Sub(s.startedAt)
	}

	return map[string]interface{}{
		"status":     s.state.Status,
		"progress":   s.state.Progress,
		"subnets":    subnetStrs,
		"ipMode":     s.mode(),
		"active":     active,
		"noteScan":   noteProgress,
		"bgScanning": bgScanning,
		"startedAt":  startedAt,
		"finishedAt": finishedAt,
		"elapsedMs":  elapsed.Milliseconds(),
	}
}

// The getters below hand out copies. The API encodes what they return after
// the read lock is released, while the scanner keeps writing the elements in
// place (hostnames, notes, an in-place sort), so returning the state's own
// slice let the encoder read half-written entries.

// keptExcluded returns the hosts of list that the scan exclusion list covers
// and that are still in one of subs. A new scan starts the list afresh, but it
// sends nothing to these, so it would not find them again: they stay as they
// were found, with their MAC and name.
func keptExcluded(list []models.HostEntry, subs []*net.IPNet) []models.HostEntry {
	var out []models.HostEntry
	for _, h := range list {
		ip := net.ParseIP(h.IP)
		if ip == nil || !netutil.ExcludedHost(h.IP, h.MAC) {
			continue
		}
		for _, sn := range subs {
			if sn.Contains(ip) {
				out = append(out, h)
				break
			}
		}
	}
	return out
}

// GetHosts returns the host list
func (s *Scanner) GetHosts() []models.HostEntry {
	s.state.Mu.RLock()
	out := slices.Clone(s.state.Hosts)
	s.state.Mu.RUnlock()
	if out == nil {
		return []models.HostEntry{}
	}
	// Worked out on every read, so a change of the list shows at once.
	for i := range out {
		out[i].Excluded = netutil.ExcludedHost(out[i].IP, out[i].MAC)
	}
	return out
}

// GetConflicts returns conflict entries
func (s *Scanner) GetConflicts() []models.ConflictEntry {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if s.state.Conflicts == nil {
		return []models.ConflictEntry{}
	}
	return slices.Clone(s.state.Conflicts)
}

// GetDHCPServers returns detected DHCP servers
func (s *Scanner) GetDHCPServers() []models.DHCPServerJSON {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if s.state.DHCPServers == nil {
		return []models.DHCPServerJSON{}
	}
	return slices.Clone(s.state.DHCPServers)
}

// GetHSRP returns HSRP entries
func (s *Scanner) GetHSRP() []models.HSRPEntry {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if s.state.HSRPEntries == nil {
		return []models.HSRPEntry{}
	}
	return slices.Clone(s.state.HSRPEntries)
}

// GetVRRP returns VRRP entries
func (s *Scanner) GetVRRP() []models.VRRPEntry {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if s.state.VRRPEntries == nil {
		return []models.VRRPEntry{}
	}
	return slices.Clone(s.state.VRRPEntries)
}

// GetLLDP returns LLDP neighbors
func (s *Scanner) GetLLDP() []models.LLDPNeighbor {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if s.state.LLDPNeighbors == nil {
		return []models.LLDPNeighbor{}
	}
	return slices.Clone(s.state.LLDPNeighbors)
}

// GetCDP returns CDP neighbors
func (s *Scanner) GetCDP() []models.CDPNeighbor {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if s.state.CDPNeighbors == nil {
		return []models.CDPNeighbor{}
	}
	return slices.Clone(s.state.CDPNeighbors)
}

// GetHostnames returns hostname entries
func (s *Scanner) GetHostnames() []models.HostnameEntry {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if s.state.Hostnames == nil {
		return []models.HostnameEntry{}
	}
	return slices.Clone(s.state.Hostnames)
}

// GetARPAlerts returns ARP spoof alerts
func (s *Scanner) GetARPAlerts() []models.ARPSpoofAlert {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if s.state.ARPAlerts == nil {
		return []models.ARPSpoofAlert{}
	}
	return slices.Clone(s.state.ARPAlerts)
}

// GetDNSAlerts returns DNS spoof alerts
func (s *Scanner) GetDNSAlerts() []models.DNSSpoofAlert {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if s.state.DNSAlerts == nil {
		return []models.DNSSpoofAlert{}
	}
	return slices.Clone(s.state.DNSAlerts)
}

// GetNDPAlerts returns NDP spoof alerts
func (s *Scanner) GetNDPAlerts() []models.NDPSpoofAlert {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if s.state.NDPAlerts == nil {
		return []models.NDPSpoofAlert{}
	}
	return slices.Clone(s.state.NDPAlerts)
}

// GetDHCPv6Servers returns detected DHCPv6 servers
func (s *Scanner) GetDHCPv6Servers() []models.DHCPv6ServerJSON {
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if s.state.DHCPv6Servers == nil {
		return []models.DHCPv6ServerJSON{}
	}
	return slices.Clone(s.state.DHCPv6Servers)
}

// GetIPMode returns current IP mode
func (s *Scanner) GetIPMode() models.IPMode {
	return s.mode()
}

func (s *Scanner) mode() models.IPMode {
	s.ipModeMu.Lock()
	defer s.ipModeMu.Unlock()
	return s.ipMode
}

// SetIPMode updates the IP mode
func (s *Scanner) SetIPMode(mode models.IPMode) {
	s.ipModeMu.Lock()
	s.ipMode = mode
	s.ipModeMu.Unlock()
	s.state.Mu.Lock()
	s.state.IPMode = mode
	s.state.Mu.Unlock()
}

// GetInterfaces returns available network interfaces
func GetInterfaces(currentIface string) []models.InterfaceInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	var result []models.InterfaceInfo
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if len(iface.HardwareAddr) == 0 {
			continue
		}

		info := models.InterfaceInfo{
			Name:    iface.Name,
			MAC:     iface.HardwareAddr.String(),
			Up:      iface.Flags&net.FlagUp != 0,
			Current: iface.Name == currentIface,
		}

		addrs, err := iface.Addrs()
		if err == nil {
			for _, addr := range addrs {
				if ipnet, ok := addr.(*net.IPNet); ok {
					info.IPs = append(info.IPs, ipnet.IP.String())
				}
			}
		}

		result = append(result, info)
	}
	return result
}

// run executes the full scan pipeline
func (s *Scanner) run(gen uint64, stop, bg <-chan struct{}) {
	me := s.me()
	// Unless the scan phase hands over to background work below, the
	// generation ends with it. A later Start owns the flags; leave them.
	handedOver := false
	defer func() {
		if handedOver {
			return
		}
		s.runMu.Lock()
		if s.gen == gen {
			s.running = false
			s.active = false
		}
		s.runMu.Unlock()
	}()
	stopped := func() bool { return closed(stop) }

	// The run of a replaced generation can start after the run of the one
	// that replaced it; it must not clear what that one found. runMu is held
	// through the clearing so no Start can slip in after the check.
	subs := append(s.snapshotSubnets(), s.snapshotSubnetsV6()...)
	s.runMu.Lock()
	if s.gen != gen {
		s.runMu.Unlock()
		return
	}
	s.clearNames()
	s.unswept()
	s.hostMissMu.Lock()
	s.hostMissCount = make(map[string]int)
	s.hostMissMu.Unlock()

	s.state.Mu.Lock()
	s.emailedARPKeys = make(map[string]time.Time)
	s.emailedNDPKeys = make(map[string]time.Time)
	s.emailedResolvedKeys = make(map[string]time.Time)
	s.emailedFlipKeys = make(map[string]time.Time)
	s.state.Hosts = s.keptSSHLocked(s.state.Hosts, keptExcluded(s.state.Hosts, subs))
	s.state.Conflicts = nil
	s.state.DHCPServers = nil
	s.state.DHCPv6Servers = nil
	s.state.HSRPEntries = nil
	s.state.VRRPEntries = nil
	s.state.LLDPNeighbors = nil
	s.state.CDPNeighbors = nil
	s.state.Hostnames = nil
	s.state.ARPAlerts = nil
	s.state.DNSAlerts = nil
	s.state.NDPAlerts = nil
	s.state.IPMode = s.mode()
	s.state.Mu.Unlock()
	s.runMu.Unlock()

	go s.sameHostLoop(gen, bg)
	// The HSRP/VRRP/LLDP/CDP listeners run for the whole generation, from
	// the start of the scan phase on. The scan phase does not wait for their
	// 30-second capture windows.
	go s.backgroundProtocolListeners(gen, bg)

	// Phase 1: Load OUI (0-5%)
	s.setProgress(gen, "oui_loading", 0, 0)
	if stopped() {
		return
	}

	ouiDB, err := oui.LoadOUI()
	if err != nil {
		logx.Warnf("failed to load OUI: %v", err)
		ouiDB = &oui.OUIDatabase{
			Vendors: make(map[string]string),
		}
	}
	// A scan replaced while it loaded the database leaves the database of
	// the scan that replaced it.
	s.state.Mu.Lock()
	if gen != s.dataGen {
		s.state.Mu.Unlock()
		return
	}
	s.ouiPtr.Store(ouiDB)
	s.state.Mu.Unlock()
	s.fillUnknownVendors(gen)
	// Seed synthetic-identity MACs with real vendor OUIs so cross-subnet probes
	// look like genuine devices rather than software-generated addresses.
	if s.subnetIDs != nil {
		s.subnetIDs.SetOUIPool(ouiDB.OUIPrefixes())
	}
	s.setProgress(gen, "oui_done", 5, len(ouiDB.Vendors))
	if stopped() {
		return
	}
	s.refreshOUI()

	// All phases run in parallel after OUI load
	s.setProgress(gen, "scan_parallel", 10, 0)

	var scanWg sync.WaitGroup
	// listed is done once the ARP and NDP scans have made the host list and
	// the routed subnets are probed. The MAC harvest, a minute a subnet, and
	// the L3 probe after it only add to the list.
	var listed sync.WaitGroup

	// -- ARP Scan (IPv4, parallel branch 1) --
	if s.mode() != models.IPModeIPv6 && me.ip != nil {
		scanWg.Add(1)
		listed.Add(1)
		go func() {
			defer scanWg.Done()
			ctx, cancel := stopContext(stop)
			defer cancel()
			subs := s.takeSubnets(4, gen)
			// Subnets behind a router are probed at L3 from the start, beside
			// the ARP scan: neither needs the other, and they used to wait
			// minutes for it. Secondary ranges on this link wait for it, then
			// have their MACs harvested before the same probe.
			behindRouter, onLink := splitRemote(subs, me.ip, routedSubnets(me.iface.Name))
			var routedWg sync.WaitGroup
			if len(behindRouter) > 0 {
				routedWg.Add(1)
				go func() {
					defer routedWg.Done()
					s.probeRemoteSubnets(ctx, gen, me, behindRouter)
				}()
			}
			arpBegin := time.Now()
			result, err := arpScanFn(ctx, me.iface, me.ip, me.mac, subs, 3*time.Second)
			if err != nil {
				logx.Errorf("ARP scan failed: %v", err)
			} else {
				logx.Infof("ARP scan complete in %v: %d addresses answered",
					time.Since(arpBegin).Round(time.Millisecond), arpAnswered(result))
				s.applyARPScan(ctx, gen, result)
			}
			go func() {
				routedWg.Wait()
				listed.Done()
			}()
			// Remote subnets: discover via L3 probes, never ARP spoofing.
			s.probeRemoteSubnets(ctx, gen, me, onLink)
			routedWg.Wait()
			s.setProgress(gen, "scan_arp_done", 30, len(s.GetHosts()))
		}()
	}

	// -- NDP Scan (IPv6, parallel branch 1b) --
	if s.mode() != models.IPModeIPv4 && (me.ip6 != nil || me.ll6 != nil) {
		scanWg.Add(1)
		listed.Add(1)
		go func() {
			defer scanWg.Done()
			defer listed.Done()
			srcIPv6 := me.ip6
			if srcIPv6 == nil {
				srcIPv6 = me.ll6
			}
			logx.Infof("NDP scan starting (source: %s)", srcIPv6)
			subs := s.takeSubnets(6, gen)
			ctx, cancel := stopContext(stop)
			defer cancel()
			result, err := whileLinkHolds(s, me, stop, func() (*protocol.NDPResult, error) {
				return ndpScanFn(ctx, me.iface, srcIPv6, me.mac, subs, 3*time.Second)
			})
			if errors.Is(err, context.Canceled) {
				return
			}
			if err != nil {
				logx.Errorf("NDP scan failed: %v", err)
				return
			}
			logx.Infof("NDP scan complete: %d hosts found", len(result.Entries))
			s.processNDPResults(gen, result)
			if ctx.Err() == nil {
				s.sweptNow(6, subs)
			}
			s.setProgress(gen, "scan_ndp_done", 35, len(s.GetHosts()))
		}()
	}

	// -- DHCP Detection -> DNS Spoofing Check (IPv4, parallel branch 2) --
	if s.mode() != models.IPModeIPv6 {
		scanWg.Add(1)
		go func() {
			defer scanWg.Done()
			servers, err := protocol.DetectDHCP(me.iface, me.mac, 5*time.Second)
			if err != nil {
				logx.Errorf("DHCP detection failed: %v", err)
				return
			}
			s.processDHCPResults(gen, servers)

			if stopped() {
				return
			}
			// DNS spoofing check immediately after DHCP
			s.checkDNSSpoofing(gen)
		}()
	}

	// -- DHCPv6 Detection (IPv6, parallel branch 2b) --
	if s.mode() != models.IPModeIPv4 && (me.ip6 != nil || me.ll6 != nil) {
		scanWg.Add(1)
		go func() {
			defer scanWg.Done()
			srcIPv6 := me.ll6
			if srcIPv6 == nil {
				srcIPv6 = me.ip6
			}
			servers, err := protocol.DetectDHCPv6(me.iface, me.mac, srcIPv6, 5*time.Second)
			if err != nil {
				logx.Errorf("DHCPv6 detection failed: %v", err)
				return
			}
			s.processDHCPv6Results(gen, servers)
		}()
	}

	// -- Service scan (full port scan -> HTTP title) --
	// It goes on in the background after the scan phase; hosts found from
	// here on are queued for it (addHosts). Only this generation's own, and
	// not once it was stopped: checked under runMu as the hand-over below.
	scanWg.Add(1)
	go func() {
		defer scanWg.Done()
		listed.Wait()
		s.runMu.Lock()
		defer s.runMu.Unlock()
		if s.gen == gen && !stopped() {
			go s.backgroundResolveNotes(gen, bg)
		}
	}()

	scanWg.Wait()

	if stopped() {
		return
	}

	// Hostname resolution after all host discovery is done, but for the
	// hosts of learned subnets, whose names nothing below waits for.
	s.setProgress(gen, "hostname_resolving", 90, s.namedFirst())
	nameCtx, cancelNames := stopContext(stop)
	s.resolveHostnames(nameCtx)
	cancelNames()

	if stopped() {
		return
	}

	// Hand over to background work only if this generation is still the
	// current one and nobody stopped it; checked under runMu so a Stop cannot
	// slip in between and be overwritten by "done".
	s.runMu.Lock()
	defer s.runMu.Unlock()
	if s.gen != gen || stopped() {
		return
	}
	handedOver = true
	s.running = false

	s.setProgress(gen, "scan_done", 100, 0)
	s.state.Mu.Lock()
	s.state.Status = "done"
	s.finishedAt = time.Now()
	took, hostCount := s.finishedAt.Sub(s.startedAt), len(s.state.Hosts)
	s.state.Mu.Unlock()
	logx.Infof("scan complete in %v: %d hosts", took.Round(time.Millisecond), hostCount)

	// Start background listeners
	if s.mode() != models.IPModeIPv6 {
		go s.backgroundARPMonitor(gen, bg)
	}
	if s.mode() != models.IPModeIPv4 {
		go s.backgroundNDPMonitor(gen, bg)
	}
	// Re-verify hosts and conflicts every ~30s in a goroutine of its own,
	// whatever the mode. It used to be started by the ARP monitor, which
	// returns at once when there was no ARP scan (no IPv4 address, or the
	// scan failed), and then IPv6 hosts and alerts were never re-checked.
	go s.reverifyLoop(gen, bg)
}

// arpAnswered is how many addresses answered an ARP scan.
func arpAnswered(result *protocol.ARPResult) int {
	result.Mu.Lock()
	defer result.Mu.Unlock()
	return len(result.Entries)
}

// processARPResults converts ARPResult into Hosts and Conflicts
// All discovered IPs go into Hosts. Only real conflicts (not bonds) go into Conflicts.
// Vendors only an online lookup knows are listed as Unknown and looked up in
// the background, and the mails wait for them.
func (s *Scanner) processARPResults(gen uint64, result *protocol.ARPResult) {
	s.readMachineMACs()
	result.Mu.Lock()
	defer result.Mu.Unlock()
	s.claimSelf(result.Entries)

	var hosts []models.HostEntry
	var conflicts []models.ConflictEntry
	vendors, unknown := s.scanVendors(result.Entries, true)
	db := s.ouiDB()

	for ipStr, macs := range result.Entries {
		ip := net.ParseIP(ipStr)
		subnet := s.findSubnet(ip)

		// First MAC for host entry
		mac := macs[0]
		vendor := vendors[mac.String()]

		// Every IP goes into the host list
		host := models.HostEntry{
			IP:        ipStr,
			MAC:       mac.String(),
			Vendor:    vendor,
			Subnet:    subnet,
			IPVersion: 4,
		}

		// Multiple MACs -> check if bond or real conflict
		if len(macs) > 1 {
			devGroups := netutil.GroupMACsByDevice(macs)
			isBond := len(devGroups) == 1

			var macStrs []string
			var vendorStrs []string
			for _, m := range macs {
				macStrs = append(macStrs, m.String())
				if db != nil {
					vendorStrs = append(vendorStrs, vendors[m.String()])
				}
			}

			if isBond {
				host.IsBond = true
				host.BondMACs = macStrs
				host.BondVendors = vendorStrs
			} else {
				conflicts = append(conflicts, models.ConflictEntry{
					IP:      ipStr,
					MACs:    macStrs,
					Vendors: vendorStrs,
					Subnet:  subnet,
				})
			}
		}

		hosts = append(hosts, host)
	}
	alertHosts := s.notSelf(hosts)
	for _, self := range s.selfHosts(4) {
		if _, found := result.Entries[self.IP]; !found {
			hosts = append(hosts, self)
		}
	}

	// Sort hosts by IP
	ips := make([]string, len(hosts))
	for i, h := range hosts {
		ips[i] = h.IP
	}
	netutil.SortIPStrings(ips)
	ipIndex := make(map[string]int)
	for i, ip := range ips {
		ipIndex[ip] = i
	}
	sorted := make([]models.HostEntry, len(hosts))
	for _, h := range hosts {
		sorted[ipIndex[h.IP]] = h
	}

	s.state.Mu.RLock()
	seenBy := s.sshSeenByLocked(conflicts)
	s.state.Mu.RUnlock()
	unchecked := s.sameHostSync(conflicts, nil, seenBy)
	classifyConflicts(conflicts, sorted, s.isSelfAt)
	// Send alerts for discovered hosts (the scanner itself is not one), and
	// only for genuine conflicts, not VIP/bond/SDN patterns.
	mail := sshChanges{added: alertHosts, conflicts: filterRealConflicts(conflicts)}
	var m *sshMail
	if !s.writeResult(gen, func() {
		s.arpResult = result
		// Preserve hosts from other IP versions (e.g. IPv6 from NDP), and
		// the hosts of routed subnets the L3 probe has listed meanwhile: it
		// runs beside the ARP scan, and those have no MAC to scan for. A
		// host an SSH target sees stays too, and keeps its sources.
		var keep []models.HostEntry
		for _, h := range s.state.Hosts {
			if _, scanned := ipIndex[h.IP]; h.IPVersion != 4 || (!scanned && (h.MAC == "" || netutil.ExcludedHost(h.IP, h.MAC) || len(h.Sources) > 0)) {
				keep = append(keep, h)
			}
		}
		sorted = slices.DeleteFunc(sorted, func(h models.HostEntry) bool { return s.leftScan(h.IP) })
		conflicts = slices.DeleteFunc(conflicts, func(c models.ConflictEntry) bool { return s.leftScan(c.IP) })
		s.carrySourcesLocked(sorted)
		s.state.Hosts = append(keep, sorted...)
		sortHostsByIP(s.state.Hosts)
		prev := s.state.Conflicts
		s.state.Conflicts = conflicts
		s.keepSSHConflictsLocked(prev)
		s.sameHostQueue(unchecked)
		m = s.queueSSHMailLocked(mail)
	}) {
		return
	}
	s.lookupScanVendors(gen, hostIPs(sorted), unknown, m)
}

// applyARPScan puts the result of the scan phase's ARP scan in the host list.
// A scan cut short by Stop has the answers of part of the subnets only, so
// they are added to the list rather than rebuilding it from them.
func (s *Scanner) applyARPScan(ctx context.Context, gen uint64, result *protocol.ARPResult) {
	if ctx.Err() != nil {
		s.mergeARPResult(gen, result)
		return
	}
	s.processARPResults(gen, result)
}

// filterRealConflicts returns only the entries classified as genuine conflicts.
func filterRealConflicts(conflicts []models.ConflictEntry) []models.ConflictEntry {
	var out []models.ConflictEntry
	for _, c := range conflicts {
		if c.Kind == "conflict" {
			out = append(out, c)
		}
	}
	return out
}

// reclassifyAndAlert re-runs conflict classification over the full conflict set
// (cross-IP signals need the whole set) and alerts only for newly-added entries
// that remain genuine conflicts.
func (s *Scanner) reclassifyAndAlert(gen uint64, addedIPs map[string]bool) {
	s.state.Mu.Lock()
	if gen != s.dataGen {
		s.state.Mu.Unlock()
		return
	}
	realAdded := s.reclassifyLocked(addedIPs)
	s.state.Mu.Unlock()
	if len(realAdded) > 0 && s.alertMgr != nil {
		go s.alertMgr.SendConflictAlerts(realAdded)
	}
}

// reclassifyLocked is the classification of reclassifyAndAlert for a caller
// that holds s.state.Mu. It returns the conflicts at addedIPs that remain
// genuine ones.
func (s *Scanner) reclassifyLocked(addedIPs map[string]bool) []models.ConflictEntry {
	s.classifyLocked(s.state.Conflicts, s.state.Hosts)
	var realAdded []models.ConflictEntry
	for _, c := range s.state.Conflicts {
		if addedIPs[c.IP] && c.Kind == "conflict" {
			realAdded = append(realAdded, c)
		}
	}
	return realAdded
}

// processDHCPResults converts DHCPServerInfo to DHCPServerJSON
func (s *Scanner) processDHCPResults(gen uint64, servers []models.DHCPServerInfo) {
	var macs []string
	for _, srv := range servers {
		if srv.ServerMAC != nil {
			macs = append(macs, srv.ServerMAC.String())
		}
	}
	vendors, unknown := s.sshVendors(macs)
	var result []models.DHCPServerJSON
	for _, srv := range servers {
		entry := models.DHCPServerJSON{
			LeaseTime: srv.LeaseTime,
		}
		if srv.ServerIP != nil {
			entry.ServerIP = srv.ServerIP.String()
		}
		if srv.ServerMAC != nil {
			entry.ServerMAC = srv.ServerMAC.String()
			if s.ouiDB() != nil {
				entry.Vendor = vendors[entry.ServerMAC]
			}
		}
		if srv.OfferedIP != nil {
			entry.OfferedIP = srv.OfferedIP.String()
		}
		if srv.SubnetMask != nil {
			entry.SubnetMask = net.IP(srv.SubnetMask).String()
		}
		if srv.Router != nil {
			entry.Router = srv.Router.String()
		}
		for _, dns := range srv.DNS {
			entry.DNS = append(entry.DNS, dns.String())
		}
		result = append(result, entry)
	}

	// Send alerts for detected DHCP servers, once their vendors are known.
	var m *sshMail
	if !s.writeResult(gen, func() {
		s.state.DHCPServers = result
		// The mail waits outside the lock while the list is written.
		m = s.queueSSHMailLocked(sshChanges{dhcp: slices.Clone(result)})
	}) {
		return
	}
	s.lookupScanVendors(gen, nil, unknown, m)
}

// lookupNames resolves DNS PTR for the discovered hosts.
// Safe to call concurrently from multiple goroutines - only resolves
// IPs not yet in hostnameMap and merges results.
// Also shares hostnames across IPv4/IPv6 hosts with the same MAC.
// hostnameRetry is how long an IP whose name lookup came back empty is left
// alone before lookupNames asks again.
var hostnameRetry = 10 * time.Minute

// resolveHostnamesFn is the network lookup lookupNames uses; tests
// replace it so they send nothing.
var resolveHostnamesFn = hostname.ResolveHostnames

// resolveNotesStreamFn is the connect-scan service probe resolveNotes uses
// when it cannot SYN-scan; tests replace it so they send nothing.
var resolveNotesStreamFn = hostname.ResolveNotesStream

// synScanIPv4Fn is the SYN scan resolveNotes uses for IPv4 hosts; tests
// replace it so they send nothing.
var synScanIPv4Fn = protocol.SYNScanIPv4

// synScanIPv6Fn is the SYN scan resolveNotes uses for IPv6 hosts; tests
// replace it so they send nothing.
var synScanIPv6Fn = protocol.SYNScanIPv6

// probeServicesFn, when set, is run in place of the service probe on the
// open ports each SYN scan step found on a host; tests set it so they send
// nothing. Unset, each host gets a hostname.ServiceProbe, which keeps what
// the earlier steps found.
var probeServicesFn func(ip string, openPorts []int, bg <-chan struct{}) (note, name string)

// newHostProbe returns the service probe of one service scan for ip.
func newHostProbe(ip string) func(openPorts []int, bg <-chan struct{}) (note, name string) {
	if fn := probeServicesFn; fn != nil {
		return func(openPorts []int, bg <-chan struct{}) (string, string) { return fn(ip, openPorts, bg) }
	}
	return hostname.NewServiceProbe(ip).Probe
}

// The captures and probes of the ARP and NDP watches and the re-check;
// tests replace them so they capture and send nothing.
var (
	monitorARPFn    = protocol.MonitorARP
	monitorNDPFn    = protocol.MonitorNDP
	probeIPsFn      = protocol.ProbeIPs
	l3ProbeIPsFn    = protocol.L3ProbeIPs
	reprobeRemoteFn = protocol.ReprobeRemoteIPs
	ndpScanFromFn   = protocol.NDPScanFrom
	ndpScanFn       = protocol.NDPScan
	arpScanFn       = protocol.ARPScan
)

// clearNames drops every cached name, so a new scan names every host anew:
// the cache could hold the name of a device that has since left an address
// to another. What a lookup still out finds is not put into the new cache.
func (s *Scanner) clearNames() {
	s.hostnameMu.Lock()
	s.hostnameMap = make(map[string]string)
	s.certNames = make(map[string]string)
	s.hostnameMiss = make(map[string]time.Time)
	s.nameClock++
	s.namesCleared = s.nameClock
	s.hostnameMu.Unlock()
}

// nameLookupBeginLocked marks a name lookup or service probe as out and
// returns the clock it started at, for forgotSinceLocked and
// staleNameLocked. nameLookupEnd must follow. The caller holds hostnameMu
// for writing.
func (s *Scanner) nameLookupBeginLocked() uint64 {
	s.nameLookups[s.nameClock]++
	return s.nameClock
}

// nameLookupEnd marks the lookup that started at start as done, and drops
// the forget marks no lookup still out is older than.
func (s *Scanner) nameLookupEnd(start uint64) {
	s.hostnameMu.Lock()
	defer s.hostnameMu.Unlock()
	if s.nameLookups[start]--; s.nameLookups[start] <= 0 {
		delete(s.nameLookups, start)
	}
	if len(s.nameLookups) == 0 {
		clear(s.nameGen)
		return
	}
	oldest := uint64(math.MaxUint64)
	for at := range s.nameLookups {
		oldest = min(oldest, at)
	}
	for ip, at := range s.nameGen {
		if at <= oldest {
			delete(s.nameGen, ip)
		}
	}
}

// forgotSinceLocked reports whether ip was forgotten after a lookup that
// started at start. The caller holds hostnameMu.
func (s *Scanner) forgotSinceLocked(ip string, start uint64) bool {
	return s.nameGen[ip] > start
}

// staleNameLocked reports whether what a lookup that started at start found
// for ip is to be dropped: ip was forgotten or the names were cleared since.
// The caller holds hostnameMu.
func (s *Scanner) staleNameLocked(ip string, start uint64) bool {
	return s.namesCleared > start || s.forgotSinceLocked(ip, start)
}

// lookupNames is described above hostnameRetry. It asks the hosts outside the
// learned subnets, or with learned a batch of those in them, and returns how
// many of the latter are left to ask. began is when the lookup these hosts
// are asked in began. In IPv6-only mode it first ARP-scans the IPv4 subnets
// for hosts to take part beside those in the list, and returns them; that
// scan sends nothing once ctx is done. With learned they are given in extra.
func (s *Scanner) lookupNames(ctx context.Context, learned bool, began time.Time, extra []models.HostEntry) (left int, extraHosts []models.HostEntry) {
	// The lookup starts with the snapshot, so a host whose address passes
	// to another device after it is told apart.
	s.state.Mu.RLock()
	hostsCopy := make([]models.HostEntry, len(s.state.Hosts))
	copy(hostsCopy, s.state.Hosts)
	s.hostnameMu.Lock()
	start := s.nameLookupBeginLocked()
	s.hostnameMu.Unlock()
	s.state.Mu.RUnlock()
	defer s.nameLookupEnd(start)

	// In IPv6-only mode, do an internal ARP scan to obtain IPv4->MAC mappings.
	// Hostnames resolved from IPv4 will be shared to IPv6 hosts via MAC matching.
	if !learned && s.mode() == models.IPModeIPv6 {
		extra = s.arpForHostnames(ctx)
	}
	hostsCopy = append(hostsCopy, extra...)
	own := make(map[string]bool, len(extra)) // on the interface's own subnets
	for _, h := range extra {
		own[h.IP] = true
	}

	// Only resolve IPs we haven't resolved yet, and not ones that came back
	// empty a short while ago.
	now := time.Now()
	var ips []string
	missed := make(map[string]bool)
	seen := make(map[string]bool)
	s.hostnameMu.RLock()
	for _, h := range hostsCopy {
		if seen[h.IP] {
			continue
		}
		seen[h.IP] = true
		if _, ok := s.hostnameMap[h.IP]; ok {
			continue
		}
		if t, ok := s.hostnameMiss[h.IP]; ok {
			if began.Sub(t) < hostnameRetry {
				continue
			}
			missed[h.IP] = true
		}
		ips = append(ips, h.IP)
	}
	s.hostnameMu.RUnlock()
	ips, rest, left := s.noteOrder().nameTargets(ips, own, missed, learned)

	if len(ips) > 0 {
		entries := resolveHostnamesFn(ctx, ips)
		cut := ctx.Err() != nil

		// Merge into hostname map, leaving out addresses forgotten while
		// the lookup was out: it named the device that was there before.
		// After clearNames the cache belongs to a new scan.
		s.hostnameMu.Lock()
		found := make(map[string]bool, len(entries))
		for _, e := range entries {
			if s.staleNameLocked(e.IP, start) {
				continue
			}
			s.hostnameMap[e.IP] = e.Hostname
			found[e.IP] = true
		}
		for _, ip := range ips {
			if s.staleNameLocked(ip, start) {
				continue
			}
			if found[ip] {
				delete(s.hostnameMiss, ip)
			} else if !cut { // a lookup cut short may not have asked it
				s.hostnameMiss[ip] = now
			}
		}
		s.hostnameMu.Unlock()
	}

	// Collect hostnames from LLDP SysName / CDP DeviceID by MAC
	s.state.Mu.RLock()
	macProtoName := make(map[string]string)
	for _, e := range s.state.LLDPNeighbors {
		if e.SysName != "" && e.SourceMAC != "" {
			macProtoName[strings.ToLower(e.SourceMAC)] = e.SysName
		}
	}
	for _, e := range s.state.CDPNeighbors {
		if e.DeviceID != "" && e.SourceMAC != "" {
			mac := strings.ToLower(e.SourceMAC)
			if _, exists := macProtoName[mac]; !exists {
				macProtoName[mac] = e.DeviceID
			}
		}
	}
	s.state.Mu.RUnlock()

	// Share hostnames across hosts with same MAC (IPv4 <-> IPv6)
	// Also fill from LLDP/CDP names. A host forgotten since the snapshot
	// has the old device's MAC there and takes no part.
	s.hostnameMu.Lock()
	macHostname := make(map[string]string)
	// First pass: collect known hostnames per MAC
	for _, h := range hostsCopy {
		if s.staleNameLocked(h.IP, start) {
			continue
		}
		if hn, ok := s.hostnameMap[h.IP]; ok && hn != "" {
			mac := strings.ToLower(h.MAC)
			if mac != "" {
				macHostname[mac] = hn
			}
		}
	}
	// Merge LLDP/CDP names (don't override existing hostnames)
	for mac, name := range macProtoName {
		if _, exists := macHostname[mac]; !exists {
			macHostname[mac] = name
		}
	}
	// Second pass: fill missing hostnames from MAC match. A host still to be
	// asked may have a name of its own.
	for _, h := range hostsCopy {
		if rest[h.IP] || s.staleNameLocked(h.IP, start) {
			continue
		}
		if hn, ok := s.hostnameMap[h.IP]; (!ok || hn == "") && h.MAC != "" {
			mac := strings.ToLower(h.MAC)
			if shared, found := macHostname[mac]; found {
				s.hostnameMap[h.IP] = shared
			}
		}
	}
	s.hostnameMu.Unlock()

	// Update all hosts and conflicts with hostnames
	s.state.Mu.Lock()
	s.hostnameMu.RLock()
	for i := range s.state.Hosts {
		if hn, ok := s.hostnameMap[s.state.Hosts[i].IP]; ok {
			s.state.Hosts[i].Hostname = hn
		} else if cur := s.state.Hosts[i].Hostname; cur == "" || cur == s.sshNameLocked(s.state.Hosts[i]) {
			// A certificate name, then a name an SSH target heard.
			if cert := s.certNames[s.state.Hosts[i].IP]; cert != "" {
				s.state.Hosts[i].Hostname = cert
			} else if cur == "" {
				s.state.Hosts[i].Hostname = s.sshNameLocked(s.state.Hosts[i])
			}
		}
	}
	for i := range s.state.Conflicts {
		if hn, ok := s.hostnameMap[s.state.Conflicts[i].IP]; ok {
			s.state.Conflicts[i].Hostname = hn
		}
	}
	// Rebuild full Hostnames list from map
	s.state.Hostnames = nil
	for ip, hn := range s.hostnameMap {
		s.state.Hostnames = append(s.state.Hostnames, models.HostnameEntry{IP: ip, Hostname: hn})
	}
	s.hostnameMu.RUnlock()
	s.state.Mu.Unlock()
	return left, extra
}

// resolveWatchNames looks up the names of the hosts the ARP and NDP watches
// added, in the background: the lookups can take minutes on many silent
// hosts, and the watch that found them must go on watching meanwhile.
func (s *Scanner) resolveWatchNames() {
	s.watchNames.request(&s.nameJobs, s.liveStop(), nil, func(ctx context.Context, _ []models.HostEntry) {
		s.resolveHostnames(ctx)
	})
}

// backgroundResolveNotes runs a full port scan + HTTP title probe in background
// for generation gen: first on every host the ARP and NDP scans and the probe
// of the routed subnets have listed, then on each host added after that (the
// MAC harvest, passive ARP/NDP, the sweep of a newly seen subnet,
// re-verification), as addHosts queues them. Its counters and notes are
// written only while gen is still the note scan's generation. Results are
// applied incrementally as they are discovered.
func (s *Scanner) backgroundResolveNotes(gen uint64, bg <-chan struct{}) {
	// Open the queue before taking the host snapshot, so a host added in
	// between is queued rather than missed; scanned drops the repeat.
	sig := make(chan struct{}, 1)
	s.noteScanMu.Lock()
	if s.noteScanGen != gen {
		s.noteScanMu.Unlock()
		return
	}
	s.noteQueue = nil
	s.noteQueueSig = sig
	s.noteScanRunning = true
	s.noteScanMu.Unlock()
	defer func() {
		s.noteScanMu.Lock()
		if s.noteScanGen == gen {
			s.noteQueue = nil
			s.noteQueueSig = nil
			s.noteScanRunning = false
		}
		s.noteScanMu.Unlock()
	}()
	// The scan counts as running from the time it takes hosts from the
	// queue until it is done with them, and GetStatus counts the time they
	// wait there too: it is not complete in between.
	idle := func() {
		s.noteScanMu.Lock()
		if s.noteScanGen == gen {
			s.noteScanRunning = false
		}
		s.noteScanMu.Unlock()
	}

	s.state.Mu.RLock()
	hosts := append([]models.HostEntry(nil), s.state.Hosts...)
	s.state.Mu.RUnlock()

	bgStopped := func() bool {
		select {
		case <-bg:
			return true
		default:
			return false
		}
	}

	scanned := make(map[string]bool)
	line := newProbeLine()
	queuedFirst := func() []string { return s.scanQueuedFirst(gen, bg, line, scanned) }
	v4ips, v6ips := s.noteTargets(hosts, scanned)
	retry := s.resolveNotesAnd(gen, bg, line, v4ips, v6ips, queuedFirst)
	for _, ip := range retry {
		delete(scanned, ip)
	}
	idle()

	for {
		select {
		case <-bg:
			return
		case <-sig:
		}
		// Hosts tend to turn up in bursts (a new subnet's sweep, a device
		// coming up on several addresses): gather them for a moment so one
		// SYN scan covers the lot.
		select {
		case <-bg:
			return
		case <-time.After(noteQueueDelay):
		}
		s.noteScanMu.Lock()
		if s.noteScanGen != gen {
			s.noteScanMu.Unlock()
			return
		}
		queued := s.noteQueue
		s.noteQueue = nil
		s.noteScanRunning = true
		for ip := range s.noteForget {
			delete(scanned, ip)
		}
		s.noteForget = nil
		s.noteScanMu.Unlock()
		if bgStopped() {
			return
		}
		// Hosts the SYN scan could not reach last time are tried again
		// with this pass.
		queued = append(queued, s.hostsAt(retry)...)
		v4ips, v6ips = s.noteTargets(queued, scanned)
		retry = s.resolveNotesAnd(gen, bg, line, v4ips, v6ips, queuedFirst)
		for _, ip := range retry {
			delete(scanned, ip)
		}
		idle()
	}
}

// hostsAt returns the known hosts at ips.
func (s *Scanner) hostsAt(ips []string) []models.HostEntry {
	if len(ips) == 0 {
		return nil
	}
	want := make(map[string]bool, len(ips))
	for _, ip := range ips {
		want[ip] = true
	}
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	var out []models.HostEntry
	for _, h := range s.state.Hosts {
		if want[h.IP] {
			out = append(out, h)
		}
	}
	return out
}

// synScanMissed splits batch into the hosts a SYN scan that returned err
// covered and those it sent nothing to.
func synScanMissed(batch []string, err error) (covered, missed []string) {
	if err == nil {
		return batch, nil
	}
	var se *protocol.SYNScanError
	if !errors.As(err, &se) {
		return nil, batch
	}
	failed := make(map[string]bool, len(se.Hosts))
	for _, ip := range se.Hosts {
		failed[ip] = true
	}
	for _, ip := range batch {
		if failed[ip] {
			missed = append(missed, ip)
		} else {
			covered = append(covered, ip)
		}
	}
	return covered, missed
}

// forgetHosts drops what is known about the device at each of ips: its
// cached hostname, its certificate name, its open ports and the mark that
// its services were scanned, and marks it forgotten so a lookup or probe
// still out drops what it finds. It is called
// when an address is taken by another device or its host is removed, so the
// device found there next is named and service-scanned anew instead of
// showing the old one's. The caller holds s.state.Mu.
func (s *Scanner) forgetHosts(ips []string) {
	if len(ips) == 0 {
		return
	}
	s.hostnameMu.Lock()
	s.nameClock++
	for _, ip := range ips {
		delete(s.hostnameMap, ip)
		delete(s.hostnameMiss, ip)
		delete(s.certNames, ip)
		if len(s.nameLookups) > 0 {
			s.nameGen[ip] = s.nameClock
		}
	}
	// Lock order hostnameMu, then sameHost.mu, as resolveNotes takes them
	// to record open ports.
	s.sameHost.mu.Lock()
	for _, ip := range ips {
		delete(s.sameHost.openPorts, ip)
	}
	s.sameHost.mu.Unlock()
	s.hostnameMu.Unlock()
	s.noteScanMu.Lock()
	// The marks are for a note scan that takes queued hosts. The next one
	// starts with nothing marked scanned, so without one they are not kept.
	if s.noteQueueSig == nil {
		s.noteScanMu.Unlock()
		return
	}
	if s.noteForget == nil {
		s.noteForget = make(map[string]bool)
	}
	for _, ip := range ips {
		s.noteForget[ip] = true
	}
	s.noteScanMu.Unlock()
}

// noteQueueDelay is how long the note scan waits after a host is queued
// before scanning, to take the hosts that arrive with it in the same pass.
var noteQueueDelay = 5 * time.Second

// queueNoteScan hands hosts that were just added to the running note scan.
// It does nothing before the note scan has started (it then takes them from
// its snapshot) or after Stop. Callers hold state.Mu, so the lock
// order state.Mu, then noteScanMu, is kept.
func (s *Scanner) queueNoteScan(hosts []models.HostEntry) {
	if len(hosts) == 0 {
		return
	}
	s.noteScanMu.Lock()
	defer s.noteScanMu.Unlock()
	if s.noteQueueSig == nil {
		return
	}
	s.noteQueue = append(s.noteQueue, hosts...)
	select {
	case s.noteQueueSig <- struct{}{}:
	default:
	}
}

// noteTargets picks the hosts of hosts still to be service-scanned, split by
// IP version, and marks them in scanned.
func (s *Scanner) noteTargets(hosts []models.HostEntry, scanned map[string]bool) (v4ips, v6ips []string) {
	var picked []models.HostEntry
	var ips []net.IP
	for _, h := range hosts {
		// The scanner's own ports are not probed: it would only be
		// talking to itself.
		if h.Note != "" || scanned[h.IP] || s.isSelf(h.IP) {
			continue
		}
		ip := net.ParseIP(h.IP)
		// Gateways are left out of the 1-65535 sweep: 65535 SYNs in a few
		// seconds land on the router's control plane, where policing (CoPP)
		// can drop the routing protocols' own packets with them.
		if ip != nil && netutil.IsGateway(ip) {
			continue
		}
		scanned[h.IP] = true
		picked = append(picked, h)
		ips = append(ips, ip)
	}
	// A host the kernel routes out of another interface (a VPN tunnel taking
	// the default route) is not on the scanned network, and the sweep would
	// only load that interface. It is not marked scanned, so it is looked at
	// again if it turns up once more.
	_, off, via := netutil.FilterOffInterface(ips)
	skip := make(map[string]bool, len(off))
	if len(off) > 0 {
		names := make([]string, 0, 5)
		for _, ip := range off {
			skip[ip.String()] = true
			if len(names) < 5 {
				names = append(names, ip.String())
			}
		}
		more := ""
		if len(off) > len(names) {
			more = " ..."
		}
		logx.Infof("service scan skips %d hosts routed out of %s, not %s: %s%s",
			len(off), via, netutil.ScanInterface(), strings.Join(names, ", "), more)
	}
	for i, h := range picked {
		if ips[i] != nil && skip[ips[i].String()] {
			delete(scanned, h.IP)
			continue
		}
		if h.IPVersion == 4 {
			v4ips = append(v4ips, h.IP)
		} else {
			v6ips = append(v6ips, h.IP)
		}
	}
	return v4ips, v6ips
}

// resolveNotes service-scans one set of hosts for generation gen, adding
// them to the note scan's counters. It returns the hosts the SYN scan could
// not send to, which were not scanned and are left for a later pass.
func (s *Scanner) resolveNotes(gen uint64, bg <-chan struct{}, v4ips, v6ips []string) (retry []string) {
	return s.resolveNotesAnd(gen, bg, newProbeLine(), v4ips, v6ips, func() []string { return nil })
}

// resolveNotesAnd is resolveNotes that runs between before each batch of the
// other ports and between two steps of the common ones, and adds the hosts it
// returns to its own. between may scan other hosts with resolveNotesAnd. The
// hosts of the subnets set to be scanned go before those of learned ones
// (noteOrder). The service probes run in line, beside the SYN scan of the
// next hosts, and have all ended when it returns.
func (s *Scanner) resolveNotesAnd(gen uint64, bg <-chan struct{}, line *probeLine, v4ips, v6ips []string, between func() (retry []string)) (retry []string) {
	me := s.me()
	totalIPs := len(v4ips) + len(v6ips)
	if totalIPs == 0 {
		return nil
	}
	total6 := len(v6ips)
	order := s.noteOrder()
	v4ips, first4 := order.arrange(v4ips, nil)
	v6ips, first6 := order.arrange(v6ips, nil)

	s.noteScanMu.Lock()
	outer := s.noteScanRunning // the pass this one runs in between of
	if s.noteScanGen == gen {
		s.noteScanTotal += totalIPs
		s.noteScanRunning = true
	}
	s.noteScanMu.Unlock()

	// A probe answered by the device at an address before it was forgotten
	// (forgetHosts) describes that device, not the one there now.
	s.hostnameMu.Lock()
	since := s.nameLookupBeginLocked()
	s.hostnameMu.Unlock()
	defer s.nameLookupEnd(since)

	// Lock order state.Mu, then noteScanMu, as GetStatus takes them.
	setNote := func(ip, note, name string) {
		s.state.Mu.Lock()
		s.noteScanMu.RLock()
		current := s.noteScanGen == gen
		s.noteScanMu.RUnlock()
		defer s.state.Mu.Unlock()
		if !current {
			return
		}
		s.hostnameMu.RLock()
		forgotten := s.staleNameLocked(ip, since)
		s.hostnameMu.RUnlock()
		if forgotten {
			return
		}
		s.setNoteLocked(ip, note, name)
	}
	incDone := func() {
		s.noteScanMu.Lock()
		if s.noteScanGen == gen {
			s.noteScanDone++
		}
		s.noteScanMu.Unlock()
	}
	// The hosts counted as done with their common ports, and those the SYN
	// scan of the other ports could not send to, which are not to count.
	// Under noteScanMu.
	commonCounted, uncounted := make(map[string]bool), make(map[string]bool)
	incCommon := func(ip string) {
		s.noteScanMu.Lock()
		if s.noteScanGen == gen && !uncounted[ip] {
			s.noteScanCommon++
			commonCounted[ip] = true
		}
		s.noteScanMu.Unlock()
	}
	// A connect scan has no step of its own for the common ports: a host
	// is done with them when it is done.
	incBoth := func() {
		s.noteScanMu.Lock()
		if s.noteScanGen == gen {
			s.noteScanDone++
			s.noteScanCommon++
		}
		s.noteScanMu.Unlock()
	}

	bgStopped := func() bool {
		select {
		case <-bg:
			return true
		default:
			return false
		}
	}

	// ahead, when set, runs before the first batch of learned hosts only.
	var ahead func()

	begin := time.Now()
	var pass noteScanLog
	if me.ip != nil {
		pass.expect(noteBatches(len(v4ips)))
	}
	if me.ip6 != nil || me.ll6 != nil {
		pass.expect(noteBatches(len(v6ips)))
	}

	// A host the SYN scan could not send to is not scanned: nothing is
	// recorded or probed for it, it is taken back out of the progress total
	// (a later pass that tries it again adds it anew), and it is returned
	// to be tried again. One counted as done with its common ports is taken
	// back out of that count too.
	var synMissed int
	var synErr error
	synFailed := func(missed []string, err error) {
		retry = append(retry, missed...)
		synMissed += len(missed)
		if synErr == nil {
			synErr = err
		}
		s.noteScanMu.Lock()
		if s.noteScanGen == gen {
			s.noteScanTotal -= len(missed)
			for _, ip := range missed {
				uncounted[ip] = true
				if commonCounted[ip] {
					s.noteScanCommon--
				}
			}
		}
		s.noteScanMu.Unlock()
	}
	// warnSYN logs the hosts of one IP version the SYN scan could not send
	// to, and returns how many there were.
	warnSYN := func(family string, total int) int {
		n := synMissed
		if synErr != nil {
			logx.Warnf("SYN scan could not run for %d of %d %s hosts, left for the next pass: %v", synMissed, total, family, synErr)
		}
		synMissed, synErr = 0, nil
		return n
	}
	var missed4, missed6 int
	neighWait := neighWaiter{line: line}
	probesOut := passProbes{line: line}

	// addProbes puts the probes of hosts on their ports in open in the line,
	// and has done called for each host whose turn came before a stop.
	probes := make(map[string]func([]int, <-chan struct{}) (string, string), totalIPs)
	addProbes := func(part *scanClock, hosts []string, open map[string][]int, done func(ip string)) {
		jobs := make([]probeJob, len(hosts))
		for i, ip := range hosts {
			ports, probe := open[ip], probes[ip]
			release := func() {}
			if len(ports) > 0 {
				release = netutil.HoldNeighbors(net.ParseIP(ip))
			}
			jobs[i] = probeJob{ip: ip, connects: len(ports) > 0, run: func() {
				defer release()
				if bgStopped() {
					return
				}
				if len(ports) > 0 {
					part.change(0, 1)
					pass.clock.change(0, 1)
					netutil.RefillNeighbor(net.ParseIP(ip), netutil.ScanInterface())
					note, name := probe(ports, bg)
					part.change(0, -1)
					pass.clock.change(0, -1)
					if note != "" || name != "" {
						setNote(ip, note, name)
					}
				}
				done(ip)
			}}
		}
		probesOut.add(jobs)
	}

	// synSteps service-scans the hosts of one IP version in two SYN scan
	// steps. The common ports of every host go first, and the hosts are
	// probed on what it found, so the first notes show up after a short scan
	// rather than after every port of a batch. They go in one scan, or in as
	// many as the kernel's neighbour table has room for. The other ports
	// then go batch by batch, and a host is probed only on the ports that
	// step newly found. Every port of every host is sent once. Only the
	// hosts the first step reached go on to the second. The open ports of
	// IPv4 hosts are recorded after each step. The probes of one SYN scan
	// run while the next goes on, and the one after that waits for them.
	synSteps := func(version int, ips []string, syn func(targets []net.IP, ports []int) (map[string][]int, error)) {
		if bgStopped() {
			return
		}
		record := func(hosts []string, open map[string][]int) {
			if version != 4 {
				return
			}
			// Under hostnameMu, so that no forget falls between the check
			// and the write.
			s.hostnameMu.RLock()
			kept := slices.DeleteFunc(slices.Clone(hosts), func(ip string) bool { return s.forgotSinceLocked(ip, since) })
			s.noteOpenPorts(kept, open)
			s.hostnameMu.RUnlock()
		}
		var reached []string
		topOpen := make(map[string][]int)
		timed := func(part *scanClock, targets []string, ports []int) (map[string][]int, error) {
			part.change(1, 0)
			pass.clock.change(1, 0)
			defer part.change(-1, 0)
			defer pass.clock.change(-1, 0)
			return syn(parseIPs(targets), ports)
		}
		common := new(scanClock)
		for start := 0; start < len(ips) && !bgStopped(); {
			if start > 0 {
				if retry = append(retry, between()...); bgStopped() {
					break
				}
			}
			probesOut.makeRoom()
			n := neighWait.room(ips[start:], bg)
			if n == 0 || bgStopped() {
				break
			}
			step := ips[start : start+n]
			start += len(step)
			open, err := timed(common, step, hostname.TopPorts())
			covered, missed := synScanMissed(step, err)
			if len(missed) > 0 {
				synFailed(missed, err)
			}
			record(covered, open)
			for _, ip := range covered {
				probes[ip] = newHostProbe(ip)
			}
			maps.Copy(topOpen, open)
			reached = append(reached, covered...)
			addProbes(common, covered, open, incCommon)
		}
		pass.expect(noteBatches(len(reached)) - noteBatches(len(ips)))
		hosts, open := len(reached), openCount(reached, topOpen)
		probesOut.then(func() { pass.commonDone(version, hosts, open, common) })

		rest := hostname.RemainingPorts()
		reached, first := order.arrange(reached, topOpen)
		var batch []string
		for start := 0; start < len(reached) && !bgStopped(); start += len(batch) {
			if run := ahead; run != nil && start >= first {
				ahead = nil
				run()
			}
			if retry = append(retry, between()...); bgStopped() {
				break
			}
			batch = reached[start:min(start+noteBatchSize, len(reached))]
			probesOut.makeRoom()
			n := neighWait.room(batch, bg)
			if n == 0 || bgStopped() {
				break
			}
			pass.expect(1 + noteBatches(len(reached)-start-n) - noteBatches(len(reached)-start))
			batch = batch[:n]
			part := new(scanClock)
			openMap, err := timed(part, batch, rest)
			covered, missed := synScanMissed(batch, err)
			if len(missed) > 0 {
				synFailed(missed, err)
			}
			found := make(map[string][]int, len(covered))
			all := make(map[string][]int, len(covered))
			for _, ip := range covered {
				for _, p := range openMap[ip] {
					if !slices.Contains(topOpen[ip], p) {
						found[ip] = append(found[ip], p)
					}
				}
				if ports := slices.Concat(topOpen[ip], found[ip]); len(ports) > 0 {
					all[ip] = slices.Sorted(slices.Values(ports))
				}
			}
			record(covered, all)
			addProbes(part, covered, found, func(string) { incDone() })
			probesOut.then(func() { pass.batchDone(version, len(covered), openCount(covered, all), part) })
		}
	}

	// synGroups is synSteps for hosts of which the first ones are outside the
	// learned subnets. When their common ports take more than one step, each
	// of which waits for the one before, the learned hosts come after every
	// port of the others.
	synGroups := func(version int, ips []string, first int, syn func(targets []net.IP, ports []int) (map[string][]int, error)) {
		if first == 0 || first == len(ips) || neighWait.now(parseIPs(ips)) >= len(ips) {
			synSteps(version, ips, syn)
			return
		}
		pass.expect(noteBatches(first) + noteBatches(len(ips)-first) - noteBatches(len(ips)))
		synSteps(version, ips[:first], syn)
		if run := ahead; run != nil && !bgStopped() {
			ahead = nil
			run()
		}
		if !bgStopped() {
			retry = append(retry, between()...)
		}
		synSteps(version, ips[first:], syn)
	}

	syn6 := func(targets []net.IP, ports []int) (map[string][]int, error) {
		return whileLinkHolds(s, me, bg, func() (map[string][]int, error) {
			return synScanIPv6Fn(me.iface, me.ip6, me.ll6, targets, ports, 3*time.Second, bg)
		})
	}
	// The IPv6 hosts of the subnets set to be scanned do not wait for the
	// IPv4 hosts of learned ones.
	if first6 > 0 && (me.ip6 != nil || me.ll6 != nil) {
		ahead = func() {
			missed, err := synMissed, synErr
			synMissed, synErr = 0, nil
			pass.expect(noteBatches(first6) + noteBatches(len(v6ips)-first6) - noteBatches(len(v6ips)))
			synSteps(6, v6ips[:first6], syn6)
			missed6 = warnSYN("IPv6", first6)
			v6ips, first6 = v6ips[first6:], 0
			synMissed, synErr = missed, err
		}
	}

	// Phase 1: IPv4 hosts. A fast SYN scan finds open ports across all hosts at
	// once (no per-port connect timeout), then each host's open ports are probed
	// for HTTP/HTTPS/DB services. Falls back to connect scanning when the
	// interface has no IPv4 address.
	if len(v4ips) > 0 && me.ip != nil {
		synGroups(4, v4ips, first4, func(targets []net.IP, ports []int) (map[string][]int, error) {
			return whileLinkHolds(s, me, bg, func() (map[string][]int, error) {
				return synScanIPv4Fn(me.iface, me.ip, targets, ports, 3*time.Second, bg)
			})
		})
		missed4 = warnSYN("IPv4", len(v4ips))
	} else if len(v4ips) > 0 {
		line.drain() // a connect scan probes with workers of its own
		connectBegin := time.Now()
		resolveNotesStreamFn(v4ips, bg, setNote, incBoth)
		pass.connect += time.Since(connectBegin)
	}

	// Phase 2: IPv6 hosts, same two steps as IPv4. Link-local targets are probed
	// from our link-local address and global ones from the global address, so the
	// scan runs whenever the interface has either. Falls back to connect scanning
	// when it has neither.
	ahead = nil
	if len(v6ips) > 0 && (me.ip6 != nil || me.ll6 != nil) {
		synGroups(6, v6ips, first6, syn6)
		missed6 += warnSYN("IPv6", len(v6ips))
	} else if len(v6ips) > 0 {
		line.drain() // a connect scan probes with workers of its own
		connectBegin := time.Now()
		resolveNotesStreamFn(v6ips, bg, setNote, incBoth)
		pass.connect += time.Since(connectBegin)
	}
	probesOut.wait()
	pass.complete(len(v4ips)-missed4, total6-missed6, time.Since(begin), bgStopped())

	s.noteScanMu.Lock()
	if s.noteScanGen == gen {
		s.noteScanRunning = outer
	}
	s.noteScanMu.Unlock()
	return retry
}

// noteBatchSize is how many hosts resolveNotes SYN-scans at once.
const noteBatchSize = 128

// noteBatchInfoMax is the most batches a service scan pass logs one line
// each for at info. A pass with more logs its batches at debug, and only
// its total at info. Replaced in tests.
var noteBatchInfoMax = 8

// Replaced in tests.
var (
	neighborRoomsFn = netutil.NeighborRooms
	dropIdleFn      = netutil.DropIdleNeighbors
)

// The kernel keeps an entry of its neighbour table for up to 45 seconds
// after the host last answered (1.5 times base_reachable_time) and 5 more,
// and a connection to the host that is still closing renews it once. A wait
// for room that takes longer waits for something else than the hosts scanned
// before.
var (
	neighWaitMax  = 2 * time.Minute
	neighWaitPoll = time.Second
)

// neighWaiter holds the hosts of one service scan pass back until the
// kernel's neighbour table has room for them: a SYN to a host the full table
// cannot take in is dropped.
type neighWaiter struct {
	line   *probeLine
	gaveUp bool
}

// now returns how many of addrs, from the front, the table has room for
// beside the hosts the service probes in the line connect to: a probe takes
// an entry again when the kernel has dropped the one the SYN scan left.
func (w *neighWaiter) now(addrs []net.IP) int {
	n, _, _ := w.beside(addrs)
	return n
}

// beside also returns how many of addrs there is room for at most however
// long it waits, which is once the probes have ended, and the number of hosts
// these connect to. The entries the scan has added and no longer uses make
// way first.
func (w *neighWaiter) beside(addrs []net.IP) (n, most, probed int) {
	var others []net.IP
	if w.line != nil && len(addrs) > 0 {
		others = w.line.toConnect(addrs[0], addrs)
	}
	all := slices.Concat(others, addrs)
	now, later := neighborRoomsFn(all)
	if now < len(all) && dropIdleFn(all[:min(len(others)+noteBatchSize, len(all))]) > 0 {
		now, later = neighborRoomsFn(all)
	}
	return max(now-len(others), 0), min(later, len(addrs)), len(others)
}

// room returns how many of ips, from the front, to scan now: those there is
// room for, once that is a batch (noteBatchSize) or all of them. Where entries
// that do not lapse leave no room for a batch, half of what they do leave will
// do. When no such room comes within neighWaitMax it is a batch anyway, and
// the pass does not wait again until there has been room. The time does not
// count while probes in the line end. It returns 0 when bg closes.
func (w *neighWaiter) room(ips []string, bg <-chan struct{}) int {
	enough := min(noteBatchSize, len(ips))
	addrs := parseIPs(ips)
	begin := time.Now()
	probedBefore := 0
	for {
		n, most, probed := w.beside(addrs)
		if probed < probedBefore {
			begin = time.Now()
		}
		probedBefore = probed
		if n >= enough || n >= len(addrs) || n > 0 && most < enough && n >= most/2 {
			w.gaveUp = false
			if n >= len(addrs) {
				return len(ips)
			}
			return n
		}
		if w.gaveUp {
			return enough
		}
		if time.Since(begin) >= neighWaitMax {
			w.gaveUp = true
			logx.Warnf("service scan: the kernel's neighbour table is still full after %v, scanning on; hosts may be missed (net.ipv4/ipv6.neigh.default.gc_thresh3)", neighWaitMax)
			return enough
		}
		select {
		case <-bg:
			return 0
		case <-time.After(neighWaitPoll):
		}
	}
}

func noteBatches(hosts int) int {
	return (hosts + noteBatchSize - 1) / noteBatchSize
}

// parseIPs returns the addresses of ips that parse.
func parseIPs(ips []string) []net.IP {
	var out []net.IP
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

// noteScanLog adds up what the batches of one service scan pass found and
// the time they spent in SYN scans, in service probes and in connect scans,
// and logs it.
type noteScanLog struct {
	mu        sync.Mutex
	batches   int
	done      int
	openPorts int
	clock     scanClock
	connect   time.Duration
}

// expect adds n to the batches the pass is to have.
func (l *noteScanLog) expect(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.batches += n
}

// openCount is how many ports are open in openMap on hosts.
func openCount(hosts []string, openMap map[string][]int) int {
	open := 0
	for _, ip := range hosts {
		open += len(openMap[ip])
	}
	return open
}

// batchDone logs a batch of hosts with open open ports and adds it to the
// pass.
func (l *noteScanLog) batchDone(version, hosts, open int, clock *scanClock) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.done++
	l.openPorts += open
	logf := logx.Infof
	if l.batches > noteBatchInfoMax {
		logf = logx.Debugf
	}
	took := clock.read()
	logf("service scan batch %d/%d (IPv%d) complete: %d hosts, %d open ports, SYN scan %v, probes %v",
		l.done, l.batches, version, hosts, open, took.syn.Round(time.Millisecond), took.probe.Round(time.Millisecond))
}

// commonDone logs the SYN scan of the common ports of hosts with open open
// ports, and the probes of them. Those ports are counted with the batches.
func (l *noteScanLog) commonDone(version, hosts, open int, clock *scanClock) {
	took := clock.read()
	logx.Infof("service scan common ports (IPv%d) complete: %d hosts, %d open ports, SYN scan %v, probes %v",
		version, hosts, open, took.syn.Round(time.Millisecond), took.probe.Round(time.Millisecond))
}

// complete logs the pass's total. The probes run beside the SYN scans, so
// the time both were out is told: the two times add up to more than took.
func (l *noteScanLog) complete(v4, v6 int, took time.Duration, stopped bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	spent := l.clock.read()
	var extra string
	if both := spent.both.Round(time.Millisecond); both > 0 {
		extra += fmt.Sprintf(" (%v of it during SYN scans)", both)
	}
	if l.connect > 0 {
		extra += fmt.Sprintf(", connect scan %v", l.connect.Round(time.Millisecond))
	}
	if stopped {
		extra += " (stopped)"
	}
	logx.Infof("service scan of %d IPv4 and %d IPv6 hosts complete in %v: %d batches, %d open ports, SYN scan %v, probes %v%s",
		v4, v6, took.Round(time.Millisecond), l.done, l.openPorts, spent.syn.Round(time.Millisecond), spent.probe.Round(time.Millisecond), extra)
}

// setNoteLocked records the note and the certificate name the service scan
// found for ip. A certificate name names the host only while no lookup has
// (lock order state.Mu, then hostnameMu, as resolveHostnames takes them).
// It takes the place of the certificate name an earlier step of the scan
// gave, which came from a higher port. The caller holds s.state.Mu.
func (s *Scanner) setNoteLocked(ip, note, name string) {
	var prev string
	if name != "" {
		s.hostnameMu.Lock()
		prev = s.certNames[ip]
		s.certNames[ip] = name
		if _, named := s.hostnameMap[ip]; named {
			name = ""
		}
		s.hostnameMu.Unlock()
	}
	for i := range s.state.Hosts {
		if s.state.Hosts[i].IP == ip {
			if note != "" {
				s.state.Hosts[i].Note = note
			}
			if cur := s.state.Hosts[i].Hostname; name != "" && (cur == "" || cur == prev || cur == s.sshNameLocked(s.state.Hosts[i])) {
				s.state.Hosts[i].Hostname = name
			}
			break
		}
	}
}

// arpForHostnames does a quick ARP scan to get IPv4->MAC mappings for hostname resolution.
// Used in IPv6-only mode so that hostnames resolved from IPv4 can be shared to IPv6 hosts via MAC.
// It sends nothing once ctx is done.
func (s *Scanner) arpForHostnames(ctx context.Context) []models.HostEntry {
	me := s.me()
	if ctx.Err() != nil {
		return nil
	}
	localIP, _, err := netutil.GetInterfaceAddr(me.iface)
	if err != nil || localIP == nil {
		return nil
	}
	subnets := netutil.ParseSubnets("", me.iface)
	if len(subnets) == 0 {
		return nil
	}
	logx.Infof("starting internal ARP scan for hostname resolution")
	result, err := arpScanFn(ctx, me.iface, localIP, me.mac, subnets, 3*time.Second)
	if err != nil {
		logx.Errorf("ARP scan for hostnames failed: %v", err)
		return nil
	}
	var hosts []models.HostEntry
	for ip, macs := range result.Entries {
		if len(macs) > 0 {
			hosts = append(hosts, models.HostEntry{
				IP:  ip,
				MAC: macs[0].String(),
			})
		}
	}
	logx.Infof("ARP scan for hostnames complete: %d IPv4 hosts", len(hosts))
	return hosts
}

// dnsToCompare lists the DNS servers each DHCP server named, each once. When
// they are more than CheckDNSSpoofing compares, the first of every DHCP
// server comes first, then the second of each, so one DHCP server that names
// many cannot keep those of the others out of the check.
func dnsToCompare(named [][]string) []string {
	seen := make(map[string]bool)
	var out []string
	longest := 0
	for _, dns := range named {
		longest = max(longest, len(dns))
		for _, d := range dns {
			if !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	if len(out) <= protocol.MaxDNSCompared {
		return out
	}
	clear(seen)
	out = out[:0]
	for i := range longest {
		for _, dns := range named {
			if i < len(dns) && !seen[dns[i]] {
				seen[dns[i]] = true
				out = append(out, dns[i])
			}
		}
	}
	return out
}

// checkDNSSpoofing runs DNS spoofing verification
func (s *Scanner) checkDNSSpoofing(gen uint64) {
	s.state.Mu.RLock()
	var named [][]string
	for _, srv := range s.state.DHCPServers {
		named = append(named, srv.DNS)
	}
	s.state.Mu.RUnlock()
	dnsServers := dnsToCompare(named)

	if len(dnsServers) == 0 {
		return
	}

	alerts := protocol.CheckDNSSpoofing(dnsServers)
	if len(alerts) > 0 {
		s.state.Mu.Lock()
		if gen != s.dataGen {
			s.state.Mu.Unlock()
			return
		}
		s.state.DNSAlerts = append(s.state.DNSAlerts, alerts...)
		s.state.Mu.Unlock()

		if s.alertMgr != nil {
			go s.alertMgr.SendSecurityAlerts(nil, alerts)
		}
	}
}

func (s *Scanner) findSubnet(ip net.IP) string {
	s.subnetsMu.RLock()
	for _, subnet := range s.subnets {
		if subnet.Contains(ip) {
			s.subnetsMu.RUnlock()
			return subnet.String()
		}
	}
	s.subnetsMu.RUnlock()
	s.subnetsV6Mu.RLock()
	defer s.subnetsV6Mu.RUnlock()
	for _, subnet := range s.subnetsV6 {
		if subnet.Contains(ip) {
			return subnet.String()
		}
	}
	return ""
}

// snapshotSubnets returns a copy of the current IPv4 subnet list.
// Callers must not hold s.state.Mu when calling (avoids lock-order inversion).
func (s *Scanner) snapshotSubnets() []*net.IPNet {
	s.subnetsMu.RLock()
	defer s.subnetsMu.RUnlock()
	out := make([]*net.IPNet, len(s.subnets))
	copy(out, s.subnets)
	return out
}

// snapshotSubnetsV6 returns a copy of the current IPv6 subnet list.
// Callers must not hold s.state.Mu when calling (avoids lock-order inversion).
func (s *Scanner) snapshotSubnetsV6() []*net.IPNet {
	s.subnetsV6Mu.RLock()
	defer s.subnetsV6Mu.RUnlock()
	out := make([]*net.IPNet, len(s.subnetsV6))
	copy(out, s.subnetsV6)
	return out
}

// Bounds on what passive ARP/NDP watching adds. Any device on the link can
// send ARP or NDP from whatever address it likes: without bounds one burst of
// forged senders made the scanner learn and sweep thousands of subnets, list
// thousands of hosts and mail an alert per subnet. How many subnets are
// learned in all is Scanner.maxLearnedSubnets.
const (
	maxNewSubnetsWindow = 4   // per watch window (5 s)
	maxNewHostsWindow   = 256 // per watch window (5 s)
)

// ouiDB returns the OUI database of the latest scan, or nil before one.
func (s *Scanner) ouiDB() *oui.OUIDatabase { return s.ouiPtr.Load() }

// ipv4PrefixLen is the prefix length passive ARP learning gives a new
// subnet; a variable so tests can set it.
var ipv4PrefixLen = netutil.InterfaceIPv4PrefixLen

// mayLearnSubnet reports whether one more subnet of the given IP version may
// be learned in this watch window, pending being those already taken in it.
func (s *Scanner) mayLearnSubnet(version, pending int) bool {
	if s.onlyGiven || pending >= maxNewSubnetsWindow {
		return false
	}
	mu, _, f := s.family(version)
	mu.RLock()
	defer mu.RUnlock()
	return f.learned()+pending < s.maxLearnedSubnets
}

// ingestObserved processes passively-observed ARP traffic (IP->MAC) to:
//   - add newly-appeared hosts to the host list, and
//   - discover new /24 subnets not yet scanned, then actively sweep them.
//
// baseline (owned by the calling backgroundARPMonitor goroutine) is updated in
// place so subsequent monitor cycles track the newly-learned hosts for spoofing.
// The sweep of a new subnet ends once bg is closed.
func (s *Scanner) ingestObserved(gen uint64, bg <-chan struct{}, observed map[string]string, baseline map[string][]string) {
	me := s.me()
	if len(observed) == 0 {
		return
	}

	localMACStr := ""
	if me.mac != nil {
		localMACStr = me.mac.String()
	}

	// IPs already tracked as IPv4 hosts.
	s.state.Mu.RLock()
	known := make(map[string]bool)
	for _, h := range s.state.Hosts {
		if h.IPVersion == 4 {
			known[h.IP] = true
		}
	}
	s.state.Mu.RUnlock()

	// ARP carries no netmask, so assume the same prefix length as our own
	// interface (falls back to /24) rather than blindly hardcoding /24.
	prefixLen := ipv4PrefixLen(me.iface)
	own := s.senderAddrs()

	var newHosts []models.HostEntry
	var heard []string // listed already
	var newSubnets []*net.IPNet
	var newSenders, senders []string // of newSubnets, and of the listed ones
	seenNewSubnet := make(map[string]bool)

	for ipStr, macStr := range observed {
		ip := net.ParseIP(ipStr)
		if ip == nil || ip.To4() == nil {
			continue
		}
		// A self-assigned (169.254/16), loopback or multicast sender is no
		// subnet to learn and sweep.
		if !netutil.SweepableIPv4(ip) {
			continue
		}
		// Skip our own IPs and any traffic sourced from our own MAC
		// (e.g. the synthesized source IPs we emit while sweeping).
		if s.isSelfIP(ip) {
			continue
		}
		if macStr == localMACStr {
			continue
		}
		// Skip our own synthetic L2-harvest identities (their probe traffic and
		// adopted source IPs are our own, not real hosts).
		if s.subnetIDs != nil && (s.subnetIDs.IsSyntheticMAC(macStr) || s.subnetIDs.IsSyntheticIP(ipStr)) {
			continue
		}

		// Learn a new subnet if this IP falls outside every known subnet:
		// only one that is to be scanned at the start as well
		// (protocol.TakesSender), and within the bounds above. A sender left
		// outside every subnet is not listed either.
		if s.findSubnet(ip) == "" {
			sn := s.newSubnet(4, ip, prefixLen)
			if sn == nil {
				continue
			}
			if !seenNewSubnet[sn.String()] {
				if !protocol.TakesSender(ip, own) || !s.mayLearnSubnet(4, len(newSubnets)) {
					continue
				}
				seenNewSubnet[sn.String()] = true
				newSubnets = append(newSubnets, sn)
				newSenders = append(newSenders, ipStr)
			}
		} else {
			senders = append(senders, ipStr)
		}

		// Track baseline for future spoof detection.
		if _, ok := baseline[ipStr]; !ok {
			baseline[ipStr] = []string{macStr}
		}

		if known[ipStr] {
			heard = append(heard, ipStr)
			continue
		}
		if len(newHosts) >= maxNewHostsWindow {
			continue
		}
		known[ipStr] = true
		newHosts = append(newHosts, models.HostEntry{
			IP:        ipStr,
			MAC:       macStr,
			IPVersion: 4,
		})
	}

	s.heardHosts(gen, heard)
	s.heardIn(4, senders)

	// Register and sweep any newly-discovered subnets. The watch of a scan
	// that was replaced adds none: the new scan may have taken its list
	// already, and its own watch would find the subnet known and never sweep
	// it.
	if len(newSubnets) > 0 {
		sweep, ok := s.learnSubnets(gen, 4, newSubnets, newSenders)
		if !ok {
			return
		}
		for _, sn := range newSubnets {
			logx.Infof("discovered new subnet via passive ARP: %s", sn)
		}
		s.sweepLater(gen, bg, 4, sweep)
	}

	// Add passively-observed hosts (subnet label may have just been learned).
	if len(newHosts) > 0 {
		for i := range newHosts {
			newHosts[i].Subnet = s.findSubnet(net.ParseIP(newHosts[i].IP))
		}
		s.addWatchedHosts(gen, newHosts)
	}
}

// heardHosts clears the missed re-checks of the hosts at ips, which a watch
// window has just heard. A re-check cannot reach every host the watch hears
// (one in a subnet we have no address in, routed out of another interface),
// and would take it off the list, to be found as a new host in the next
// window.
func (s *Scanner) heardHosts(gen uint64, ips []string) {
	if len(ips) == 0 {
		return
	}
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	if gen != s.dataGen {
		return
	}
	s.hostMissMu.Lock()
	defer s.hostMissMu.Unlock()
	for _, ip := range ips {
		delete(s.hostMissCount, ip)
	}
}

// addWatchedHosts lists the hosts an ARP or NDP watch window saw, with the
// vendors known without asking online. A vendor only an online lookup knows
// is looked up in the background, shown as Unknown until it answers, and
// the new-host mail waits for it, behind the new-host mails before it: the
// watch goes on watching meanwhile.
func (s *Scanner) addWatchedHosts(gen uint64, hosts []models.HostEntry) {
	macs := make([]string, 0, len(hosts))
	for _, h := range hosts {
		macs = append(macs, h.MAC)
	}
	vendors, unknown := s.sshVendors(macs)
	for i := range hosts {
		hosts[i].Vendor = vendors[hosts[i].MAC]
	}

	s.state.Mu.Lock()
	if gen != s.dataGen {
		s.state.Mu.Unlock()
		return
	}
	added := s.addHostsLocked(hosts)
	m := s.queueSSHMailLocked(sshChanges{added: added})
	s.state.Mu.Unlock()
	if len(added) == 0 {
		return
	}

	s.resolveWatchNames()
	ips := make(map[string]bool, len(added))
	for _, h := range added {
		ips[h.IP] = true
	}
	s.lookupVendorsLater(unknown, m, func(macs []string, vendor string) {
		s.watchVendorFound(ips, macs, vendor)
	})
	if m != nil && !m.queued {
		go s.sendSSHMail(m.ch)
	}
}

// watchVendorFound gives the hosts at ips that a watch listed with one of
// macs and vendor Unknown the vendor an online lookup found.
func (s *Scanner) watchVendorFound(ips map[string]bool, macs []string, vendor string) {
	if vendor == "" || vendor == "Unknown" {
		return
	}
	set := make(map[string]bool, len(macs))
	for _, m := range macs {
		set[strings.ToLower(m)] = true
	}
	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	for i := range s.state.Hosts {
		h := &s.state.Hosts[i]
		if ips[h.IP] && set[strings.ToLower(h.MAC)] && h.Vendor == "Unknown" {
			h.Vendor = vendor
		}
	}
}

// scanVendors returns the vendor of each MAC in entries, and of the
// scanner's own MAC when self is set, as far as the OUI database knows it
// without asking online, and the MACs only an online lookup could tell, by
// prefix.
func (s *Scanner) scanVendors(entries map[string][]net.HardwareAddr, self bool) (map[string]string, map[[3]byte][]string) {
	me := s.me()
	var macs []string
	for _, list := range entries {
		for _, m := range list {
			macs = append(macs, m.String())
		}
	}
	if self && me.mac != nil {
		macs = append(macs, me.mac.String())
	}
	return s.sshVendors(macs)
}

// hostIPs returns the set of the IPs of hosts.
func hostIPs(hosts []models.HostEntry) map[string]bool {
	out := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		out[h.IP] = true
	}
	return out
}

// lookupScanVendors starts the online lookups of unknown for what scan
// generation gen listed: the hosts and conflicts at ips, and the DHCP and
// DHCPv6 servers. The mails m, when not nil, wait for them, and go at once
// when the mail queue was full.
func (s *Scanner) lookupScanVendors(gen uint64, ips map[string]bool, unknown map[[3]byte][]string, m *sshMail) {
	s.lookupVendorsLater(unknown, m, func(macs []string, vendor string) {
		s.scanVendorFound(gen, ips, macs, vendor)
	})
	if m != nil && !m.queued {
		go s.sendSSHMail(m.ch)
	}
}

// scanVendorFound gives the vendor an online lookup found to what scan
// generation gen listed with one of macs and vendor Unknown: the hosts, their
// bond MACs and the conflicts at ips, and the DHCP and DHCPv6 servers. A host
// whose IP another MAC holds by now, and the lists of a scan that replaced
// gen, are left alone.
func (s *Scanner) scanVendorFound(gen uint64, ips map[string]bool, macs []string, vendor string) {
	if vendor == "" || vendor == "Unknown" {
		return
	}
	set := make(map[string]bool, len(macs))
	for _, m := range macs {
		set[strings.ToLower(m)] = true
	}
	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	if gen != s.dataGen {
		return
	}
	for i := range s.state.Hosts {
		h := &s.state.Hosts[i]
		if !ips[h.IP] {
			continue
		}
		if set[strings.ToLower(h.MAC)] && h.Vendor == "Unknown" {
			h.Vendor = vendor
		}
		if v := fillVendor(h.BondMACs, h.BondVendors, set, vendor); v != nil {
			h.BondVendors = v
		}
	}
	for i := range s.state.Conflicts {
		c := &s.state.Conflicts[i]
		if !ips[c.IP] {
			continue
		}
		if v := fillVendor(c.MACs, c.Vendors, set, vendor); v != nil {
			c.Vendors = v
		}
	}
	for i := range s.state.DHCPServers {
		d := &s.state.DHCPServers[i]
		if set[strings.ToLower(d.ServerMAC)] && d.Vendor == "Unknown" {
			d.Vendor = vendor
		}
	}
	for i := range s.state.DHCPv6Servers {
		d := &s.state.DHCPv6Servers[i]
		if set[strings.ToLower(d.ServerMAC)] && d.Vendor == "Unknown" {
			d.Vendor = vendor
		}
	}
}

// fillVendor returns a copy of vendors with vendor in place of Unknown for
// each of macs in set, or nil when there is none.
func fillVendor(macs, vendors []string, set map[string]bool, vendor string) []string {
	var out []string
	for k, m := range macs {
		if k < len(vendors) && set[strings.ToLower(m)] && vendors[k] == "Unknown" {
			if out == nil {
				out = slices.Clone(vendors)
			}
			out[k] = vendor
		}
	}
	return out
}

// lookupMonitorVendors starts the online lookups of unknown for what the
// re-check or the ARP or NDP watch of generation gen wrote. The mails m,
// when not nil, wait for them, and go at once when the mail queue was full.
// The caller holds no lock.
func (s *Scanner) lookupMonitorVendors(gen uint64, unknown map[[3]byte][]string, m *sshMail) {
	s.lookupVendorsLater(unknown, m, func(macs []string, vendor string) {
		s.monitorVendorFound(gen, macs, vendor)
	})
	if m != nil && !m.queued {
		go s.sendSSHMail(m.ch)
	}
}

// monitorVendorFound gives the vendor an online lookup found to what lists
// one of macs with vendor Unknown: the hosts and their bond MACs, the
// conflicts, and the ARP and NDP spoof alerts. The lists of a scan that
// replaced gen are left alone.
func (s *Scanner) monitorVendorFound(gen uint64, macs []string, vendor string) {
	if vendor == "" || vendor == "Unknown" {
		return
	}
	set := make(map[string]bool, len(macs))
	for _, m := range macs {
		set[strings.ToLower(m)] = true
	}
	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	if gen != s.dataGen {
		return
	}
	for i := range s.state.Hosts {
		h := &s.state.Hosts[i]
		if set[strings.ToLower(h.MAC)] && h.Vendor == "Unknown" {
			h.Vendor = vendor
		}
		if v := fillVendor(h.BondMACs, h.BondVendors, set, vendor); v != nil {
			h.BondVendors = v
		}
	}
	for i := range s.state.Conflicts {
		c := &s.state.Conflicts[i]
		if v := fillVendor(c.MACs, c.Vendors, set, vendor); v != nil {
			c.Vendors = v
		}
	}
	for i := range s.state.ARPAlerts {
		a := &s.state.ARPAlerts[i]
		if v := fillVendor(a.OldMACs, a.OldVendors, set, vendor); v != nil {
			a.OldVendors = v
		}
		if set[strings.ToLower(a.NewMAC)] && a.NewVendor == "Unknown" {
			a.NewVendor = vendor
		}
	}
	for i := range s.state.NDPAlerts {
		a := &s.state.NDPAlerts[i]
		if v := fillVendor(a.OldMACs, a.OldVendors, set, vendor); v != nil {
			a.OldVendors = v
		}
		if set[strings.ToLower(a.NewMAC)] && a.NewVendor == "Unknown" {
			a.NewVendor = vendor
		}
	}
}

// sweepSubnets discovers hosts in newly-learned subnets and merges them into the
// host list additively. Attached subnets use ARP; remote (routed) subnets use
// L3 probes - never spoofed cross-subnet ARP. It sends nothing more once bg is
// closed.
func (s *Scanner) sweepSubnets(gen uint64, bg <-chan struct{}, subnets []*net.IPNet) {
	me := s.me()
	if me.ip == nil || len(subnets) == 0 {
		return
	}
	s.bgScanBegin()
	defer s.bgScanEnd()
	ctx, cancel := stopContext(bg)
	defer cancel()

	var attached, remote []*net.IPNet
	for _, sn := range subnets {
		if sn.Contains(me.ip) {
			attached = append(attached, sn)
		} else {
			remote = append(remote, sn)
		}
	}
	if len(attached) > 0 {
		arpBegin := time.Now()
		if result, err := protocol.ARPScan(ctx, me.iface, me.ip, me.mac, attached, 3*time.Second); err == nil {
			logx.Infof("new-subnet ARP sweep of %d subnets complete in %v: %d addresses answered",
				len(attached), time.Since(arpBegin).Round(time.Millisecond), arpAnswered(result))
			s.mergeARPResult(gen, result)
			if ctx.Err() == nil {
				s.sweptNow(4, attached)
			}
		} else {
			logx.Errorf("new-subnet ARP sweep failed: %v", err)
		}
	}
	if len(remote) > 0 {
		s.discoverRemote(ctx, gen, me, remote)
	}
}

// harvestRemoteMACs ARP-scans L2-reachable secondary subnets (Case A) from
// per-subnet synthetic identities and merges the recovered IP->MAC pairs.
// discoverRemote leaves out the subnets behind a router, which never answer.
func (s *Scanner) harvestRemoteMACs(ctx context.Context, gen uint64, me *identity, remote []*net.IPNet) {
	if res := harvestMACs(ctx, me.iface, remote, me.ip, s.subnetIDs, 3*time.Second); res != nil {
		s.mergeARPResult(gen, res)
	}
}

// probeRemoteSubnets discovers hosts in the routed (non-attached) subnets of the
// given list via L3 probes and merges them.
func (s *Scanner) probeRemoteSubnets(ctx context.Context, gen uint64, me *identity, subnets []*net.IPNet) {
	if me.ip == nil {
		return
	}
	var remote []*net.IPNet
	for _, sn := range subnets {
		if !sn.Contains(me.ip) {
			remote = append(remote, sn)
		}
	}
	if len(remote) == 0 {
		return
	}
	s.bgScanBegin()
	defer s.bgScanEnd()
	s.discoverRemote(ctx, gen, me, remote)
}

// Replaced in tests.
var (
	// l3FlushEvery is how often the hosts the L3 probe has found so far are
	// put in the host list while it goes on with the rest.
	l3FlushEvery  = 2 * time.Second
	routedSubnets = netutil.RoutedSubnets
	l3ProbeStream = protocol.L3ProbeScanStream
	harvestMACs   = protocol.HarvestRemoteMACs
)

// discoverRemote finds the hosts of subnets the scanner has no address in.
// Those on this link (secondary ranges) have their MACs harvested over ARP;
// those the routing table sends through a gateway are skipped there, since
// ARP never crosses the router and the harvest would only hold up the L3
// probe by a minute a subnet. The L3 probe then sweeps them all, and the hosts
// it finds are listed every l3FlushEvery as they answer rather than once it
// has gone through every subnet. New hosts are mailed in one alert at the end.
// Once ctx is done neither sends anything more; what has answered by then is
// still listed.
func (s *Scanner) discoverRemote(ctx context.Context, gen uint64, me *identity, remote []*net.IPNet) {
	begin := time.Now()
	if harvest := harvestTargets(remote, routedSubnets(me.iface.Name)); len(harvest) > 0 {
		s.harvestRemoteMACs(ctx, gen, me, harvest)
	}
	harvestTook := time.Since(begin)
	answered := 0

	var mu sync.Mutex
	var pending []string
	var added []models.HostEntry
	flush := func() {
		mu.Lock()
		ips := pending
		pending = nil
		mu.Unlock()
		// Checked before each merge rather than under one lock with it: the
		// merge also resolves names. A Start landing in between still lets
		// this one batch of routed hosts through.
		if len(ips) == 0 || !s.writeResult(gen, func() {}) {
			return
		}
		added = append(added, s.mergeL3IPs(gen, ips)...)
	}
	stop := make(chan struct{})
	flusherDone := make(chan struct{})
	go func() {
		defer close(flusherDone)
		t := time.NewTicker(l3FlushEvery)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				flush()
			}
		}
	}()
	l3ProbeStream(ctx, remote, me.ip, 3*time.Second, func(ip string) {
		mu.Lock()
		pending = append(pending, ip)
		answered++
		mu.Unlock()
	})
	close(stop)
	<-flusherDone
	flush()
	if ctx.Err() == nil {
		s.sweptNow(4, remote)
	}
	mu.Lock()
	answeredCount := answered
	mu.Unlock()
	logx.Infof("L3 probe of %d routed subnets complete in %v (MAC harvest %v): %d hosts answered, %d new",
		len(remote), time.Since(begin).Round(time.Millisecond), harvestTook.Round(time.Millisecond), answeredCount, len(added))
	if len(added) > 0 && s.alertMgr != nil {
		go s.alertMgr.SendHostAlerts(added)
	}
}

// splitRemote takes the subnets that do not hold localIP and splits them into
// those a route in routed sends through a gateway and the rest, which may
// share this link.
func splitRemote(subnets []*net.IPNet, localIP net.IP, routed []*net.IPNet) (behindRouter, onLink []*net.IPNet) {
	var remote []*net.IPNet
	for _, sn := range subnets {
		if localIP == nil || !sn.Contains(localIP) {
			remote = append(remote, sn)
		}
	}
	onLink = harvestTargets(remote, routed)
	for _, sn := range remote {
		kept := false
		for _, o := range onLink {
			kept = kept || o == sn
		}
		if !kept {
			behindRouter = append(behindRouter, sn)
		}
	}
	return behindRouter, onLink
}

// harvestTargets is the part of remote that may share this link: the subnets
// no route in routed (networks reached through a gateway) covers.
func harvestTargets(remote, routed []*net.IPNet) []*net.IPNet {
	var out []*net.IPNet
	for _, sn := range remote {
		ones, _ := sn.Mask.Size()
		behindRouter := false
		for _, r := range routed {
			if rOnes, _ := r.Mask.Size(); rOnes <= ones && r.Contains(sn.IP) {
				behindRouter = true
				break
			}
		}
		if !behindRouter {
			out = append(out, sn)
		}
	}
	return out
}

// mergeL3IPs turns L3-discovered live IPs into host entries (MAC is
// unknowable across a router), merges them additively and returns the ones
// that are new.
func (s *Scanner) mergeL3IPs(gen uint64, ips []string) []models.HostEntry {
	var hosts []models.HostEntry
	for _, ipStr := range ips {
		ip := net.ParseIP(ipStr)
		// The kernel answers for our own addresses itself.
		if ip == nil || ip.To4() == nil || s.isSelfIP(ip) {
			continue
		}
		hosts = append(hosts, models.HostEntry{
			IP:        ipStr,
			MAC:       "",
			Vendor:    "",
			Subnet:    s.findSubnet(ip),
			IPVersion: 4,
		})
	}
	s.answeredIn(4, ips)
	added := s.addHosts(gen, hosts)
	if len(added) > 0 {
		ctx, cancel := s.genContext(gen)
		s.resolveHostnames(ctx)
		cancel()
	}
	return added
}

// mergeARPResult converts an ARPResult into hosts/conflicts and merges them into
// the existing state additively (unlike processARPResults, which rebuilds the
// whole IPv4 host list). Only newly-added entries trigger alerts.
func (s *Scanner) mergeARPResult(gen uint64, result *protocol.ARPResult) {
	s.readMachineMACs()
	result.Mu.Lock()
	s.claimSelf(result.Entries)
	var hosts []models.HostEntry
	var conflicts []models.ConflictEntry
	vendors, unknown := s.scanVendors(result.Entries, false)
	db := s.ouiDB()
	for ipStr, macs := range result.Entries {
		ip := net.ParseIP(ipStr)
		subnet := s.findSubnet(ip)
		mac := macs[0]
		vendor := vendors[mac.String()]
		host := models.HostEntry{
			IP:        ipStr,
			MAC:       mac.String(),
			Vendor:    vendor,
			Subnet:    subnet,
			IPVersion: 4,
		}
		if len(macs) > 1 {
			devGroups := netutil.GroupMACsByDevice(macs)
			var macStrs, vendorStrs []string
			for _, m := range macs {
				macStrs = append(macStrs, m.String())
				if db != nil {
					vendorStrs = append(vendorStrs, vendors[m.String()])
				}
			}
			if len(devGroups) == 1 {
				host.IsBond = true
				host.BondMACs = macStrs
				host.BondVendors = vendorStrs
			} else {
				conflicts = append(conflicts, models.ConflictEntry{
					IP:      ipStr,
					MACs:    macStrs,
					Vendors: vendorStrs,
					Subnet:  subnet,
				})
			}
		}
		hosts = append(hosts, host)
	}
	result.Mu.Unlock()

	s.state.Mu.Lock()
	// A scan stopped and replaced writes nothing into the new one's lists.
	if gen != s.dataGen {
		s.state.Mu.Unlock()
		return
	}
	s.answeredIn(4, ipsOf(hosts))
	addedHosts := s.addHostsLocked(hosts)
	addedConflicts := s.addConflictsLocked(conflicts)
	ips := hostIPs(addedHosts)
	var realAdded []models.ConflictEntry
	if len(addedConflicts) > 0 {
		addedIPs := make(map[string]bool, len(addedConflicts))
		for _, c := range addedConflicts {
			addedIPs[c.IP] = true
			ips[c.IP] = true
		}
		realAdded = s.reclassifyLocked(addedIPs)
	}
	m := s.queueSSHMailLocked(sshChanges{added: s.notSelf(addedHosts), conflicts: realAdded})
	s.state.Mu.Unlock()

	s.lookupScanVendors(gen, ips, unknown, m)
	if len(addedHosts) > 0 {
		ctx, cancel := s.genContext(gen)
		s.resolveHostnames(ctx)
		cancel()
	}
}

// ingestObservedV6 processes passively-observed NDP traffic (IP->MAC) to add
// newly-appeared IPv6 hosts and discover new prefixes not yet scanned, then
// actively sweep (NDP multicast) to fill in quiet hosts. Mirrors ingestObserved.
//
// baseline (owned by the calling backgroundNDPMonitor goroutine) is updated in
// place so subsequent monitor cycles track the newly-learned hosts for spoofing.
// The sweep of a new prefix ends once bg is closed.
func (s *Scanner) ingestObservedV6(gen uint64, bg <-chan struct{}, observed map[string]string, baseline map[string][]string) {
	me := s.me()
	if len(observed) == 0 {
		return
	}

	localMACStr := ""
	if me.mac != nil {
		localMACStr = me.mac.String()
	}

	s.state.Mu.RLock()
	known := make(map[string]bool)
	for _, h := range s.state.Hosts {
		if h.IPVersion == 6 {
			known[h.IP] = true
		}
	}
	s.state.Mu.RUnlock()

	prefixLen := netutil.InterfaceIPv6PrefixLen(me.iface)

	var newHosts []models.HostEntry
	var heard []string // listed already
	var newSubnets []*net.IPNet
	var newSenders, senders []string // of newSubnets, and of the listed ones
	seenNewSubnet := make(map[string]bool)

	for ipStr, macStr := range observed {
		ip := net.ParseIP(ipStr)
		if ip == nil || ip.To4() != nil {
			continue
		}
		// Skip our own addresses and traffic sourced from our own MAC.
		if s.isSelfIP(ip) {
			continue
		}
		if macStr == localMACStr {
			continue
		}
		// Only track global-unicast addresses (link-local/multicast are noise).
		if !ip.IsGlobalUnicast() {
			continue
		}

		// Learn a new prefix if this IP falls outside every known subnet,
		// within the bounds above; a sender left outside is not listed.
		if s.findSubnet(ip) == "" {
			sn := s.newSubnet(6, ip, prefixLen)
			if sn == nil {
				continue
			}
			if !seenNewSubnet[sn.String()] {
				if !s.mayLearnSubnet(6, len(newSubnets)) {
					continue
				}
				seenNewSubnet[sn.String()] = true
				newSubnets = append(newSubnets, sn)
				newSenders = append(newSenders, ipStr)
			}
		} else {
			senders = append(senders, ipStr)
		}

		if _, ok := baseline[ipStr]; !ok {
			baseline[ipStr] = []string{macStr}
		}

		if known[ipStr] {
			heard = append(heard, ipStr)
			continue
		}
		if len(newHosts) >= maxNewHostsWindow {
			continue
		}
		known[ipStr] = true
		newHosts = append(newHosts, models.HostEntry{
			IP:        ipStr,
			MAC:       macStr,
			IPVersion: 6,
		})
	}

	s.heardHosts(gen, heard)
	s.heardIn(6, senders)

	// As in ingestObserved, a replaced scan's watch adds none.
	if len(newSubnets) > 0 {
		sweep, ok := s.learnSubnets(gen, 6, newSubnets, newSenders)
		if !ok {
			return
		}
		for _, sn := range newSubnets {
			logx.Infof("discovered new IPv6 subnet via passive NDP: %s", sn)
		}
		s.sweepLater(gen, bg, 6, sweep)
	}

	if len(newHosts) > 0 {
		for i := range newHosts {
			newHosts[i].Subnet = s.findSubnet(net.ParseIP(newHosts[i].IP))
		}
		s.addWatchedHosts(gen, newHosts)
	}
}

// sweepV6 runs an NDP multicast scan (which reaches every on-link node) and
// merges newly-discovered IPv6 hosts into the host list. It sends nothing
// more once bg is closed.
func (s *Scanner) sweepV6(gen uint64, bg <-chan struct{}) {
	me := s.me()
	srcIPv6 := me.ip6
	if srcIPv6 == nil {
		srcIPv6 = me.ll6
	}
	if srcIPv6 == nil {
		return
	}
	s.bgScanBegin()
	defer s.bgScanEnd()
	ctx, cancel := stopContext(bg)
	defer cancel()
	subs := s.snapshotSubnetsV6()
	result, err := whileLinkHolds(s, me, bg, func() (*protocol.NDPResult, error) {
		return ndpScanFn(ctx, me.iface, srcIPv6, me.mac, subs, 3*time.Second)
	})
	if errors.Is(err, context.Canceled) {
		return
	}
	if err != nil {
		logx.Errorf("new-subnet NDP sweep failed: %v", err)
		return
	}
	s.mergeNDPResult(gen, result)
	if ctx.Err() == nil {
		s.sweptNow(6, subs)
	}
}

// mergeNDPResult converts an NDPResult into hosts and merges them additively
// (unlike processNDPResults, which rebuilds the whole IPv6 host list). Only
// newly-added hosts trigger alerts. Link-local addresses are skipped when the
// same MAC already has a global address.
func (s *Scanner) mergeNDPResult(gen uint64, result *protocol.NDPResult) {
	s.readMachineMACs()
	result.Mu.Lock()
	s.claimSelf(result.Entries)
	globalMACs := make(map[string]bool)
	for ipStr, macs := range result.Entries {
		ip := net.ParseIP(ipStr)
		if ip != nil && !ip.IsLinkLocalUnicast() {
			for _, m := range macs {
				globalMACs[m.String()] = true
			}
		}
	}

	var hosts []models.HostEntry
	vendors, unknown := s.scanVendors(result.Entries, false)
	db := s.ouiDB()
	for ipStr, macs := range result.Entries {
		ip := net.ParseIP(ipStr)
		mac := macs[0]
		macStr := mac.String()
		if ip != nil && ip.IsLinkLocalUnicast() && globalMACs[macStr] {
			continue
		}
		vendor := vendors[macStr]
		host := models.HostEntry{
			IP:        ipStr,
			MAC:       macStr,
			Vendor:    vendor,
			Subnet:    s.findSubnet(ip),
			IPVersion: 6,
		}
		if len(macs) > 1 {
			if devGroups := netutil.GroupMACsByDevice(macs); len(devGroups) == 1 {
				var macStrs, vendorStrs []string
				for _, m := range macs {
					macStrs = append(macStrs, m.String())
					if db != nil {
						vendorStrs = append(vendorStrs, vendors[m.String()])
					}
				}
				host.IsBond = true
				host.BondMACs = macStrs
				host.BondVendors = vendorStrs
			}
		}
		hosts = append(hosts, host)
	}
	result.Mu.Unlock()

	s.state.Mu.Lock()
	// A scan stopped and replaced writes nothing into the new one's lists.
	if gen != s.dataGen {
		s.state.Mu.Unlock()
		return
	}
	s.answeredIn(6, ipsOf(hosts))
	added := s.addHostsLocked(hosts)
	m := s.queueSSHMailLocked(sshChanges{added: s.notSelf(added)})
	s.state.Mu.Unlock()

	s.lookupScanVendors(gen, hostIPs(added), unknown, m)
	if len(added) > 0 {
		ctx, cancel := s.genContext(gen)
		s.resolveHostnames(ctx)
		cancel()
	}
}

// addHosts merges hosts into state, adding only IPs not already present.
// Returns the subset that was newly added. The host list is kept sorted by IP.
func (s *Scanner) addHosts(gen uint64, hosts []models.HostEntry) []models.HostEntry {
	if len(hosts) == 0 {
		return nil
	}
	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	// A scan stopped and replaced writes nothing into the new one's lists.
	if gen != s.dataGen {
		return nil
	}
	return s.addHostsLocked(hosts)
}

// addHostsLocked is addHosts for a caller that holds s.state.Mu.
func (s *Scanner) addHostsLocked(hosts []models.HostEntry) []models.HostEntry {
	existing := make(map[string]bool, len(s.state.Hosts))
	for _, h := range s.state.Hosts {
		existing[h.IP] = true
	}
	var added []models.HostEntry
	for _, h := range hosts {
		// An answer to what was sent before its subnet left the scan.
		if len(h.Sources) == 0 && s.leftScan(h.IP) {
			continue
		}
		if hw, err := net.ParseMAC(h.MAC); err == nil {
			netutil.NoteMAC(net.ParseIP(h.IP), hw) // passive sightings too
		}
		if len(h.Sources) == 0 {
			s.scanSawLocked(h)
		}
		if existing[h.IP] {
			continue
		}
		existing[h.IP] = true
		s.state.Hosts = append(s.state.Hosts, h)
		added = append(added, h)
	}
	if len(added) > 0 {
		sortHostsByIP(s.state.Hosts)
		s.queueNoteScan(added)
	}
	return added
}

// addConflicts merges conflict entries into state, adding only IPs not already
// present. Returns the subset that was newly added.
func (s *Scanner) addConflicts(gen uint64, conflicts []models.ConflictEntry) []models.ConflictEntry {
	if len(conflicts) == 0 {
		return nil
	}
	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	// A scan stopped and replaced writes nothing into the new one's lists.
	if gen != s.dataGen {
		return nil
	}
	return s.addConflictsLocked(conflicts)
}

// addConflictsLocked is addConflicts for a caller that holds s.state.Mu.
func (s *Scanner) addConflictsLocked(conflicts []models.ConflictEntry) []models.ConflictEntry {
	existing := make(map[string]bool, len(s.state.Conflicts))
	for _, c := range s.state.Conflicts {
		existing[c.IP] = true
	}
	var added []models.ConflictEntry
	for _, c := range conflicts {
		if existing[c.IP] || s.leftScan(c.IP) {
			continue
		}
		existing[c.IP] = true
		s.state.Conflicts = append(s.state.Conflicts, c)
		added = append(added, c)
	}
	// Classify synchronously here (cross-IP signals need the full set) so the
	// kind/reason labels are set the moment a conflict is added, independent of
	// any slower downstream work (e.g. hostname resolution).
	if len(added) > 0 {
		s.classifyLocked(s.state.Conflicts, s.state.Hosts)
	}
	return added
}

// classifyConflicts labels each multi-MAC entry as a genuine "conflict" or a
// "likely" VIP/bond/SDN pattern, using cross-IP signals so systematic setups are
// not reported as accidental IP collisions. It mutates entries in place.
//
// A same-host check (samehost.go) settles it when it found an answer: "same"
// makes the entry "likely" with reason same_host, "different" makes it a
// "conflict" whatever the signals below say.
//
// Downgrade signals (strongest first):
//   - shared_mac: a MAC also answers for another IP -> one host holds several IPs
//     (VIP / bond / floating IP). The other IP is another conflict, or a host
//     of the same IP version listed with that MAC: a machine with two NICs of
//     different makers on one LAN answers ARP for its address on both.
//   - oui_pair:   the same set of vendor OUIs conflicts on more than one IP -> a
//     systematic multi-NIC or VIP deployment, not random collisions.
//   - neutron:    an OpenStack (fa:16:3e) VM MAC alongside another responder -> an
//     SDN/overlay ARP responder.
//   - all_laa:    every MAC is locally-administered -> virtual NICs (VM/bond).
//
// A genuine accidental collision - two unrelated global-vendor MACs, appearing on
// a single IP with no repeated pattern - keeps kind "conflict".
//
// The scanner's own MAC in a conflict on one of its own addresses (selfAt,
// nil for none) is no such signal at another: it is known to be the scanner,
// however many addresses it has, and the other device to be another.
func classifyConflicts(conflicts []models.ConflictEntry, hosts []models.HostEntry, selfAt func(ip, mac string) bool) {
	if len(conflicts) == 0 {
		return
	}

	// At an address of ours the pair says nothing: we know our own side of it.
	atSelf := func(ip string, macs []string) bool {
		return selfAt != nil && slices.ContainsFunc(macs, func(m string) bool { return selfAt(ip, m) })
	}
	macIPs := make(map[string]map[string]bool)    // mac -> set of IPs
	ouiSetIPs := make(map[string]map[string]bool) // sorted OUI-set -> set of IPs
	for _, c := range conflicts {
		macs := lowerMACs(c.MACs)
		for _, m := range macs {
			if selfAt != nil && selfAt(c.IP, m) {
				continue
			}
			if macIPs[m] == nil {
				macIPs[m] = make(map[string]bool)
			}
			macIPs[m][c.IP] = true
		}
		if atSelf(c.IP, macs) {
			continue
		}
		key := ouiSetKey(macs)
		if ouiSetIPs[key] == nil {
			ouiSetIPs[key] = make(map[string]bool)
		}
		ouiSetIPs[key][c.IP] = true
	}
	// mac -> IP version -> set of host IPs listed with that MAC
	hostIPs := make(map[string]map[int]map[string]bool)
	for _, h := range hosts {
		for _, m := range append([]string{h.MAC}, h.BondMACs...) {
			m = strings.ToLower(m)
			if m == "" {
				continue
			}
			if hostIPs[m] == nil {
				hostIPs[m] = make(map[int]map[string]bool)
			}
			if hostIPs[m][h.IPVersion] == nil {
				hostIPs[m][h.IPVersion] = make(map[string]bool)
			}
			hostIPs[m][h.IPVersion][h.IP] = true
		}
	}

	for i := range conflicts {
		c := &conflicts[i]
		macs := lowerMACs(c.MACs)

		version := 4
		if ip := net.ParseIP(c.IP); ip != nil && ip.To4() == nil {
			version = 6
		}
		sharedMAC := false
		for _, m := range macs {
			if selfAt != nil && selfAt(c.IP, m) {
				continue
			}
			if len(macIPs[m]) > 1 {
				sharedMAC = true
				break
			}
			for ip := range hostIPs[m][version] {
				if ip != c.IP {
					sharedMAC = true
					break
				}
			}
			if sharedMAC {
				break
			}
		}
		sharedPair := !atSelf(c.IP, macs) && len(ouiSetIPs[ouiSetKey(macs)]) > 1

		allLAA, anyNeutron := true, false
		for _, m := range macs {
			if !isLAAMac(m) {
				allLAA = false
			}
			if strings.HasPrefix(m, "fa:16:3e") {
				anyNeutron = true
			}
		}

		switch {
		case c.SameHost == protocol.SameHostSame:
			c.Kind, c.Reason = "likely", "same_host"
		case c.SameHost == protocol.SameHostDifferent:
			c.Kind, c.Reason = "conflict", ""
		case sharedMAC:
			c.Kind, c.Reason = "likely", "shared_mac"
		case sharedPair:
			c.Kind, c.Reason = "likely", "oui_pair"
		case anyNeutron:
			c.Kind, c.Reason = "likely", "neutron"
		case allLAA:
			c.Kind, c.Reason = "likely", "all_laa"
		default:
			c.Kind, c.Reason = "conflict", ""
		}
	}
}

func lowerMACs(macs []string) []string {
	out := make([]string, len(macs))
	for i, m := range macs {
		out[i] = strings.ToLower(m)
	}
	return out
}

// ouiSetKey returns a stable key from the sorted set of distinct 24-bit OUIs in a
// MAC list, so the same vendor combination maps to the same key regardless of the
// device-specific suffix or ordering.
func ouiSetKey(macs []string) string {
	set := make(map[string]bool)
	for _, m := range macs {
		if len(m) >= 8 {
			set[m[:8]] = true
		}
	}
	list := make([]string, 0, len(set))
	for o := range set {
		list = append(list, o)
	}
	sort.Strings(list)
	return strings.Join(list, "|")
}

// isLAAMac reports whether a MAC string's first octet has the
// locally-administered bit set.
func isLAAMac(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b, err := strconv.ParseUint(mac[:2], 16, 16)
	if err != nil {
		return false
	}
	return byte(b)&0x02 != 0
}

// sortHostsByIP sorts a host slice by IP (IPv4 and IPv6 ordered together).
func sortHostsByIP(hosts []models.HostEntry) {
	sort.Slice(hosts, func(i, j int) bool {
		a := net.ParseIP(hosts[i].IP)
		b := net.ParseIP(hosts[j].IP)
		if a == nil || b == nil {
			return hosts[i].IP < hosts[j].IP
		}
		return bytes.Compare(a.To16(), b.To16()) < 0
	})
}

// backgroundProtocolListeners continuously listens for protocol advertisements
// from the start of the scan phase until bg closes. What the first round
// hears is the scan's own finding and is not mailed; its capture errors are
// logged as the scan phase's listeners logged them.
func (s *Scanner) backgroundProtocolListeners(gen uint64, bg <-chan struct{}) {
	me := s.me()
	var backoff retryBackoff
	for first := true; ; first = false {
		select {
		case <-bg:
			return
		default:
		}

		// Each listener captures for 30s. A round that is over almost at once
		// means none of them could open its socket; wait before the next.
		roundStart := time.Now()

		var wg sync.WaitGroup
		wg.Add(4)

		var newHSRP []models.HSRPEntry
		var newVRRP []models.VRRPEntry
		var newLLDP []models.LLDPNeighbor
		var newCDP []models.CDPNeighbor
		var protoMu sync.Mutex

		go func() {
			defer wg.Done()
			entries, err := s.listen.hsrp(me.iface.Name, protocolListenWindow, bg, s.mode())
			if err != nil && first {
				logx.Errorf("HSRP listener error: %v", err)
			}
			if len(entries) > 0 {
				s.state.Mu.Lock()
				if gen != s.dataGen {
					s.state.Mu.Unlock()
					return
				}
				// Only the entries not known before are mailed.
				added := newEntries(s.state.HSRPEntries, entries, func(e models.HSRPEntry) string { return fmt.Sprintf("%d-%d-%s", e.Version, e.Group, e.SourceIP) })
				s.state.HSRPEntries = deduplicateHSRP(append(s.state.HSRPEntries, entries...))
				s.state.HSRPEntries, added = capEntries(s.state.HSRPEntries, added)
				s.state.Mu.Unlock()
				if len(added) > 0 {
					protoMu.Lock()
					newHSRP = added
					protoMu.Unlock()
				}
			}
		}()

		go func() {
			defer wg.Done()
			entries, err := s.listen.vrrp(me.iface.Name, protocolListenWindow, bg, s.mode())
			if err != nil && first {
				logx.Errorf("VRRP listener error: %v", err)
			}
			if len(entries) > 0 {
				s.state.Mu.Lock()
				if gen != s.dataGen {
					s.state.Mu.Unlock()
					return
				}
				// Only the entries not known before are mailed.
				added := newEntries(s.state.VRRPEntries, entries, func(e models.VRRPEntry) string { return fmt.Sprintf("%d-%s", e.RouterID, e.SourceIP) })
				s.state.VRRPEntries = deduplicateVRRP(append(s.state.VRRPEntries, entries...))
				s.state.VRRPEntries, added = capEntries(s.state.VRRPEntries, added)
				s.state.Mu.Unlock()
				if len(added) > 0 {
					protoMu.Lock()
					newVRRP = added
					protoMu.Unlock()
				}
			}
		}()

		go func() {
			defer wg.Done()
			entries, err := s.listen.lldp(me.iface.Name, protocolListenWindow, bg)
			if err != nil && first {
				logx.Errorf("LLDP listener error: %v", err)
			}
			if len(entries) > 0 {
				s.state.Mu.Lock()
				if gen != s.dataGen {
					s.state.Mu.Unlock()
					return
				}
				// Only the entries not known before are mailed.
				added := newEntries(s.state.LLDPNeighbors, entries, func(e models.LLDPNeighbor) string { return e.ChassisID + "-" + e.PortID })
				s.state.LLDPNeighbors = deduplicateLLDP(append(s.state.LLDPNeighbors, entries...))
				s.state.LLDPNeighbors, added = capEntries(s.state.LLDPNeighbors, added)
				s.state.Mu.Unlock()
				if len(added) > 0 {
					protoMu.Lock()
					newLLDP = added
					protoMu.Unlock()
				}
			}
		}()

		go func() {
			defer wg.Done()
			entries, err := s.listen.cdp(me.iface.Name, protocolListenWindow, bg)
			if err != nil && first {
				logx.Errorf("CDP listener error: %v", err)
			}
			if len(entries) > 0 {
				s.state.Mu.Lock()
				if gen != s.dataGen {
					s.state.Mu.Unlock()
					return
				}
				// Only the entries not known before are mailed.
				added := newEntries(s.state.CDPNeighbors, entries, func(e models.CDPNeighbor) string { return e.DeviceID + "-" + e.PortID })
				s.state.CDPNeighbors = deduplicateCDP(append(s.state.CDPNeighbors, entries...))
				s.state.CDPNeighbors, added = capEntries(s.state.CDPNeighbors, added)
				s.state.Mu.Unlock()
				if len(added) > 0 {
					protoMu.Lock()
					newCDP = added
					protoMu.Unlock()
				}
			}
		}()

		wg.Wait()
		if time.Since(roundStart) < retryMin && !closed(bg) {
			if !backoff.fail(bg, "protocol listeners", fmt.Errorf("capture ended after %v", time.Since(roundStart).Round(time.Millisecond))) {
				return
			}
			continue
		}
		backoff.ok("protocol listeners")

		if !first {
			s.listen.mail(newHSRP, newVRRP, newLLDP, newCDP)
		}
	}
}

// mailProtocolEntries mails the HSRP/VRRP/LLDP/CDP entries a capture heard
// that were not known before.
func (s *Scanner) mailProtocolEntries(hsrp []models.HSRPEntry, vrrp []models.VRRPEntry, lldp []models.LLDPNeighbor, cdp []models.CDPNeighbor) {
	if s.alertMgr == nil {
		return
	}
	if len(hsrp) > 0 || len(vrrp) > 0 {
		go s.alertMgr.SendProtocolAlerts(hsrp, vrrp)
	}
	if len(lldp) > 0 || len(cdp) > 0 {
		go s.alertMgr.SendDiscoveryAlerts(lldp, cdp)
	}
}

// reverifyHostsAndConflicts probes all known IPv4 hosts (and conflicts) and:
//   - removes conflict entries that resolved to a single MAC
//   - removes hosts that have not responded for `maxMisses` consecutive cycles
//   - clears ARPAlerts for resolved IPs
const maxHostMisses = 5

// reverifyInterval is how often known hosts and conflicts are re-probed.
const reverifyInterval = 30 * time.Second

// reverifyLoop runs reverifyHostsAndConflicts every reverifyInterval until bg
// closes. A pass that takes longer than the interval delays the next one.
func (s *Scanner) reverifyLoop(gen uint64, bg <-chan struct{}) {
	t := time.NewTicker(reverifyInterval)
	defer t.Stop()
	ctx, cancel := stopContext(bg)
	defer cancel()
	for {
		select {
		case <-bg:
			return
		case <-t.C:
			s.reverifyHostsAndConflicts(ctx, gen)
			s.ageSSH()
		}
	}
}

// reverifyHostsAndConflicts re-probes the listed hosts and conflicts. Once
// ctx is done it sends nothing more; what the hosts that answered by then
// said is taken, but the silent ones were not all asked, so their silence is
// no miss.
func (s *Scanner) reverifyHostsAndConflicts(ctx context.Context, gen uint64) {
	me := s.me()
	// With the link down nobody can answer.
	if !s.linkHolds(me) {
		return
	}
	s.bgScanBegin()
	defer s.bgScanEnd()
	// Each family only in a mode that includes it: the mode can be changed
	// from the UI while both addresses are known.
	mode := s.mode()
	if me.ip != nil && mode != models.IPModeIPv6 {
		s.reverifyIPv4(ctx, gen, me)
	}
	if me.ll6 != nil && mode != models.IPModeIPv4 {
		s.reverifyIPv6(ctx, gen, me)
	}
}

// missedLocked counts a missed re-check for each host of IP version version
// that alive says did not answer, and returns those that have now missed
// maxHostMisses in a row. The caller holds s.state.Mu.
func (s *Scanner) missedLocked(version int, alive func(ip string) bool) map[string]bool {
	return s.countMissesLocked(version, alive, true)
}

// answeredLocked is missedLocked for a re-check cut short: it clears the
// count of the hosts that answered and counts no miss, as the silent hosts
// were not all asked. The caller holds s.state.Mu.
func (s *Scanner) answeredLocked(version int, alive func(ip string) bool) {
	s.countMissesLocked(version, alive, false)
}

// countMissesLocked does missedLocked, counting the silent hosts' misses only
// when count is set.
func (s *Scanner) countMissesLocked(version int, alive func(ip string) bool, count bool) map[string]bool {
	s.hostMissMu.Lock()
	defer s.hostMissMu.Unlock()
	rm := make(map[string]bool)
	for _, h := range s.state.Hosts {
		if h.IPVersion != version {
			continue
		}
		// The scanner never answers its own ARP or NDP; it is alive.
		// Nothing is sent to an excluded host, so its silence says nothing.
		// A host an SSH target sees leaves when the target stops seeing it.
		if alive(h.IP) || s.isSelf(h.IP) || netutil.ExcludedHost(h.IP, h.MAC) || len(h.Sources) > 0 {
			delete(s.hostMissCount, h.IP)
			continue
		}
		if !count {
			continue
		}
		s.hostMissCount[h.IP]++
		if s.hostMissCount[h.IP] >= maxHostMisses {
			rm[h.IP] = true
			delete(s.hostMissCount, h.IP)
		}
	}
	return rm
}

func (s *Scanner) reverifyIPv6(ctx context.Context, gen uint64, me *identity) {
	// Send NDP multicast and collect responses. The echo goes out from both
	// the link-local and the global address: nodes answer from the address
	// of the same scope, so from link-local alone the global addresses the
	// scan found (it sends from the global one) never answered and were aged
	// out every few minutes.
	ndpResult, err := ndpScanFromFn(ctx, me.iface, []net.IP{me.ll6, me.ip6}, me.mac, s.snapshotSubnetsV6(), 2*time.Second)
	if err != nil {
		return
	}
	cut := ctx.Err() != nil || !s.linkHolds(me)

	ndpResult.Mu.Lock()
	aliveV6 := make(map[string]bool)
	currentMACs := make(map[string]map[string]bool)
	for ipStr, macs := range ndpResult.Entries {
		aliveV6[ipStr] = true
		set := make(map[string]bool)
		for _, m := range macs {
			set[strings.ToLower(m.String())] = true
		}
		currentMACs[ipStr] = set
	}
	ndpResult.Mu.Unlock()

	var seenMACs []string
	for _, set := range currentMACs {
		for m := range set {
			seenMACs = append(seenMACs, m)
		}
	}
	vendors, unknown := s.sshVendors(seenMACs)
	defer s.lookupMonitorVendors(gen, unknown, nil)

	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	if gen != s.dataGen {
		return
	}
	s.scanAnsweredSetLocked(currentMACs)

	alive := func(ip string) bool { return aliveV6[ip] }
	var rm map[string]bool
	if cut {
		s.answeredLocked(6, alive)
	} else {
		rm = s.missedLocked(6, alive)
	}

	if len(rm) > 0 {
		var kept []models.HostEntry
		for _, h := range s.state.Hosts {
			if rm[h.IP] {
				continue
			}
			kept = append(kept, h)
		}
		s.state.Hosts = kept
		s.forgetHosts(slices.Collect(maps.Keys(rm)))
	}

	if cut {
		// As in reverifyIPv4: a part of the answers settles nothing.
		s.adoptReprobedMACs(6, s.undisputedLocked(currentMACs), vendors)
		return
	}
	s.adoptReprobedMACs(6, currentMACs, vendors)
	hostMAC := make(map[string]string)
	for _, h := range s.state.Hosts {
		if h.IPVersion == 6 {
			hostMAC[h.IP] = strings.ToLower(h.MAC)
		}
	}

	// Clean up NDP spoof alerts. Drop an alert when the host was removed,
	// the flagged (suspicious) MAC no longer advertises that IP, or the
	// address has settled on it: it alone answered and the host is listed
	// with it, as after a move to another device (adoptReprobedMACs). A
	// gateway keeps its MAC, so its alert stays.
	var keptAlerts []models.NDPSpoofAlert
	for _, a := range s.state.NDPAlerts {
		stale := rm[a.IP]
		if !stale {
			if set, probed := currentMACs[a.IP]; probed {
				newMAC := strings.ToLower(a.NewMAC)
				if !set[newMAC] || (len(set) == 1 && hostMAC[a.IP] == newMAC) {
					stale = true
				}
			}
		}
		if stale {
			continue
		}
		keptAlerts = append(keptAlerts, a)
	}
	s.state.NDPAlerts = keptAlerts
	pruneMailed(s.emailedNDPKeys, time.Now())
}

// undisputedLocked returns the answers of currentMACs for the addresses with
// no conflict and no spoof alert. The caller holds s.state.Mu.
func (s *Scanner) undisputedLocked(currentMACs map[string]map[string]bool) map[string]map[string]bool {
	out := maps.Clone(currentMACs)
	for _, c := range s.state.Conflicts {
		delete(out, c.IP)
	}
	for _, a := range s.state.ARPAlerts {
		delete(out, a.IP)
	}
	for _, a := range s.state.NDPAlerts {
		delete(out, a.IP)
	}
	return out
}

// l3OnlyLocked reports whether the IPv4 host h was found with the L3 probe
// only: no MAC is known for it. One whose MAC an SSH target saw is not among
// them, as another device may answer for its address on this link. The
// caller holds s.state.Mu.
func (s *Scanner) l3OnlyLocked(h models.HostEntry) bool {
	return h.IPVersion == 4 && h.MAC == "" && len(s.ssh.scanAt[h.IP]) == 0
}

func (s *Scanner) reverifyIPv4(ctx context.Context, gen uint64, me *identity) {

	s.state.Mu.RLock()
	var ips []net.IP
	// l3Only holds the hosts found with the L3 probe only.
	l3Only := make(map[string]bool)
	s.hostMissMu.Lock()
	for _, h := range s.state.Hosts {
		// One about to leave the list is asked over ARP all the same,
		// unless its subnet is routed: it may be on this link after all.
		if s.l3OnlyLocked(h) && s.hostMissCount[h.IP] < maxHostMisses-1 {
			l3Only[h.IP] = true
		}
	}
	s.hostMissMu.Unlock()
	for _, h := range s.state.Hosts {
		// The scanner's own entry is not probed: an ARP request for its own
		// address from its own address is a gratuitous ARP.
		if h.IPVersion != 4 || s.isSelf(h.IP) {
			continue
		}
		if ip := net.ParseIP(h.IP); ip != nil {
			ips = append(ips, ip)
		}
	}
	for _, c := range s.state.Conflicts {
		delete(l3Only, c.IP)
		if ip := net.ParseIP(c.IP); ip != nil {
			// Avoid duplicate
			already := false
			for _, x := range ips {
				if x.Equal(ip) {
					already = true
					break
				}
			}
			if !already {
				ips = append(ips, ip)
			}
		}
	}
	// Include ARP spoof alert IPs so stale alerts can be reverified/removed
	for _, a := range s.state.ARPAlerts {
		delete(l3Only, a.IP)
		if ip := net.ParseIP(a.IP); ip != nil {
			already := false
			for _, x := range ips {
				if x.Equal(ip) {
					already = true
					break
				}
			}
			if !already {
				ips = append(ips, ip)
			}
		}
	}
	s.state.Mu.RUnlock()

	if len(ips) == 0 {
		return
	}

	result, err := probeIPsFn(ctx, me.iface, me.ip, me.mac, s.snapshotSubnets(), ips, 2*time.Second)
	if err != nil {
		logx.Errorf("reverify error: %v", err)
		return
	}

	currentMACs := make(map[string]map[string]bool)
	addAnswers := func(result *protocol.ARPResult) {
		result.Mu.Lock()
		defer result.Mu.Unlock()
		for ipStr, macs := range result.Entries {
			set := make(map[string]bool)
			for _, m := range macs {
				set[strings.ToLower(m.String())] = true
			}
			currentMACs[ipStr] = set
		}
	}
	addAnswers(result)

	// ProbeIPs asks only in the subnets we have an address in. The hosts of
	// other subnets on this link are asked as the scan found them, over ARP
	// from the subnet's synthetic identity: they are often routed out of
	// another interface, where the L3 probe sends nothing, and were taken
	// off the list without having been asked. Routed hosts have no MAC and
	// can't be ARP-probed (l3Only: the routes do not tell a subnet reached
	// over the default route from one on this link); the L3 probe re-checks
	// those and the ones that did not answer.
	subs := s.snapshotSubnets()
	isAttached := func(ip net.IP) bool {
		for _, sn := range subs {
			if sn.Contains(ip) && me.ip != nil && sn.Contains(me.ip) {
				return true
			}
		}
		return false
	}
	var remoteIPs, arpIPs []net.IP
	for _, ip := range ips {
		if !isAttached(ip) {
			remoteIPs = append(remoteIPs, ip)
			if !l3Only[ip.String()] {
				arpIPs = append(arpIPs, ip)
			}
		}
	}
	if len(arpIPs) > 0 && ctx.Err() == nil {
		_, onLink := splitRemote(subs, me.ip, routedSubnets(me.iface.Name))
		if res := reprobeRemoteFn(ctx, me.iface, onLink, arpIPs, remoteIPs, s.subnetIDs, 2*time.Second); res != nil {
			addAnswers(res)
		}
		remoteIPs = slices.DeleteFunc(remoteIPs, func(ip net.IP) bool { return currentMACs[ip.String()] != nil })
	}
	var aliveL3 map[string]bool
	if ctx.Err() == nil {
		aliveL3 = l3ProbeIPsFn(ctx, remoteIPs, 2*time.Second)
	}
	cut := ctx.Err() != nil || !s.linkHolds(me)
	isLive := func(ip string) bool {
		if _, ok := currentMACs[ip]; ok {
			return true
		}
		return aliveL3[ip]
	}

	var seenMACs []string
	for _, set := range currentMACs {
		for m := range set {
			seenMACs = append(seenMACs, m)
		}
	}
	vendors, unknown := s.sshVendors(seenMACs)
	var m *sshMail
	defer func() { s.lookupMonitorVendors(gen, unknown, m) }()

	s.state.Mu.Lock()
	defer s.state.Mu.Unlock()
	if gen != s.dataGen {
		return
	}
	s.scanAnsweredSetLocked(currentMACs)
	if !cut {
		s.claimSelfConflictsLocked(currentMACs, ips)
	}

	// Update miss counts for IPv4 hosts and decide removals
	var removeHost map[string]bool
	if cut {
		s.answeredLocked(4, isLive)
	} else {
		removeHost = s.missedLocked(4, isLive)
	}

	// Resolve conflicts: keep if multiple MACs still respond, or if we got no
	// response at all, or while an SSH target still sees the other MAC. A
	// re-check cut short may have missed the other MAC's answer, so it
	// resolves no conflict and clears no alert.
	if cut {
		s.adoptReprobedMACs(4, s.undisputedLocked(currentMACs), vendors)
		return
	}
	resolved, keptConflicts, resolvedEntries := s.resolveConflictsLocked(currentMACs, vendors)

	// Apply host removals
	if len(removeHost) > 0 {
		var keptHosts []models.HostEntry
		for _, h := range s.state.Hosts {
			if removeHost[h.IP] {
				continue
			}
			keptHosts = append(keptHosts, h)
		}
		s.state.Hosts = keptHosts
		s.forgetHosts(slices.Collect(maps.Keys(removeHost)))
	}

	// Apply conflict removals
	if len(resolved) > 0 {
		s.state.Conflicts = keptConflicts
	}

	s.adoptReprobedMACs(4, currentMACs, vendors)
	flipped := s.reclassifyLive(currentMACs, time.Now())

	// Clean up ARP spoof alerts. Drop an alert when any of:
	//   - its IP's conflict has resolved,
	//   - the host was removed for being unresponsive, or
	//   - the flagged (suspicious) MAC no longer answers for that IP.
	var keptAlerts []models.ARPSpoofAlert
	for _, a := range s.state.ARPAlerts {
		stale := resolved[a.IP] || removeHost[a.IP]
		if !stale {
			if set, probed := currentMACs[a.IP]; probed {
				if !set[strings.ToLower(a.NewMAC)] {
					stale = true
				}
			}
		}
		if stale {
			continue
		}
		keptAlerts = append(keptAlerts, a)
	}
	s.state.ARPAlerts = keptAlerts

	now := time.Now()
	pruneMailed(s.emailedARPKeys, now)
	pruneMailed(s.emailedResolvedKeys, now)
	var mailResolved []models.ConflictResolvedEntry
	for _, e := range resolvedEntries {
		if mailDue(s.emailedResolvedKeys, resolvedMailKey(e), now) {
			mailResolved = append(mailResolved, e)
		}
	}
	m = s.queueSSHMailLocked(sshChanges{conflicts: flipped, resolved: mailResolved})
}

// resolveConflictsLocked sorts the conflicts by what the re-check found:
// those to keep, and those resolved, with the resolved entries to mail.
// The caller holds s.state.Mu.
func (s *Scanner) resolveConflictsLocked(currentMACs map[string]map[string]bool, vendors map[string]string) (resolved map[string]bool, keptConflicts []models.ConflictEntry, resolvedEntries []models.ConflictResolvedEntry) {
	resolved = make(map[string]bool)
	for _, c := range s.state.Conflicts {
		set, probed := currentMACs[c.IP]
		if !probed || len(set) >= 2 || s.ssh.opened[c.IP] {
			keptConflicts = append(keptConflicts, c)
			continue
		}
		resolved[c.IP] = true

		// Build resolved entry with current MAC info
		var curMAC, curVendor string
		for m := range set {
			curMAC = m
			if db := s.ouiDB(); db != nil {
				curVendor = vendors[m]
			}
			break
		}
		// Find where removed MACs went (new IP from host list)
		removedNewIPs := make(map[string]string)
		curLower := strings.ToLower(curMAC)
		for _, m := range c.MACs {
			if strings.ToLower(m) == curLower {
				continue
			}
			// Look up this MAC in host list for its current IP
			mLower := strings.ToLower(m)
			for _, h := range s.state.Hosts {
				if strings.ToLower(h.MAC) == mLower && h.IP != c.IP {
					removedNewIPs[m] = h.IP
					break
				}
			}
		}

		resolvedEntries = append(resolvedEntries, models.ConflictResolvedEntry{
			IP:            c.IP,
			Hostname:      c.Hostname,
			PrevMACs:      c.MACs,
			PrevVendors:   c.Vendors,
			CurrentMAC:    curMAC,
			CurrentVendor: curVendor,
			RemovedNewIPs: removedNewIPs,
			Subnet:        c.Subnet,
		})
	}
	return resolved, keptConflicts, resolvedEntries
}

// repeatMailWindow is how long the same alert is not mailed again.
const repeatMailWindow = 24 * time.Hour

// mailDue reports whether the alert under key is to be mailed now, and
// records it as mailed if so.
func mailDue(mailed map[string]time.Time, key string, now time.Time) bool {
	if t, ok := mailed[key]; ok && now.Sub(t) < repeatMailWindow {
		return false
	}
	mailed[key] = now
	return true
}

// pruneMailed forgets alerts mailed longer ago than repeatMailWindow.
func pruneMailed(mailed map[string]time.Time, now time.Time) {
	for k, t := range mailed {
		if now.Sub(t) >= repeatMailWindow {
			delete(mailed, k)
		}
	}
}

func resolvedMailKey(e models.ConflictResolvedEntry) string {
	prev := make([]string, len(e.PrevMACs))
	for i, m := range e.PrevMACs {
		prev[i] = strings.ToLower(m)
	}
	sort.Strings(prev)
	return e.IP + "|" + strings.Join(prev, ",") + ">" + strings.ToLower(e.CurrentMAC)
}

// hostBaseline returns the address-to-MAC table the ARP (version 4) or NDP
// (version 6) watch checks replies against: each host's MAC (every MAC of a
// bond) and every MAC of an open conflict. It is built anew for each watch
// window from the current state, so once the re-check has adopted a device's
// new MAC for an address (adoptReprobedMACs), that MAC is no longer reported
// as a change.
func (s *Scanner) hostBaseline(version int) map[string][]string {
	baseline := make(map[string][]string)
	add := func(ip, mac string) {
		mac = strings.ToLower(mac)
		if mac == "" || slices.Contains(baseline[ip], mac) {
			return
		}
		baseline[ip] = append(baseline[ip], mac)
	}
	s.state.Mu.RLock()
	defer s.state.Mu.RUnlock()
	for _, h := range s.state.Hosts {
		if h.IPVersion != version {
			continue
		}
		add(h.IP, h.MAC)
		for _, m := range h.BondMACs {
			add(h.IP, m)
		}
	}
	for _, c := range s.state.Conflicts {
		if ip := net.ParseIP(c.IP); ip == nil || (ip.To4() != nil) != (version == 4) {
			continue
		}
		for _, m := range c.MACs {
			add(c.IP, m)
		}
	}
	return baseline
}

// ndpBaseline is hostBaseline(6) with every MAC the scan saw for an address
// added while the host there is still listed with one of them. An IPv6
// address answered from several MACs that are not one bond opens no conflict
// and is listed with the first of them, so without the scan's MACs the
// others would be reported as changes at once. Once the address has moved to
// another device, or its host is gone, the scan's MACs are left out: the old
// device's MAC would otherwise be held against the new one when it is seen
// again.
func (s *Scanner) ndpBaseline() map[string][]string {
	baseline := s.hostBaseline(6)
	if s.ndpResult == nil {
		return baseline
	}
	s.ndpResult.Mu.Lock()
	defer s.ndpResult.Mu.Unlock()
	for ip, macs := range s.ndpResult.Entries {
		listed := baseline[ip]
		if !slices.ContainsFunc(macs, func(hw net.HardwareAddr) bool {
			return slices.Contains(listed, strings.ToLower(hw.String()))
		}) {
			continue
		}
		for _, hw := range macs {
			if m := strings.ToLower(hw.String()); !slices.Contains(baseline[ip], m) {
				baseline[ip] = append(baseline[ip], m)
			}
		}
	}
	return baseline
}

// adoptReprobedMACs records a host's new MAC when the re-check found exactly
// one MAC answering for its address and it is not the one listed, as when
// DHCP hands the address to another device or a device moves from one NIC to
// another. The ARP or NDP watch reports such a change once; without this the
// listed MAC never changed, so for IPv4 the watch reported it again after
// every re-check and the conflict it opened was resolved and reopened every
// 30 seconds, and for IPv6 the NDP alert stayed for good. Gateways keep their
// listed MAC, so a spoofed gateway goes on being reported.
// version picks IPv4 (ARP) or IPv6 (NDP) hosts. The caller holds s.state.Mu.
func (s *Scanner) adoptReprobedMACs(version int, currentMACs map[string]map[string]bool, vendors map[string]string) {
	var adopted []models.HostEntry
	for i := range s.state.Hosts {
		h := &s.state.Hosts[i]
		if h.IPVersion != version || h.MAC == "" || s.isSelf(h.IP) {
			continue
		}
		set := currentMACs[h.IP]
		if len(set) != 1 {
			continue
		}
		var mac string
		for m := range set {
			mac = m
		}
		if strings.EqualFold(h.MAC, mac) || slices.ContainsFunc(h.BondMACs, func(b string) bool { return strings.EqualFold(b, mac) }) {
			continue
		}
		if ip := net.ParseIP(h.IP); ip != nil && netutil.IsGateway(ip) {
			continue
		}
		logx.Infof("%s now answers from %s (was %s)", h.IP, mac, h.MAC)
		h.MAC = mac
		h.Vendor = vendors[mac]
		if h.Vendor == "" {
			h.Vendor = "Unknown"
		}
		h.IsBond, h.BondMACs, h.BondVendors = false, nil, nil
		// The name and services were the old device's.
		h.Hostname, h.Note = "", ""
		adopted = append(adopted, *h)
	}
	if len(adopted) == 0 {
		return
	}
	ips := make([]string, len(adopted))
	for i, h := range adopted {
		ips[i] = h.IP
	}
	s.forgetHosts(ips)
	s.queueNoteScan(adopted)
	s.nameJobs.Add(1)
	go func() {
		defer s.nameJobs.Done()
		ctx, cancel := s.liveContext()
		defer cancel()
		s.resolveHostnames(ctx)
	}()
}

// reclassifyLive classifies the conflicts again with only the IPv4 hosts that
// answered this re-check from their listed MAC. When a conflict is added, a
// host listed with one of its MACs at another address marks it as one
// machine's second NIC; that host may be gone already, as when a PC that had
// one address by DHCP is set by hand to an address in use. Such a conflict
// is genuine, and it is returned (once per repeatMailWindow) to be mailed.
// The caller holds s.state.Mu.
func (s *Scanner) reclassifyLive(currentMACs map[string]map[string]bool, now time.Time) []models.ConflictEntry {
	if len(s.state.Conflicts) == 0 {
		return nil
	}
	var live []models.HostEntry
	for _, h := range s.state.Hosts {
		if h.IPVersion != 4 || s.isSelf(h.IP) {
			live = append(live, h)
			continue
		}
		set := currentMACs[h.IP]
		ok := set[strings.ToLower(h.MAC)]
		for _, m := range h.BondMACs {
			ok = ok || set[strings.ToLower(m)]
		}
		if ok {
			live = append(live, h)
		}
	}
	was := make(map[string]string, len(s.state.Conflicts))
	for _, c := range s.state.Conflicts {
		was[c.IP] = c.Kind
	}
	s.classifyLocked(s.state.Conflicts, live)
	pruneMailed(s.emailedFlipKeys, now)
	var flipped []models.ConflictEntry
	for _, c := range s.state.Conflicts {
		if c.Kind != "conflict" || was[c.IP] != "likely" {
			continue
		}
		macs := lowerMACs(c.MACs)
		sort.Strings(macs)
		if mailDue(s.emailedFlipKeys, c.IP+"|"+strings.Join(macs, ","), now) {
			flipped = append(flipped, c)
		}
	}
	return flipped
}

// backgroundARPMonitor continuously monitors ARP traffic for spoofing
func (s *Scanner) backgroundARPMonitor(gen uint64, bg <-chan struct{}) {
	me := s.me()
	if s.arpResult == nil {
		return
	}

	// Find gateway IP (routing table first, then DHCP)
	gatewayIP := netutil.GetDefaultGateway()
	if gatewayIP == "" {
		s.state.Mu.RLock()
		for _, srv := range s.state.DHCPServers {
			if srv.Router != "" {
				gatewayIP = srv.Router
				break
			}
		}
		s.state.Mu.RUnlock()
	}

	var backoff retryBackoff
	for {
		select {
		case <-bg:
			return
		default:
		}

		baseline := s.hostBaseline(4)
		begin := time.Now()
		alerts, observed, err := monitorARPFn(me.iface.Name, baseline, gatewayIP, s.subnetOf, 5*time.Second, bg)
		if err != nil {
			if !backoff.fail(bg, "ARP monitor", err) {
				return
			}
			continue
		}
		backoff.ok("ARP monitor")
		s.watched(4, gen, begin)

		if len(alerts) > 0 {
			s.readMachineMACs()
			alerts = slices.DeleteFunc(alerts, func(a models.ARPSpoofAlert) bool {
				return a.AlertType == "spoof" && s.isSelfAt(a.IP, a.NewMAC)
			})
		}

		// Passively learn newly-appeared hosts and subnets from observed traffic.
		s.ingestObserved(gen, bg, observed, baseline)

		if len(alerts) > 0 {
			var alertMACs []string
			for _, a := range alerts {
				alertMACs = append(append(alertMACs, a.OldMACs...), a.NewMAC)
			}
			vendors, unknown := s.sshVendors(alertMACs)
			var newARPAlerts []models.ARPSpoofAlert
			s.state.Mu.Lock()
			if gen != s.dataGen {
				s.state.Mu.Unlock()
				return
			}
			index := make(map[string]int, len(s.state.ARPAlerts))
			listed := make(map[string]int)
			for i, e := range s.state.ARPAlerts {
				index[arpAlertKey(e)] = i
				if e.IP != protocol.OverflowIP {
					listed[e.AlertType+":"+e.Severity]++
				}
			}
			added := make(map[string]int)
			for _, a := range alerts {
				if s.leftScan(a.IP) {
					continue
				}
				key := arpAlertKey(a)
				i, merged := index[key]
				kind := a.AlertType + ":" + a.Severity
				if !merged && a.IP != protocol.OverflowIP && (added[kind] >= protocol.MaxWindowAlerts || listed[kind] >= spoofAlertBound(a.Severity)) {
					a = protocol.ARPOverflowAlert(a, s.findSubnet(net.ParseIP(a.IP)))
					key = arpAlertKey(a)
					i, merged = index[key]
				}
				if merged {
					e := &s.state.ARPAlerts[i]
					e.Count += a.Count
					e.Timestamp = a.Timestamp
					if e.IP == protocol.OverflowIP && mailDue(s.emailedARPKeys, key, time.Now()) {
						newARPAlerts = append(newARPAlerts, *e)
					}
					continue
				}
				index[key] = len(s.state.ARPAlerts)
				if a.IP == protocol.OverflowIP {
					s.state.ARPAlerts = append(s.state.ARPAlerts, a)
					if mailDue(s.emailedARPKeys, key, time.Now()) {
						newARPAlerts = append(newARPAlerts, a)
					}
				} else {
					added[kind]++
					listed[kind]++
					a.Subnet = s.findSubnet(net.ParseIP(a.IP))
					for _, m := range a.OldMACs {
						a.OldVendors = append(a.OldVendors, vendors[m])
					}
					a.NewVendor = vendors[a.NewMAC]
					var conflictMACs []string
					for _, m := range a.OldMACs {
						conflictMACs = append(conflictMACs, strings.ToLower(m))
					}
					conflictMACs = append(conflictMACs, strings.ToLower(a.NewMAC))
					conflictVendors := append(append([]string{}, a.OldVendors...), a.NewVendor)
					s.state.ARPAlerts = append(s.state.ARPAlerts, a)
					// Skip conflict if all MACs are identical (duplicate ARP replies, not real conflict)
					allSame := true
					for _, m := range conflictMACs {
						if m != conflictMACs[0] {
							allSame = false
							break
						}
					}
					if !allSame {
						// Check if conflict already exists for this IP
						exists := false
						for _, c := range s.state.Conflicts {
							if c.IP == a.IP {
								exists = true
								break
							}
						}
						if !exists {
							s.state.Conflicts = append(s.state.Conflicts, models.ConflictEntry{
								IP:      a.IP,
								MACs:    conflictMACs,
								Vendors: conflictVendors,
								Subnet:  a.Subnet,
							})
							s.classifyLocked(s.state.Conflicts, s.state.Hosts)
						}
					}
					if mailDue(s.emailedARPKeys, key, time.Now()) {
						newARPAlerts = append(newARPAlerts, a)
					}
				}
			}
			m := s.queueSSHMailLocked(sshChanges{arp: newARPAlerts})
			s.state.Mu.Unlock()
			s.lookupMonitorVendors(gen, unknown, m)
		}
	}
}

// processNDPResults converts NDPResult into Hosts (IPv6)
func (s *Scanner) processNDPResults(gen uint64, result *protocol.NDPResult) {
	s.readMachineMACs()
	result.Mu.Lock()
	defer result.Mu.Unlock()
	s.claimSelf(result.Entries)

	// Build set of MACs that have a global (non-link-local) address
	globalMACs := make(map[string]bool)
	for ipStr, macs := range result.Entries {
		ip := net.ParseIP(ipStr)
		if ip != nil && !ip.IsLinkLocalUnicast() {
			for _, m := range macs {
				globalMACs[m.String()] = true
			}
		}
	}

	var hosts []models.HostEntry
	vendors, unknown := s.scanVendors(result.Entries, true)
	db := s.ouiDB()

	for ipStr, macs := range result.Entries {
		ip := net.ParseIP(ipStr)
		mac := macs[0]
		macStr := mac.String()

		// Skip link-local if this MAC already has a global address
		if ip != nil && ip.IsLinkLocalUnicast() && globalMACs[macStr] {
			continue
		}

		vendor := vendors[macStr]

		host := models.HostEntry{
			IP:        ipStr,
			MAC:       macStr,
			Vendor:    vendor,
			Subnet:    s.findSubnet(ip),
			IPVersion: 6,
		}

		if len(macs) > 1 {
			devGroups := netutil.GroupMACsByDevice(macs)
			if len(devGroups) == 1 {
				var macStrs, vendorStrs []string
				for _, m := range macs {
					macStrs = append(macStrs, m.String())
					if db != nil {
						vendorStrs = append(vendorStrs, vendors[m.String()])
					}
				}
				host.IsBond = true
				host.BondMACs = macStrs
				host.BondVendors = vendorStrs
			}
		}

		hosts = append(hosts, host)
	}
	for _, self := range s.selfHosts(6) {
		if _, found := result.Entries[self.IP]; !found {
			hosts = append(hosts, self)
		}
	}

	// Sort by IP
	ips := make([]string, len(hosts))
	for i, h := range hosts {
		ips[i] = h.IP
	}
	netutil.SortIPStrings(ips)
	ipIndex := make(map[string]int)
	for i, ip := range ips {
		ipIndex[ip] = i
	}
	sorted := make([]models.HostEntry, len(hosts))
	for _, h := range hosts {
		sorted[ipIndex[h.IP]] = h
	}

	if !s.writeResult(gen, func() {
		s.ndpResult = result
		sorted = slices.DeleteFunc(sorted, func(h models.HostEntry) bool { return s.leftScan(h.IP) })
		// Preserve hosts from other IP versions (e.g. IPv4 from ARP), and
		// the excluded hosts found before: nothing is sent to them now.
		var keep []models.HostEntry
		for _, h := range s.state.Hosts {
			if _, scanned := ipIndex[h.IP]; h.IPVersion != 6 || (!scanned && (netutil.ExcludedHost(h.IP, h.MAC) || len(h.Sources) > 0)) {
				keep = append(keep, h)
			}
		}
		s.carrySourcesLocked(sorted)
		s.state.Hosts = append(keep, sorted...)
	}) {
		return
	}
	s.lookupScanVendors(gen, hostIPs(sorted), unknown, nil)
}

// processDHCPv6Results converts DHCPv6ServerInfo to DHCPv6ServerJSON
func (s *Scanner) processDHCPv6Results(gen uint64, servers []models.DHCPv6ServerInfo) {
	var macs []string
	for _, srv := range servers {
		if srv.ServerMAC != nil {
			macs = append(macs, srv.ServerMAC.String())
		}
	}
	vendors, unknown := s.sshVendors(macs)
	var result []models.DHCPv6ServerJSON
	for _, srv := range servers {
		entry := models.DHCPv6ServerJSON{
			Preference:    srv.Preference,
			ValidLifetime: srv.ValidLifetime,
		}
		if srv.ServerIP != nil {
			entry.ServerIP = srv.ServerIP.String()
		}
		if srv.ServerMAC != nil {
			entry.ServerMAC = srv.ServerMAC.String()
			if s.ouiDB() != nil {
				entry.Vendor = vendors[entry.ServerMAC]
			}
		}
		for _, dns := range srv.DNSServers {
			entry.DNSServers = append(entry.DNSServers, dns.String())
		}
		entry.DomainSearch = srv.DomainSearch
		result = append(result, entry)
	}

	var m *sshMail
	if !s.writeResult(gen, func() {
		s.state.DHCPv6Servers = result
		m = s.queueSSHMailLocked(sshChanges{dhcpv6: slices.Clone(result)})
	}) {
		return
	}
	s.lookupScanVendors(gen, nil, unknown, m)
}

// backgroundNDPMonitor continuously monitors NDP traffic for spoofing
func (s *Scanner) backgroundNDPMonitor(gen uint64, bg <-chan struct{}) {
	me := s.me()
	if s.ndpResult == nil {
		return
	}

	gatewayIPv6 := netutil.GetDefaultGatewayV6()

	var backoff retryBackoff
	for {
		select {
		case <-bg:
			return
		default:
		}

		baseline := s.ndpBaseline()
		begin := time.Now()
		alerts, observed, err := monitorNDPFn(me.iface.Name, baseline, gatewayIPv6, 5*time.Second, bg)
		if err != nil {
			if !backoff.fail(bg, "NDP monitor", err) {
				return
			}
			continue
		}
		backoff.ok("NDP monitor")
		s.watched(6, gen, begin)

		if len(alerts) > 0 {
			s.readMachineMACs()
			alerts = slices.DeleteFunc(alerts, func(a models.NDPSpoofAlert) bool {
				return a.AlertType == "spoof" && s.isSelfAt(a.IP, a.NewMAC)
			})
		}

		// Passively learn newly-appeared IPv6 hosts and subnets.
		s.ingestObservedV6(gen, bg, observed, baseline)

		if len(alerts) > 0 {
			var alertMACs []string
			for _, a := range alerts {
				alertMACs = append(append(alertMACs, a.OldMACs...), a.NewMAC)
			}
			vendors, unknown := s.sshVendors(alertMACs)
			var newNDPAlerts []models.NDPSpoofAlert
			s.state.Mu.Lock()
			if gen != s.dataGen {
				s.state.Mu.Unlock()
				return
			}
			index := make(map[string]int, len(s.state.NDPAlerts))
			listed := make(map[string]int)
			for i, e := range s.state.NDPAlerts {
				index[ndpAlertKey(e)] = i
				if e.IP != protocol.OverflowIP {
					listed[e.AlertType+":"+e.Severity]++
				}
			}
			added := make(map[string]int)
			for _, a := range alerts {
				if s.leftScan(a.IP) {
					continue
				}
				key := ndpAlertKey(a)
				i, merged := index[key]
				kind := a.AlertType + ":" + a.Severity
				if !merged && a.IP != protocol.OverflowIP && (added[kind] >= protocol.MaxWindowAlerts || listed[kind] >= spoofAlertBound(a.Severity)) {
					a = protocol.NDPOverflowAlert(a)
					key = ndpAlertKey(a)
					i, merged = index[key]
				}
				if merged {
					e := &s.state.NDPAlerts[i]
					e.Count += a.Count
					e.Timestamp = a.Timestamp
					if e.IP == protocol.OverflowIP && mailDue(s.emailedNDPKeys, key, time.Now()) {
						newNDPAlerts = append(newNDPAlerts, *e)
					}
					continue
				}
				index[key] = len(s.state.NDPAlerts)
				if a.IP != protocol.OverflowIP {
					added[kind]++
					listed[kind]++
					for _, m := range a.OldMACs {
						a.OldVendors = append(a.OldVendors, vendors[m])
					}
					a.NewVendor = vendors[a.NewMAC]
				}
				s.state.NDPAlerts = append(s.state.NDPAlerts, a)
				if mailDue(s.emailedNDPKeys, key, time.Now()) {
					newNDPAlerts = append(newNDPAlerts, a)
				}
			}
			m := s.queueSSHMailLocked(sshChanges{ndp: newNDPAlerts})
			s.state.Mu.Unlock()
			s.lookupMonitorVendors(gen, unknown, m)
		}
	}
}

// arpAlertKey is the key the ARP watch merges alerts by. The type is part of
// it: a MAC flap (critical) after a spoof (warning) by the same MAC is an
// alert of its own. An overflow alert is one for each type, severity and
// subnet.
func arpAlertKey(a models.ARPSpoofAlert) string {
	if a.IP == protocol.OverflowIP {
		return a.AlertType + ":" + a.IP + ":" + a.Severity + ":" + a.Subnet
	}
	return a.AlertType + ":" + a.IP + ":" + a.NewMAC
}

// ndpAlertKey is arpAlertKey for NDP alerts, which have no subnet.
func ndpAlertKey(a models.NDPSpoofAlert) string {
	if a.IP == protocol.OverflowIP {
		return a.AlertType + ":" + a.IP + ":" + a.Severity
	}
	return a.AlertType + ":" + a.IP + ":" + a.NewMAC
}

// maxSpoofAlerts and maxCriticalSpoofAlerts bound the alerts of each type
// and severity the ARP and NDP alert lists hold. Past the bound, and past
// protocol.MaxWindowAlerts new alerts of a type and severity in one watch
// window, the alerts already listed are still counted and new ones are
// counted in an overflow alert (protocol.OverflowIP as the IP). Each type
// and severity has a bound of its own, so a flood of MAC mismatches does not
// keep a spoof of the gateway from being listed.
const (
	maxSpoofAlerts         = 1024
	maxCriticalSpoofAlerts = 256
)

// spoofAlertBound returns the bound of the alerts of a type with severity.
func spoofAlertBound(severity string) int {
	if severity == "critical" {
		return maxCriticalSpoofAlerts
	}
	return maxSpoofAlerts
}

// subnetOf returns the subnet of ip, or "" when it is in none.
func (s *Scanner) subnetOf(ip string) string {
	return s.findSubnet(net.ParseIP(ip))
}

// maxProtoEntries bounds each of the HSRP, VRRP, LLDP and CDP lists. Their
// keys come from the frames, so a device sending frames with a new device or
// group ID each time grew a list, its API answer and its mails without end.
// Past the bound, entries already known are still updated and new ones are
// dropped (dedup keeps known entries first and appends new ones).
const maxProtoEntries = 1024

// capEntries cuts list to maxProtoEntries and drops from added the entries
// that did not make it, which are the last of added.
func capEntries[T any](list, added []T) ([]T, []T) {
	if over := len(list) - maxProtoEntries; over > 0 {
		list = list[:maxProtoEntries]
		added = added[:max(0, len(added)-over)]
	}
	return list, added
}

// newEntries returns the entries whose key is not among known's, each once.
func newEntries[T any](known, entries []T, key func(T) string) []T {
	seen := make(map[string]bool, len(known)+len(entries))
	for _, e := range known {
		seen[key(e)] = true
	}
	var out []T
	for _, e := range entries {
		if k := key(e); !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	return out
}

// Deduplication helpers
func deduplicateHSRP(entries []models.HSRPEntry) []models.HSRPEntry {
	seen := make(map[string]int)
	for i, e := range entries {
		key := fmt.Sprintf("%d-%d-%s", e.Version, e.Group, e.SourceIP)
		if idx, ok := seen[key]; ok {
			entries[idx] = e
		} else {
			seen[key] = i
		}
	}
	var result []models.HSRPEntry
	added := make(map[string]bool)
	for _, e := range entries {
		key := fmt.Sprintf("%d-%d-%s", e.Version, e.Group, e.SourceIP)
		if !added[key] {
			added[key] = true
			result = append(result, e)
		}
	}
	return result
}

func deduplicateVRRP(entries []models.VRRPEntry) []models.VRRPEntry {
	seen := make(map[string]int)
	for i, e := range entries {
		key := fmt.Sprintf("%d-%s", e.RouterID, e.SourceIP)
		if idx, ok := seen[key]; ok {
			entries[idx] = e
		} else {
			seen[key] = i
		}
	}
	var result []models.VRRPEntry
	added := make(map[string]bool)
	for _, e := range entries {
		key := fmt.Sprintf("%d-%s", e.RouterID, e.SourceIP)
		if !added[key] {
			added[key] = true
			result = append(result, e)
		}
	}
	return result
}

func deduplicateLLDP(entries []models.LLDPNeighbor) []models.LLDPNeighbor {
	seen := make(map[string]int)
	for i, e := range entries {
		key := e.ChassisID + "-" + e.PortID
		if idx, ok := seen[key]; ok {
			entries[idx] = e
		} else {
			seen[key] = i
		}
	}
	var result []models.LLDPNeighbor
	added := make(map[string]bool)
	for _, e := range entries {
		key := e.ChassisID + "-" + e.PortID
		if !added[key] {
			added[key] = true
			result = append(result, e)
		}
	}
	return result
}

func deduplicateCDP(entries []models.CDPNeighbor) []models.CDPNeighbor {
	seen := make(map[string]int)
	for i, e := range entries {
		key := e.DeviceID + "-" + e.PortID
		if idx, ok := seen[key]; ok {
			entries[idx] = e
		} else {
			seen[key] = i
		}
	}
	var result []models.CDPNeighbor
	added := make(map[string]bool)
	for _, e := range entries {
		key := e.DeviceID + "-" + e.PortID
		if !added[key] {
			added[key] = true
			result = append(result, e)
		}
	}
	return result
}
