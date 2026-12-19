package netutil

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// Conntrack exemption for the SYN scan.
//
// Scan probes go out an AF_INET SOCK_RAW socket, so each one walks the kernel
// output path and conntrack allocates an entry for it. A full 1-65535 sweep is
// 65535 entries per host and each sits in SYN_SENT for
// nf_conntrack_tcp_timeout_syn_sent (120s by default), so the table fills long
// before the sweep ends and the kernel starts dropping packets that have
// nothing to do with the scan ("nf_conntrack: table full, dropping packet").
//
// The scan never needs those entries: replies are read straight off an
// AF_PACKET socket, not through the socket layer, and the scan keeps no state
// the kernel could help with. Exempting the scan's own source port is enough,
// and every other flow on the box stays tracked - NAT for containers and the
// like is untouched.
//
// Each run gets its own table, named after its source port, so two instances
// (one per interface) cannot take each other's exemption down.
const notrackPrefix = "net_finder_notrack"

var (
	notrackMu    sync.Mutex // the signal handler can remove while main installs
	notrackTable string
)

// InstallScanNotrack takes the scan's source port out of connection tracking.
// The table belongs to this run alone, so building and removing it cannot
// disturb rules anybody else put in place.
func InstallScanNotrack(port uint16) error {
	notrackMu.Lock()
	defer notrackMu.Unlock()
	removeStaleNotrack()
	notrackTable = fmt.Sprintf("%s_%d", notrackPrefix, port)

	script := fmt.Sprintf(`table inet %[1]s {
	chain output {
		type filter hook output priority -300; policy accept;
		tcp sport %[2]d notrack
	}
	chain prerouting {
		type filter hook prerouting priority -300; policy accept;
		tcp dport %[2]d notrack
	}
}
`, notrackTable, port)

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		notrackTable = ""
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(string(out)))
	}

	return nil
}

// RemoveScanNotrack puts the port back under connection tracking.
func RemoveScanNotrack() {
	notrackMu.Lock()
	defer notrackMu.Unlock()
	if notrackTable == "" {
		return
	}
	_ = exec.Command("nft", "delete", "table", "inet", notrackTable).Run()
	notrackTable = ""
}

// removeStaleNotrack deletes exemption tables left by runs that were killed
// before they could clean up. A run holds its port open for its whole life
// (PickScanSrcPort), so a table whose port can be bound now has no owner.
// The unsuffixed name is what versions before per-run tables used.
func removeStaleNotrack() {
	out, err := exec.Command("nft", "list", "tables", "inet").Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[0] != "table" || f[1] != "inet" {
			continue
		}
		name := f[2]
		if name != notrackPrefix {
			p, ok := strings.CutPrefix(name, notrackPrefix+"_")
			if !ok {
				continue
			}
			port, err := strconv.Atoi(p)
			if err != nil || port <= 0 || port > 65535 || portInUse(port) {
				continue
			}
		}
		_ = exec.Command("nft", "delete", "table", "inet", name).Run()
	}
}

func portInUse(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return true
	}
	ln.Close()
	return false
}

// Without the exemption every SYN holds a conntrack entry for the SYN_SENT
// timeout. ConntrackSafeSYNRate returns the send rate at which those entries
// stay within a quarter of the table, leaving the rest to the host's own
// traffic, and the figures it used. It returns 0 when the host has no
// conntrack table to fill (the module is not loaded).
func ConntrackSafeSYNRate() (int, string) {
	return conntrackSafeRate(conntrackMaxFile, conntrackSynSentFile)
}

// ConntrackSafeProbeRate is ConntrackSafeSYNRate for the routed L3 probes.
// Their TCP connects go through the kernel socket layer from ephemeral ports,
// which the SYN scan exemption never covers, so each connect to an address
// that does not answer holds a SYN_SENT entry for the same timeout.
func ConntrackSafeProbeRate() (int, string) {
	return conntrackSafeRate(conntrackMaxFile, conntrackSynSentFile)
}

func conntrackSafeRate(maxFile, synSentFile string) (int, string) {
	max, err := readProcInt(maxFile)
	if err != nil || max <= 0 {
		return 0, ""
	}
	timeout, err := readProcInt(synSentFile)
	if err != nil || timeout <= 0 {
		timeout = 120
	}
	rate := max / 4 / timeout
	if rate < minSafeSYNRate {
		rate = minSafeSYNRate
	}
	return rate, fmt.Sprintf("nf_conntrack_max %d, SYN_SENT timeout %ds", max, timeout)
}

const (
	conntrackMaxFile     = "/proc/sys/net/netfilter/nf_conntrack_max"
	conntrackSynSentFile = "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_syn_sent"
	minSafeSYNRate       = 10
)

func readProcInt(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}
