package netutil

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// The scan exclusion list: addresses, subnets, MACs and vendor prefixes no
// probe is aimed at. Every path that sends to one host asks Excluded right
// before it sends, so a change takes effect on a scan that is running.

// MaxExcludeRules is the most rules the list takes.
const MaxExcludeRules = 1024

// ExcludeRules is a parsed exclusion list.
type ExcludeRules struct {
	nets []*net.IPNet
	macs []net.HardwareAddr // a full MAC (6 bytes) or a vendor prefix (3 bytes)
}

// Len is how many rules the list holds.
func (r *ExcludeRules) Len() int {
	if r == nil {
		return 0
	}
	return len(r.nets) + len(r.macs)
}

// Empty reports whether the list holds no rule.
func (r *ExcludeRules) Empty() bool { return r == nil || len(r.nets) == 0 && len(r.macs) == 0 }

// MatchIP reports whether ip is in one of the addresses or subnets.
func (r *ExcludeRules) MatchIP(ip net.IP) bool {
	if r == nil || ip == nil {
		return false
	}
	for _, n := range r.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// MatchMAC reports whether mac is one of the MACs or has one of the vendor
// prefixes.
func (r *ExcludeRules) MatchMAC(mac net.HardwareAddr) bool {
	if r == nil || len(mac) != 6 {
		return false
	}
	for _, m := range r.macs {
		if bytes.Equal(mac[:len(m)], m) {
			return true
		}
	}
	return false
}

// ExcludeLineError is a line of the list that is not a rule.
type ExcludeLineError struct {
	Line int
	Text string
}

func (e *ExcludeLineError) Error() string {
	return fmt.Sprintf("line %d: %q is not an IP address, a subnet (CIDR), a MAC or a vendor prefix (the first 3 bytes of a MAC)", e.Line, e.Text)
}

// ParseExcludeRules reads an exclusion list: one rule a line, an IPv4 or IPv6
// address, an IPv4 or IPv6 subnet in CIDR form, a MAC, or the first three
// bytes of a MAC (its vendor prefix). Anything after # is a comment, and blank
// lines are skipped.
func ParseExcludeRules(lines []string) (*ExcludeRules, error) {
	r := &ExcludeRules{}
	count := 0
	for i, raw := range lines {
		text := raw
		if at := strings.IndexByte(text, '#'); at >= 0 {
			text = text[:at]
		}
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		count++
		if count > MaxExcludeRules {
			return nil, fmt.Errorf("the list holds more than %d rules", MaxExcludeRules)
		}
		if n, ok := parseExcludeIP(text); ok {
			r.nets = append(r.nets, n)
			continue
		}
		if m, ok := parseExcludeMAC(text); ok {
			r.macs = append(r.macs, m)
			continue
		}
		return nil, &ExcludeLineError{Line: i + 1, Text: text}
	}
	return r, nil
}

func parseExcludeIP(s string) (*net.IPNet, bool) {
	if strings.Contains(s, "/") {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, false
		}
		return n, true
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, false
	}
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, true
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, true
}

// parseExcludeMAC reads a MAC or a vendor prefix written with : or -
// between the bytes.
func parseExcludeMAC(s string) (net.HardwareAddr, bool) {
	parts := strings.FieldsFunc(s, func(c rune) bool { return c == ':' || c == '-' })
	if len(parts) != 6 && len(parts) != 3 {
		return nil, false
	}
	out := make(net.HardwareAddr, 0, len(parts))
	for _, p := range parts {
		if len(p) != 2 {
			return nil, false
		}
		b, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return nil, false
		}
		out = append(out, byte(b))
	}
	return out, true
}

var (
	excludeRules atomic.Pointer[ExcludeRules]
	// excludeMACs holds the MAC the scanner learned for each address, so a
	// MAC or vendor prefix rule can tell which addresses it covers.
	excludeMACs   = map[string]net.HardwareAddr{} // by address in text form
	excludeMACsMu sync.RWMutex
)

// maxExcludeMACs bounds excludeMACs, which is kept until the program ends:
// past it no further address is noted, so forged senders cannot grow it
// without end. It is more than one sweep can record.
const maxExcludeMACs = 1 << 18

// SetExcludeRules puts a parsed list in effect.
func SetExcludeRules(r *ExcludeRules) { excludeRules.Store(r) }

// NoteMAC tells the exclusion check the MAC an address answered from.
func NoteMAC(ip net.IP, mac net.HardwareAddr) {
	if ip == nil || len(mac) != 6 {
		return
	}
	key := ip.String()
	excludeMACsMu.Lock()
	defer excludeMACsMu.Unlock()
	old, known := excludeMACs[key]
	if bytes.Equal(old, mac) || (!known && len(excludeMACs) >= maxExcludeMACs) {
		return
	}
	excludeMACs[key] = bytes.Clone(mac)
}

// leftScan reports whether an address is only in subnets the scan has left.
var leftScan atomic.Pointer[func(net.IP) bool]

// SetLeftScan has nothing sent to the addresses left reports true for, those
// of subnets taken out of the scan, by work begun before that. nil undoes it.
// left is called for every probe, from any goroutine.
func SetLeftScan(left func(ip net.IP) bool) {
	if left == nil {
		leftScan.Store(nil)
		return
	}
	leftScan.Store(&left)
}

// LeftScan reports whether ip is only in subnets the scan has left.
func LeftScan(ip net.IP) bool {
	left := leftScan.Load()
	return left != nil && ip != nil && (*left)(ip)
}

// Excluded reports whether no probe may be aimed at ip: it is in an address
// or subnet rule, the MAC it answered from is in a MAC or vendor rule, or its
// subnet has left the scan (SetLeftScan).
func Excluded(ip net.IP) bool {
	return listExcludes(ip) || LeftScan(ip)
}

// listExcludes is Excluded for the exclusion list only.
func listExcludes(ip net.IP) bool {
	r := excludeRules.Load()
	if r.Empty() || ip == nil {
		return false
	}
	if r.MatchIP(ip) {
		return true
	}
	if len(r.macs) == 0 {
		return false
	}
	excludeMACsMu.RLock()
	mac, ok := excludeMACs[ip.String()]
	excludeMACsMu.RUnlock()
	return ok && r.MatchMAC(mac)
}

// ExcludedString reports whether the exclusion list covers an address in text
// form.
func ExcludedString(ip string) bool {
	if excludeRules.Load().Empty() {
		return false
	}
	return listExcludes(net.ParseIP(ip))
}

// SkipProbe is Excluded for an address in text form.
func SkipProbe(ip string) bool {
	return ExcludedString(ip) || (leftScan.Load() != nil && LeftScan(net.ParseIP(ip)))
}

// ExcludedHost reports whether a host with this address and MAC is covered
// by the list, for showing it marked. mac may be empty.
func ExcludedHost(ip, mac string) bool {
	r := excludeRules.Load()
	if r.Empty() {
		return false
	}
	if r.MatchIP(net.ParseIP(ip)) {
		return true
	}
	if hw, err := net.ParseMAC(mac); err == nil && r.MatchMAC(hw) {
		return true
	}
	return listExcludes(net.ParseIP(ip))
}

// FilterExcluded returns ips without the excluded ones. It returns ips
// itself when there can be none.
func FilterExcluded(ips []net.IP) []net.IP {
	if excludeRules.Load().Empty() && leftScan.Load() == nil {
		return ips
	}
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if !Excluded(ip) {
			out = append(out, ip)
		}
	}
	return out
}
