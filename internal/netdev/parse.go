package netdev

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Parse reads the neighbor entries out of the output of cmd on a device of
// kind v. Entries without a MAC address or marked incomplete or failed are
// left out, as are addresses no host can own on its own: unspecified,
// loopback, multicast, the IPv4 limited broadcast, and IPv6 link-local
// (a device prints those without the interface zone, so the same fe80::
// address on two VLANs would look like one address with two MACs).
//
// Most devices print one entry per row; a row parser finds the IP and the
// MAC by their shape wherever the columns are. Huawei VRP prints IPv6
// neighbors as "key : value" blocks and RouterOS prints key=value pairs, so
// those have their own parsers.
func Parse(v Vendor, cmd string, output string) []Neighbor {
	switch v {
	case RouterOS:
		return parseTerse(output)
	case VRP:
		if strings.Contains(cmd, "ipv6") {
			return parseBlocks(output)
		}
	}
	return parseRows(output, v == ArubaOS)
}

// parseRows reads tables with one entry per row. The interface is the first
// field after both the IP and the MAC that looks like an interface name,
// except on ArubaOS-Switch whose port column holds bare numbers and comes
// right after the type column. A row holding only an IPv6 address is joined
// with the next row, which is how Junos wraps long addresses.
func parseRows(output string, aruba bool) []Neighbor {
	var out []Neighbor
	var pending netip.Addr
	for _, line := range strings.Split(output, "\n") {
		f := strings.Fields(line)
		ipIdx, macIdx := -1, -1
		var ip netip.Addr
		var mac string
		for i, x := range f {
			x = strings.TrimSuffix(x, ",")
			if ipIdx < 0 {
				if a, ok := parseIP(x); ok {
					ip, ipIdx = a, i
					continue
				}
			}
			if macIdx < 0 {
				if m, ok := normalizeMAC(x); ok {
					mac, macIdx = m, i
				}
			}
		}
		if ipIdx == 0 && macIdx < 0 && len(f) == 1 {
			pending = ip
			continue
		}
		if ipIdx < 0 && macIdx >= 0 && pending.IsValid() {
			ip = pending
		}
		pending = netip.Addr{}
		if !ip.IsValid() || macIdx < 0 || incomplete(f) || !usableIP(ip) || !hostMAC(mac) {
			continue
		}
		after := max(ipIdx, macIdx) + 1
		iface := ""
		if aruba {
			if after+1 < len(f) {
				iface = f[after+1]
			}
		} else {
			for _, x := range f[after:] {
				x = strings.TrimSuffix(x, ",")
				if looksLikeIface(x) {
					iface = x
					break
				}
			}
		}
		out = append(out, Neighbor{IP: ip.String(), MAC: mac, Iface: iface})
	}
	return out
}

// vrpKeyRe picks the keys parseBlocks needs out of a VRP block line, which
// may carry two "key : value" pairs.
var vrpKeyRe = regexp.MustCompile(`(?i)(IPv6 Address|Link-layer|State|Interface)\s*:\s*(\S+)`)

// parseBlocks reads Huawei VRP "display ipv6 neighbors", which prints each
// entry as lines of "key : value" starting with "IPv6 Address :".
func parseBlocks(output string) []Neighbor {
	var out []Neighbor
	var ip, mac, state, iface string
	flush := func() {
		defer func() { ip, mac, state, iface = "", "", "", "" }()
		a, ok := parseIP(ip)
		m, mok := normalizeMAC(mac)
		if !ok || !mok || !usableIP(a) || !hostMAC(m) || incompleteWord(state) {
			return
		}
		out = append(out, Neighbor{IP: a.String(), MAC: m, Iface: iface})
	}
	for _, line := range strings.Split(output, "\n") {
		for _, kv := range vrpKeyRe.FindAllStringSubmatch(line, -1) {
			switch strings.ToLower(kv[1]) {
			case "ipv6 address":
				if ip != "" {
					flush()
				}
				ip = kv[2]
			case "link-layer":
				mac = kv[2]
			case "state":
				state = kv[2]
			case "interface":
				iface = kv[2]
			}
		}
	}
	if ip != "" {
		flush()
	}
	return out
}

// parseTerse reads RouterOS "print terse" output: an index, flag letters,
// then key=value pairs. Flag X (disabled) and I (invalid) entries and those
// with status failed or incomplete are left out.
func parseTerse(output string) []Neighbor {
	var out []Neighbor
	for _, line := range strings.Split(output, "\n") {
		flags, kv := terseFields(line)
		if strings.ContainsAny(flags, "XI") || incompleteWord(kv["status"]) {
			continue
		}
		a, ok := parseIP(kv["address"])
		m, mok := normalizeMAC(kv["mac-address"])
		if !ok || !mok || !usableIP(a) || !hostMAC(m) {
			continue
		}
		out = append(out, Neighbor{IP: a.String(), MAC: m, Iface: kv["interface"]})
	}
	return out
}

// terseFields splits a RouterOS terse line into the flag letters before the
// first key=value pair (the leading index left out) and the pairs. Values
// may be double quoted with spaces inside.
func terseFields(line string) (string, map[string]string) {
	kv := make(map[string]string)
	var flags strings.Builder
	rest := strings.TrimSpace(line)
	first := true
	for rest != "" {
		end := len(rest)
		eq := strings.IndexByte(rest, '=')
		sp := strings.IndexAny(rest, " \t")
		if eq >= 0 && (sp < 0 || eq < sp) {
			key := rest[:eq]
			val := rest[eq+1:]
			if strings.HasPrefix(val, `"`) {
				if q := strings.IndexByte(val[1:], '"'); q >= 0 {
					kv[key] = val[1 : q+1]
					rest = strings.TrimSpace(val[q+2:])
					continue
				}
			}
			if s := strings.IndexAny(val, " \t"); s >= 0 {
				kv[key] = val[:s]
				rest = strings.TrimSpace(val[s:])
			} else {
				kv[key] = val
				rest = ""
			}
			first = false
			continue
		}
		if sp >= 0 {
			end = sp
		}
		word := rest[:end]
		rest = strings.TrimSpace(rest[end:])
		if len(kv) == 0 && !(first && isDigits(word)) {
			flags.WriteString(word)
		}
		first = false
	}
	return flags.String(), kv
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// parseIP reads an IPv4 or IPv6 address, dropping a zone if one is printed.
func parseIP(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone("").Unmap(), true
}

func usableIP(a netip.Addr) bool {
	switch {
	case !a.IsValid(), a.IsUnspecified(), a.IsLoopback(), a.IsMulticast():
		return false
	case a.Is6() && a.IsLinkLocalUnicast():
		return false
	case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return false
	}
	return true
}

// hostMAC is false for the all-zero address and for group (multicast and
// broadcast) addresses, which no host has as its own.
func hostMAC(m string) bool {
	if m == "00:00:00:00:00:00" {
		return false
	}
	b, err := strconv.ParseUint(m[:2], 16, 8)
	return err == nil && b&1 == 0
}

var macForms = []*regexp.Regexp{
	regexp.MustCompile(`^[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}$`),     // aa:bb:cc:dd:ee:ff, aa-bb-...
	regexp.MustCompile(`^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$`), // Cisco aabb.ccdd.eeff
	regexp.MustCompile(`^[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}$`),   // Huawei, H3C aabb-ccdd-eeff
	regexp.MustCompile(`^[0-9a-f]{6}-[0-9a-f]{6}$`),               // ArubaOS-Switch aabbcc-ddeeff
}

// normalizeMAC turns the MAC notations devices print into lower case
// aa:bb:cc:dd:ee:ff.
func normalizeMAC(s string) (string, bool) {
	l := strings.ToLower(s)
	ok := false
	for _, re := range macForms {
		if re.MatchString(l) {
			ok = true
			break
		}
	}
	if !ok {
		return "", false
	}
	hex := strings.NewReplacer(":", "", "-", "", ".", "").Replace(l)
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hex[i : i+2])
	}
	return b.String(), true
}

// ifaceTypeRe matches type codes such as VRP's "D-0" that otherwise look
// like interface names.
var ifaceTypeRe = regexp.MustCompile(`^[A-Z]-\d+$`)

// looksLikeIface reports whether a table field is an interface name:
// starts with a letter and has a digit (Gi0/0, Vlan10, ge-0/0/0.0,
// Vlanif10, GE1/0/1). Age, VLAN and preference columns start with a digit;
// state and type columns have no digit.
func looksLikeIface(s string) bool {
	if s == "" || !isLetter(s[0]) || !strings.ContainsAny(s, "0123456789") {
		return false
	}
	if strings.EqualFold(s, "icmpv6") || ifaceTypeRe.MatchString(s) {
		return false
	}
	return true
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// incomplete reports whether a row is marked as an unresolved entry.
func incomplete(fields []string) bool {
	for _, f := range fields {
		if incompleteWord(f) {
			return true
		}
	}
	return false
}

func incompleteWord(s string) bool {
	switch strings.ToLower(strings.Trim(s, "()")) {
	case "incomplete", "incmp", "failed":
		return true
	}
	return false
}
