package netdev

import (
	"regexp"
	"strings"
)

var (
	routerOSPromptRe = regexp.MustCompile(`^\[[^\[\]]+@[^\[\]]+\]\s*>$`)
	angledPromptRe   = regexp.MustCompile(`^<[^<>]+>$`)
)

// Detect tells which kind of device s is on and returns a one-line version
// text for display. It decides in this order:
//
//  1. A "[user@host] >" prompt is RouterOS; no other CLI prompts that way.
//     "/system resource print" only supplies the version line.
//  2. A "<host>" prompt is the user view of Huawei VRP or H3C/HPE Comware.
//     "display version" tells them apart (see classifyDisplayVersion).
//  3. Any other prompt gets "show version", whose output names Junos,
//     ArubaOS-Switch/ProCurve or the Cisco-like family (see
//     classifyShowVersion).
//  4. If "show version" named nothing, "display version" is tried as well,
//     for a VRP or Comware device whose prompt was changed.
//
// A device none of these recognise is Unknown, with the first line of the
// login banner (or of the "show version" answer when there was no banner)
// as the version text, so the caller can show what it saw.
func Detect(s *Session) (Vendor, string, error) {
	p := s.Prompt()
	if routerOSPromptRe.MatchString(p) {
		out, err := s.Run("/system resource print")
		if err != nil {
			return Unknown, "", err
		}
		return RouterOS, versionLine(out, `(?i)^version:`), nil
	}
	if angledPromptRe.MatchString(p) {
		out, err := s.Run("display version")
		if err != nil {
			return Unknown, "", err
		}
		if v := classifyDisplayVersion(out); v != Unknown {
			return v, versionFor(v, out), nil
		}
		return Unknown, s.unknownText(out), nil
	}
	out, err := s.Run("show version")
	if err != nil {
		return Unknown, "", err
	}
	if v := classifyShowVersion(out); v != Unknown {
		return v, versionFor(v, out), nil
	}
	out2, err := s.Run("display version")
	if err != nil {
		return Unknown, "", err
	}
	if v := classifyDisplayVersion(out2); v != Unknown {
		return v, versionFor(v, out2), nil
	}
	return Unknown, s.unknownText(out), nil
}

// classifyShowVersion names the vendor from "show version" output.
// Junos prints "Junos:" or "JUNOS ... Release". ArubaOS-Switch and ProCurve
// print "Image stamp:" and never the word ArubaOS; matching only that keeps
// ArubaOS-CX, whose tables differ, out. The Cisco-like family names itself:
// "Cisco IOS Software", "Cisco IOS XE", "Cisco Nexus Operating System
// (NX-OS)", "Arista ...". Cisco ASA prints none of these on purpose: it has
// no "show ip arp".
func classifyShowVersion(out string) Vendor {
	l := strings.ToLower(out)
	switch {
	case strings.Contains(l, "junos"):
		return Junos
	case strings.Contains(l, "image stamp:"), strings.Contains(l, "procurve"):
		return ArubaOS
	case strings.Contains(l, "cisco ios"),
		strings.Contains(l, "cisco internetwork operating system"),
		strings.Contains(l, "ios-xe"),
		strings.Contains(l, "nx-os"),
		strings.Contains(l, "cisco nexus"),
		strings.Contains(l, "arista"):
		return CiscoIOS
	}
	return Unknown
}

// classifyDisplayVersion names the vendor from "display version" output.
// Comware is checked first because old H3C (Huawei-3Com) releases print
// "Huawei-3Com Versatile Routing Platform", which would otherwise read as
// Huawei VRP.
func classifyDisplayVersion(out string) Vendor {
	l := strings.ToLower(out)
	switch {
	case strings.Contains(l, "comware"), strings.Contains(l, "h3c"), strings.Contains(l, "huawei-3com"):
		return Comware
	case strings.Contains(l, "huawei"), strings.Contains(l, "vrp"):
		return VRP
	}
	return Unknown
}

// versionFor picks the line of a version output that carries the release.
func versionFor(v Vendor, out string) string {
	switch v {
	case CiscoIOS:
		return versionLine(out, `(?i)cisco ios.*version`, `(?i)(nxos|system):\s+version`,
			`(?i)software image version`, `(?i)version`)
	case Junos:
		return versionLine(out, `(?i)^junos:`, `(?i)junos.*release`, `(?i)junos`)
	case ArubaOS:
		return versionLine(out, `^[A-Z]{1,2}\.\d{2}\.\d{2}\.\d{4}\b`, `(?i)version`)
	case VRP:
		return versionLine(out, `(?i)vrp.*version`, `(?i)version`)
	case Comware:
		return versionLine(out, `(?i)comware.*version`, `(?i)version`)
	}
	return versionLine(out)
}

// versionLine returns the first line matching the first pattern that
// matches any line, with inner runs of blanks collapsed. With no match it
// returns the first non-empty line.
func versionLine(out string, patterns ...string) string {
	lines := strings.Split(out, "\n")
	for _, p := range patterns {
		re := regexp.MustCompile(p)
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if re.MatchString(l) {
				return strings.Join(strings.Fields(l), " ")
			}
		}
	}
	for _, l := range lines {
		if f := strings.Fields(l); len(f) > 0 {
			return strings.Join(f, " ")
		}
	}
	return ""
}

func (s *Session) unknownText(out string) string {
	if b := versionLine(s.Banner()); b != "" {
		return b
	}
	return versionLine(out)
}
