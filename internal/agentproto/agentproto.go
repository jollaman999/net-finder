// Package agentproto is what net-finder and nf-agent, the collector it runs
// on a Linux SSH target, say to each other. Each message is one JSON object
// on one line: a Config or a request from net-finder on the program's
// standard input, an Event from the program on its standard output.
package agentproto

import (
	"bufio"
	"encoding/json"
	"io"
)

// Version is the version of this protocol. The program says which one it
// speaks in its hello, and refuses a Config of another one. A Config with
// no version (0) is taken as this one.
const Version = 1

// DefaultMaxSweepPrefix is the largest subnet the program sweeps when a
// Config leaves MaxSweepPrefix at 0: a /16. A bigger one is only listened on.
const DefaultMaxSweepPrefix = 16

// MaxLine is the longest line either side writes.
const MaxLine = 1 << 20

// Config is what the program is to do. net-finder sends one as the first
// line, and sends it again whole when something in it changes (the
// exclusion list, say). The program sends nothing but its hello before the
// first one.
type Config struct {
	Version int `json:"version"`
	// ARPRate is how many ARP requests a second the sweep sends. 0 is no
	// sweep. Name queries go out under the same limit, or at 10 a second
	// when it is 0: turn NameQueries off to have the program send nothing.
	ARPRate int `json:"arpRate"`
	// Sweep is whether to send ARP requests to every address of the
	// target's own subnets. It takes root and an ARPRate above 0.
	Sweep bool `json:"sweep"`
	// NameQueries is whether to ask the hosts found for their names
	// (NetBIOS node status, mDNS reverse lookup). It takes root.
	NameQueries bool `json:"nameQueries"`
	// Exclude is the scan exclusion list, one rule a line in the form
	// netutil.ParseExcludeRules reads. Nothing is sent to an address it
	// covers.
	Exclude []string `json:"exclude,omitempty"`
	// MaxSweepPrefix is the prefix length of the largest subnet swept; a
	// subnet with a shorter prefix is not. 0 is DefaultMaxSweepPrefix.
	MaxSweepPrefix int `json:"maxSweepPrefix,omitempty"`
}

// Event types. A reader skips a type it does not know, so a new one does
// not need a new Version.
const (
	TypeHello = "hello"
	TypeIface = "iface"
	TypeHost  = "host"
	TypeError = "error"
	TypeDone  = "done"
	// TypeAlive carries nothing. The program sends it every 30 seconds
	// once the first Config came, so net-finder hears from it while it
	// has no new host to tell.
	TypeAlive = "alive"
	// TypeSameHost is both a request from net-finder (SameHostRequest) and
	// the program's answer to it (SameHostAnswer).
	TypeSameHost = "samehost"
)

// The verdicts of a same-host check, as internal/samehost gives them.
const (
	VerdictSame      = "same"
	VerdictDifferent = "different"
	VerdictUnknown   = "unknown"
)

// SameHostRequest asks the program to tell whether the MACs that answer
// for IP on one of its links are one machine (internal/samehost). It is
// sent only to a program whose hello says it takes them. The program runs
// one check at a time and answers each request with a SameHostAnswer of the
// same ID.
type SameHostRequest struct {
	Type  string   `json:"type"` // TypeSameHost
	ID    uint64   `json:"id"`
	IP    string   `json:"ip"`
	MACs  []string `json:"macs"`
	Ports []int    `json:"ports,omitempty"` // TCP ports known to be open, tried first
}

// SameHostAnswer is the program's verdict on a SameHostRequest.
type SameHostAnswer struct {
	ID      uint64 `json:"id"`
	IP      string `json:"ip"`
	Verdict string `json:"verdict"` // VerdictSame, VerdictDifferent or VerdictUnknown
	Note    string `json:"note,omitempty"`
}

// How a host was seen (Host.Via).
const (
	ViaNeigh = "neigh" // the kernel's neighbour table
	ViaARP   = "arp"   // an ARP packet heard on the wire
	ViaNDP   = "ndp"   // an IPv6 neighbour discovery packet heard
	ViaDHCP  = "dhcp"  // a DHCP request heard
	ViaMDNS  = "mdns"  // an mDNS answer or announcement heard
	ViaNBNS  = "nbns"  // a NetBIOS name registration or answer heard
	ViaLLMNR = "llmnr" // an LLMNR answer heard
	ViaSweep = "sweep" // the answer to the program's own ARP request
)

// Event is one line from the program. Type says which of the fields is set.
type Event struct {
	Type  string `json:"type"`
	Hello *Hello `json:"hello,omitempty"`
	Iface *Iface `json:"iface,omitempty"`
	Host  *Host  `json:"host,omitempty"`
	// SameHost is the answer of a samehost event.
	SameHost *SameHostAnswer `json:"samehost,omitempty"`
	// Message is the text of an error event.
	Message string `json:"message,omitempty"`
}

// Hello is the first line the program writes.
type Hello struct {
	Version int    `json:"version"`
	Arch    string `json:"arch"`
	Root    bool   `json:"root"`
	Kernel  string `json:"kernel"`
	// SameHost is whether the program takes SameHostRequest lines. One
	// that does not reads them as a Config.
	SameHost bool `json:"sameHost,omitempty"`
}

// Iface is one of the target's network interfaces that is up.
type Iface struct {
	Name  string   `json:"name"`
	MAC   string   `json:"mac,omitempty"`
	Addrs []string `json:"addrs,omitempty"` // CIDR, e.g. 192.0.2.10/24
}

// Host is a host the target saw.
type Host struct {
	IP    string `json:"ip"`
	MAC   string `json:"mac,omitempty"`
	Iface string `json:"iface,omitempty"`
	Via   string `json:"via"`
	Name  string `json:"name,omitempty"`
	// OnLink is whether IP is inside one of the subnets of Iface. An ARP
	// packet from another subnet sharing the wire is not.
	OnLink bool `json:"onLink"`
}

// Write writes v as one line.
func Write(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// NewScanner returns a scanner that reads lines up to MaxLine long.
func NewScanner(r io.Reader) *bufio.Scanner {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 64*1024), MaxLine)
	return s
}

// ParseEvent reads one line the program wrote.
func ParseEvent(line []byte) (Event, error) {
	var e Event
	err := json.Unmarshal(line, &e)
	return e, err
}

// ParseConfig reads a Config line net-finder wrote.
func ParseConfig(line []byte) (Config, error) {
	var c Config
	err := json.Unmarshal(line, &c)
	return c, err
}

// Input is one line net-finder wrote: a Config, or a request.
type Input struct {
	// Type is "" for a Config, TypeSameHost for a SameHostRequest, and
	// anything else for a line of a later version, which is to be skipped.
	Type     string
	Config   Config
	SameHost SameHostRequest
}

// ParseInput reads one line net-finder wrote. A Config has no type field,
// so a Config line of an earlier net-finder reads as one.
func ParseInput(line []byte) (Input, error) {
	var head struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(line, &head); err != nil {
		return Input{}, err
	}
	in := Input{Type: head.Type}
	var err error
	switch head.Type {
	case "":
		in.Config, err = ParseConfig(line)
	case TypeSameHost:
		err = json.Unmarshal(line, &in.SameHost)
	}
	return in, err
}
