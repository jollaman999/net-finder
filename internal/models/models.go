package models

import (
	"net"
	"strings"
	"sync"
)

// IPMode represents the IP version scanning mode
type IPMode string

const (
	IPModeIPv4 IPMode = "ipv4"
	IPModeIPv6 IPMode = "ipv6"
	IPModeBoth IPMode = "both"
)

// ParseIPMode parses a string into an IPMode, defaulting to Both
func ParseIPMode(s string) IPMode {
	switch strings.ToLower(s) {
	case "ipv4", "4":
		return IPModeIPv4
	case "ipv6", "6":
		return IPModeIPv6
	default:
		return IPModeBoth
	}
}

// ProgressInfo represents scan progress
type ProgressInfo struct {
	Phase   string `json:"phase"`
	Percent int    `json:"percent"`
	Count   int    `json:"count,omitempty"`
}

// HostEntry represents a discovered host
type HostEntry struct {
	IP          string   `json:"ip"`
	Hostname    string   `json:"hostname"`
	Note        string   `json:"note,omitempty"`
	MAC         string   `json:"mac"`
	Vendor      string   `json:"vendor"`
	Subnet      string   `json:"subnet"`
	IPVersion   int      `json:"ipVersion"`
	IsBond      bool     `json:"isBond,omitempty"`
	BondMACs    []string `json:"bondMACs,omitempty"`
	BondVendors []string `json:"bondVendors,omitempty"`
	// Excluded is set on a host the scan exclusion list covers: it is shown,
	// but no probe is aimed at it.
	Excluded bool `json:"excluded,omitempty"`
	// Sources names the SSH targets that see the host on their own links,
	// sorted. Empty for a host only this machine's own scan found.
	Sources []string `json:"sources,omitempty"`
}

// SSHObservation is a host an SSH target saw on its own links: in its
// neighbour tables, in what it heard, or in answer to what it sent.
type SSHObservation struct {
	IP    string
	MAC   string // lower case, colon separated; may be empty
	Name  string // a host name it heard, if any
	Iface string // the target's interface
	Via   string // how: neigh, arp, ndp, dhcp, mdns, nbns, llmnr, sweep, or device
	// OnLink is whether IP is in one of the target's own subnets.
	OnLink bool
}

// ConflictEntry represents an IP conflict
type ConflictEntry struct {
	IP       string   `json:"ip"`
	Hostname string   `json:"hostname"`
	MACs     []string `json:"macs"`
	Vendors  []string `json:"vendors"`
	Subnet   string   `json:"subnet"`
	// Kind classifies the multi-MAC entry: "conflict" (a genuine, likely-accidental
	// IP collision) or "likely" (a probable VIP/bond/SDN pattern, not a real
	// collision). Reason is a machine code for the "likely" verdict (see
	// classifyConflicts): same_host, shared_mac, oui_pair, neutron, all_laa.
	Kind   string `json:"kind,omitempty"`
	Reason string `json:"reason,omitempty"`
	// SameHost is what asking each MAC directly found (IPv4 on our own link
	// only): "same" (one machine), "different" (separate machines) or
	// "unknown"; empty while not checked. SameHostNote says what it rests on.
	SameHost     string `json:"sameHost,omitempty"`
	SameHostNote string `json:"sameHostNote,omitempty"`
}

// ConflictResolvedEntry represents a resolved IP conflict
type ConflictResolvedEntry struct {
	IP            string            `json:"ip"`
	Hostname      string            `json:"hostname"`
	PrevMACs      []string          `json:"prevMACs"`
	PrevVendors   []string          `json:"prevVendors"`
	CurrentMAC    string            `json:"currentMAC"`
	CurrentVendor string            `json:"currentVendor"`
	RemovedNewIPs map[string]string `json:"removedNewIPs"` // removed MAC -> new IP (empty if offline)
	Subnet        string            `json:"subnet"`
}

// DHCPServerJSON is the JSON-friendly DHCP server info
type DHCPServerJSON struct {
	ServerIP   string   `json:"serverIP"`
	ServerMAC  string   `json:"serverMAC"`
	Vendor     string   `json:"vendor"`
	OfferedIP  string   `json:"offeredIP"`
	SubnetMask string   `json:"subnetMask"`
	Router     string   `json:"router"`
	DNS        []string `json:"dns"`
	LeaseTime  uint32   `json:"leaseTime"`
}

// DHCPServerInfo holds raw DHCP server data
type DHCPServerInfo struct {
	ServerIP   net.IP
	ServerMAC  net.HardwareAddr
	OfferedIP  net.IP
	SubnetMask net.IPMask
	Router     net.IP
	DNS        []net.IP
	LeaseTime  uint32
}

// DHCPv6ServerJSON is the JSON-friendly DHCPv6 server info
type DHCPv6ServerJSON struct {
	ServerIP      string   `json:"serverIP"`
	ServerMAC     string   `json:"serverMAC"`
	Vendor        string   `json:"vendor"`
	Preference    int      `json:"preference"`
	DNSServers    []string `json:"dnsServers"`
	DomainSearch  []string `json:"domainSearch"`
	ValidLifetime uint32   `json:"validLifetime"`
}

// DHCPv6ServerInfo holds raw DHCPv6 server data
type DHCPv6ServerInfo struct {
	ServerIP      net.IP
	ServerMAC     net.HardwareAddr
	Preference    int
	DNSServers    []net.IP
	DomainSearch  []string
	ValidLifetime uint32
}

// NDPSpoofAlert represents an NDP spoofing alert
type NDPSpoofAlert struct {
	IP         string   `json:"ip"`
	OldMAC     string   `json:"oldMAC,omitempty"`
	NewMAC     string   `json:"newMAC"`
	OldVendor  string   `json:"oldVendor,omitempty"`
	NewVendor  string   `json:"newVendor,omitempty"`
	OldMACs    []string `json:"oldMACs,omitempty"`
	OldVendors []string `json:"oldVendors,omitempty"`
	AlertType  string   `json:"alertType"`
	Severity   string   `json:"severity"`
	Message    string   `json:"message"`
	Count      int      `json:"count"`
	FirstSeen  string   `json:"firstSeen"`
	Timestamp  string   `json:"timestamp"`
}

// HSRPEntry represents an HSRP advertisement
type HSRPEntry struct {
	Version   int    `json:"version"`
	Group     int    `json:"group"`
	Priority  int    `json:"priority"`
	State     string `json:"state"`
	VirtualIP string `json:"virtualIP"`
	// HelloTime and HoldTime are in whole seconds, rounded down. HSRPv2 sends
	// milliseconds, so the exact values are in HelloTimeMs and HoldTimeMs.
	HelloTime   int    `json:"helloTime"`
	HoldTime    int    `json:"holdTime"`
	HelloTimeMs int64  `json:"helloTimeMs"`
	HoldTimeMs  int64  `json:"holdTimeMs"`
	SourceIP    string `json:"sourceIP"`
	SourceMAC   string `json:"sourceMAC"`
	Timestamp   string `json:"timestamp"`
}

// VRRPEntry represents a VRRP advertisement
type VRRPEntry struct {
	Version     int      `json:"version"`
	RouterID    int      `json:"routerID"`
	Priority    int      `json:"priority"`
	IPAddresses []string `json:"ipAddresses"`
	// AdverInt is in whole seconds, rounded down. VRRPv3 sends hundredths of a
	// second, so the exact value is in AdverIntMs.
	AdverInt   int    `json:"adverInt"`
	AdverIntMs int64  `json:"adverIntMs"`
	SourceIP   string `json:"sourceIP"`
	SourceMAC  string `json:"sourceMAC"`
	Timestamp  string `json:"timestamp"`
}

// LLDPNeighbor represents an LLDP neighbor
type LLDPNeighbor struct {
	ChassisID string `json:"chassisID"`
	PortID    string `json:"portID"`
	SysName   string `json:"sysName"`
	SysDesc   string `json:"sysDesc"`
	MgmtAddr  string `json:"mgmtAddr"`
	TTL       int    `json:"ttl"`
	SourceMAC string `json:"sourceMAC"`
	Timestamp string `json:"timestamp"`
}

// CDPNeighbor represents a CDP neighbor
type CDPNeighbor struct {
	DeviceID   string   `json:"deviceID"`
	Addresses  []string `json:"addresses"`
	PortID     string   `json:"portID"`
	Platform   string   `json:"platform"`
	Version    string   `json:"version"`
	NativeVLAN int      `json:"nativeVLAN"`
	SourceMAC  string   `json:"sourceMAC"`
	Timestamp  string   `json:"timestamp"`
}

// HostnameEntry maps IP to hostname
type HostnameEntry struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
}

// ARPSpoofAlert represents an ARP spoofing alert
type ARPSpoofAlert struct {
	IP         string   `json:"ip"`
	OldMAC     string   `json:"oldMAC,omitempty"`
	NewMAC     string   `json:"newMAC"`
	OldVendor  string   `json:"oldVendor,omitempty"`
	NewVendor  string   `json:"newVendor,omitempty"`
	OldMACs    []string `json:"oldMACs,omitempty"`
	OldVendors []string `json:"oldVendors,omitempty"`
	AlertType  string   `json:"alertType"`
	Severity   string   `json:"severity"`
	Message    string   `json:"message"`
	Count      int      `json:"count"`
	FirstSeen  string   `json:"firstSeen"`
	Timestamp  string   `json:"timestamp"`
	Subnet     string   `json:"subnet"`
}

// DNSSpoofAlert represents a DNS spoofing alert
type DNSSpoofAlert struct {
	Domain    string `json:"domain"`
	Server1   string `json:"server1"`
	Response1 string `json:"response1"`
	Server2   string `json:"server2"`
	Response2 string `json:"response2"`
	AlertType string `json:"alertType"`
	Severity  string `json:"severity"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
}

// ScanState holds all scan results
type ScanState struct {
	Mu            sync.RWMutex       `json:"-"`
	Status        string             `json:"status"`
	Progress      ProgressInfo       `json:"progress"`
	Hosts         []HostEntry        `json:"hosts"`
	Conflicts     []ConflictEntry    `json:"conflicts"`
	DHCPServers   []DHCPServerJSON   `json:"dhcpServers"`
	DHCPv6Servers []DHCPv6ServerJSON `json:"dhcpv6Servers"`
	HSRPEntries   []HSRPEntry        `json:"hsrpEntries"`
	VRRPEntries   []VRRPEntry        `json:"vrrpEntries"`
	LLDPNeighbors []LLDPNeighbor     `json:"lldpNeighbors"`
	CDPNeighbors  []CDPNeighbor      `json:"cdpNeighbors"`
	Hostnames     []HostnameEntry    `json:"hostnames"`
	ARPAlerts     []ARPSpoofAlert    `json:"arpAlerts"`
	DNSAlerts     []DNSSpoofAlert    `json:"dnsAlerts"`
	NDPAlerts     []NDPSpoofAlert    `json:"ndpAlerts"`
	IPMode        IPMode             `json:"ipMode"`
}

// InterfaceInfo for the API
type InterfaceInfo struct {
	Name    string   `json:"name"`
	MAC     string   `json:"mac"`
	IPs     []string `json:"ips"`
	Up      bool     `json:"up"`
	Current bool     `json:"current"`
}

// AlertConfig represents a single alert rule
// AlertNone, alone in a subnet or event list of an AlertConfig, stands for
// none of them; an empty list stands for all. It matches no subnet and no
// event, so the checks that look for one in the list send nothing for it.
const AlertNone = "none"

type AlertConfig struct {
	ID        string   `json:"id"`
	SubnetsV4 []string `json:"subnetsV4"`         // monitored IPv4 subnets (empty = all, [AlertNone] = none)
	SubnetsV6 []string `json:"subnetsV6"`         // monitored IPv6 subnets (empty = all, [AlertNone] = none)
	Subnets   []string `json:"subnets,omitempty"` // deprecated, migration only
	EventsV4  []string `json:"eventsV4"`          // IPv4 events (empty = all, [AlertNone] = none)
	EventsV6  []string `json:"eventsV6"`          // IPv6 events (empty = all, [AlertNone] = none)
	Events    []string `json:"events,omitempty"`  // deprecated, migration only
	Type      string   `json:"type"`              // "email"
	SmtpHost  string   `json:"smtpHost,omitempty"`
	SmtpPort  int      `json:"smtpPort,omitempty"`
	SmtpFrom  string   `json:"smtpFrom,omitempty"` // sender address (From)
	SmtpTo    string   `json:"smtpTo,omitempty"`
	SmtpSSL   bool     `json:"smtpSSL,omitempty"`
	SmtpAuth  bool     `json:"smtpAuth,omitempty"`
	SmtpUser  string   `json:"smtpUser,omitempty"` // auth credentials
	SmtpPass  string   `json:"smtpPass,omitempty"`
	// Enabled is the rule's on/off switch. Left out, as in every rule saved
	// before there was one, it stands for on; ask On.
	Enabled *bool `json:"enabled,omitempty"`
}

// On reports whether the rule sends its alerts.
func (c AlertConfig) On() bool { return c.Enabled == nil || *c.Enabled }
