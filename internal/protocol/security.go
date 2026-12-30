package protocol

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/netutil"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// MaxWindowAlerts bounds the alerts of each type and severity one window of
// MonitorARP or MonitorNDP lists. Their keys come from the frames, so a host
// sending frames whose Ethernet source differs from the sender address, with
// a new sender address each time, made one alert per frame. Past the bound,
// the alerts already listed are still counted and the frames of new ones are
// counted in one overflow alert of their type and severity (and, for ARP,
// subnet), with OverflowIP as the IP. A type and severity has a bound of its
// own, so a flood of one kind does not push out the critical alerts of
// another, such as a spoof of the gateway.
const MaxWindowAlerts = 256

// MaxWindowObserved bounds the addresses one window of MonitorARP or
// MonitorNDP returns as observed. Past it, the addresses already there are
// still updated and new ones are dropped.
const MaxWindowObserved = 4096

// OverflowIP is the IP of an overflow alert, the alert that counts the
// alerts of its kind past a bound.
const OverflowIP = "*"

// OverflowMessage is the message of an overflow alert.
const OverflowMessage = "Alerts past the limit of the list: the packets of further new alerts of this type are counted here, not listed one by one"

// ARPOverflowAlert returns the overflow alert that counts a, and the alerts
// of its type and severity in subnet after it.
func ARPOverflowAlert(a models.ARPSpoofAlert, subnet string) models.ARPSpoofAlert {
	return models.ARPSpoofAlert{IP: OverflowIP, AlertType: a.AlertType, Severity: a.Severity, Message: OverflowMessage, Count: a.Count, FirstSeen: a.FirstSeen, Timestamp: a.Timestamp, Subnet: subnet}
}

// NDPOverflowAlert is ARPOverflowAlert for NDP alerts, which have no subnet.
func NDPOverflowAlert(a models.NDPSpoofAlert) models.NDPSpoofAlert {
	return models.NDPSpoofAlert{IP: OverflowIP, AlertType: a.AlertType, Severity: a.Severity, Message: OverflowMessage, Count: a.Count, FirstSeen: a.FirstSeen, Timestamp: a.Timestamp}
}

// observe records ip at mac in observed, unless observed is full and ip is
// not in it yet.
func observe(observed map[string]string, ip, mac string) {
	if _, ok := observed[ip]; ok || len(observed) < MaxWindowObserved {
		observed[ip] = mac
	}
}

// arpAlertList holds the alerts of one MonitorARP window by key.
type arpAlertList struct {
	index  map[string]int
	alerts []models.ARPSpoofAlert
	listed map[string]int // type and severity -> alerts listed
	// subnetOf returns the subnet of an address, for the overflow alerts.
	subnetOf func(ip string) string
}

func newARPAlertList(subnetOf func(ip string) string) *arpAlertList {
	return &arpAlertList{index: make(map[string]int), listed: make(map[string]int), subnetOf: subnetOf}
}

// add counts a frame for the alert under key. A new alert is made by mk and
// listed, or past MaxWindowAlerts of its type and severity counted in their
// overflow alert for its subnet.
func (l *arpAlertList) add(key, now string, mk func() models.ARPSpoofAlert) {
	if i, ok := l.index[key]; ok {
		l.alerts[i].Count++
		l.alerts[i].Timestamp = now
		return
	}
	a := mk()
	kind := a.AlertType + ":" + a.Severity
	if l.listed[kind] >= MaxWindowAlerts {
		subnet := ""
		if l.subnetOf != nil {
			subnet = l.subnetOf(a.IP)
		}
		key = "overflow:" + kind + ":" + subnet
		if i, ok := l.index[key]; ok {
			l.alerts[i].Count += a.Count
			l.alerts[i].Timestamp = now
			return
		}
		a = ARPOverflowAlert(a, subnet)
	} else {
		l.listed[kind]++
	}
	l.index[key] = len(l.alerts)
	l.alerts = append(l.alerts, a)
}

// ndpAlertList is arpAlertList for MonitorNDP.
type ndpAlertList struct {
	index  map[string]int
	alerts []models.NDPSpoofAlert
	listed map[string]int
}

func newNDPAlertList() *ndpAlertList {
	return &ndpAlertList{index: make(map[string]int), listed: make(map[string]int)}
}

// add is arpAlertList.add for NDP alerts, with one overflow alert for each
// type and severity.
func (l *ndpAlertList) add(key, now string, mk func() models.NDPSpoofAlert) {
	if i, ok := l.index[key]; ok {
		l.alerts[i].Count++
		l.alerts[i].Timestamp = now
		return
	}
	a := mk()
	kind := a.AlertType + ":" + a.Severity
	if l.listed[kind] >= MaxWindowAlerts {
		key = "overflow:" + kind
		if i, ok := l.index[key]; ok {
			l.alerts[i].Count += a.Count
			l.alerts[i].Timestamp = now
			return
		}
		a = NDPOverflowAlert(a)
	} else {
		l.listed[kind]++
	}
	l.index[key] = len(l.alerts)
	l.alerts = append(l.alerts, a)
}

// macEvent records a MAC change for flapping detection
type macEvent struct {
	mac  string
	time time.Time
}

// MonitorARP watches ARP traffic for spoofing indicators. It also returns
// `observed`, an IP->MAC map of the ARP senders seen during the window (at
// most MaxWindowObserved), so the caller can passively learn newly-appeared
// hosts and subnets. subnetOf, if not nil, gives the subnet of an address
// for the overflow alerts.
func MonitorARP(ifaceName string, baseline map[string][]string, gatewayIP string, subnetOf func(ip string) string, duration time.Duration, stopCh <-chan struct{}) ([]models.ARPSpoofAlert, map[string]string, error) {
	sock, err := netutil.NewRawSocket(ifaceName)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open ARP monitor socket: %v", err)
	}
	defer sock.Close()

	if err := sock.SetBPFFilter(netutil.BPFFilterARP()); err != nil {
		return nil, nil, fmt.Errorf("failed to set ARP monitor BPF filter: %v", err)
	}

	// key -> alert index + packet count
	alerts := newARPAlertList(subnetOf)
	observed := make(map[string]string) // IP -> sender MAC (last seen)
	var mu sync.Mutex

	// MAC flapping detection: IP -> recent MAC change history
	macHistory := make(map[string][]macEvent) // IP -> recent events
	lastMAC := make(map[string]string)        // IP -> last seen MAC
	flapAlerted := make(map[string]bool)      // IP -> already alerted for flapping

	deadline := time.Now().Add(duration)

	for time.Now().Before(deadline) {
		select {
		case <-stopCh:
			return alerts.alerts, observed, nil
		default:
		}

		data, err := sock.ReadPacket()
		if err != nil {
			continue
		}
		if data == nil {
			continue
		}

		packet := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)

		arpLayer := packet.Layer(layers.LayerTypeARP)
		if arpLayer == nil {
			continue
		}
		arp, ok := arpLayer.(*layers.ARP)
		if !ok {
			continue
		}

		// Extract Ethernet layer for MAC mismatch detection
		ethLayer := packet.Layer(layers.LayerTypeEthernet)
		if ethLayer == nil {
			continue
		}
		eth := ethLayer.(*layers.Ethernet)

		senderIP := net.IP(arp.SourceProtAddress).To4()
		senderMAC := net.HardwareAddr(arp.SourceHwAddress)

		if senderIP == nil || senderIP.IsUnspecified() {
			continue
		}

		ipStr := senderIP.String()
		macStr := senderMAC.String()
		ethMAC := eth.SrcMAC.String()
		now := time.Now()
		nowStr := now.Format("2006-01-02 15:04:05")

		netutil.HeardMAC(senderIP, senderMAC)

		// Record the sender as an observed host (IP claims to be at this MAC).
		observe(observed, ipStr, macStr)

		mu.Lock()

		// 1) MAC mismatch detection: Ethernet src MAC != ARP sender MAC
		if ethMAC != macStr {
			key := "mismatch:" + ipStr + ":" + ethMAC + ":" + macStr
			alerts.add(key, nowStr, func() models.ARPSpoofAlert {
				return models.ARPSpoofAlert{
					IP:        ipStr,
					OldMAC:    ethMAC,
					NewMAC:    macStr,
					AlertType: "mac_mismatch",
					Severity:  "critical",
					Message:   fmt.Sprintf("Ethernet src MAC (%s) != ARP sender MAC (%s)", ethMAC, macStr),
					Count:     1,
					FirstSeen: nowStr,
					Timestamp: nowStr,
				}
			})
		}

		// 2) Baseline MAC change detection (existing "spoof" logic)
		if knownMACs, ok := baseline[ipStr]; ok {
			found := false
			for _, km := range knownMACs {
				if km == macStr {
					found = true
					break
				}
			}
			if !found {
				key := "spoof:" + ipStr + ":" + macStr
				alerts.add(key, nowStr, func() models.ARPSpoofAlert {
					severity := "warning"
					if ipStr == gatewayIP {
						severity = "critical"
					}
					macsCopy := make([]string, len(knownMACs))
					copy(macsCopy, knownMACs)
					return models.ARPSpoofAlert{
						IP:        ipStr,
						OldMACs:   macsCopy,
						NewMAC:    macStr,
						AlertType: "spoof",
						Severity:  severity,
						Count:     1,
						FirstSeen: nowStr,
						Timestamp: nowStr,
					}
				})
			}

			// 3) MAC flapping detection (only for baseline IPs)
			if prev, hasPrev := lastMAC[ipStr]; hasPrev && prev != macStr {
				macHistory[ipStr] = append(macHistory[ipStr], macEvent{mac: macStr, time: now})
				// Prune events older than 30 seconds
				cutoff := now.Add(-30 * time.Second)
				events := macHistory[ipStr]
				start := 0
				for start < len(events) && events[start].time.Before(cutoff) {
					start++
				}
				macHistory[ipStr] = events[start:]

				if len(macHistory[ipStr]) >= 3 && !flapAlerted[ipStr] {
					flapAlerted[ipStr] = true
					key := "flap:" + ipStr
					alerts.add(key, nowStr, func() models.ARPSpoofAlert {
						flapMACs := make([]string, len(knownMACs))
						copy(flapMACs, knownMACs)
						return models.ARPSpoofAlert{
							IP:        ipStr,
							OldMACs:   flapMACs,
							NewMAC:    macStr,
							AlertType: "mac_flap",
							Severity:  "critical",
							Message:   fmt.Sprintf("MAC changed %d times in 30s for %s", len(macHistory[ipStr]), ipStr),
							Count:     len(macHistory[ipStr]),
							FirstSeen: nowStr,
							Timestamp: nowStr,
						}
					})
				}
			}
			lastMAC[ipStr] = macStr
		}

		mu.Unlock()
	}

	return alerts.alerts, observed, nil
}

// MonitorNDP monitors NDP traffic for IPv6 spoofing indicators. It also returns
// `observed`, an IP->MAC map of the advertised addresses seen during the window
// (at most MaxWindowObserved), so the caller can passively learn
// newly-appeared IPv6 hosts and subnets.
func MonitorNDP(ifaceName string, baseline map[string][]string, gatewayIPv6 string, duration time.Duration, stopCh <-chan struct{}) ([]models.NDPSpoofAlert, map[string]string, error) {
	sock, err := netutil.NewRawSocket(ifaceName)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to open NDP monitor socket: %v", err)
	}
	defer sock.Close()

	if err := sock.SetBPFFilter(netutil.BPFFilterNDP()); err != nil {
		return nil, nil, fmt.Errorf("failed to set NDP monitor BPF filter: %v", err)
	}

	alerts := newNDPAlertList()
	observed := make(map[string]string) // IP -> advertised MAC (last seen)
	var mu sync.Mutex

	// MAC flapping detection
	macHistory := make(map[string][]macEvent)
	lastMAC := make(map[string]string)
	flapAlerted := make(map[string]bool)

	deadline := time.Now().Add(duration)

	for time.Now().Before(deadline) {
		select {
		case <-stopCh:
			return alerts.alerts, observed, nil
		default:
		}

		data, err := sock.ReadPacket()
		if err != nil || data == nil {
			continue
		}

		packet := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)

		// Only process NA (type 136)
		icmpLayer := packet.Layer(layers.LayerTypeICMPv6)
		if icmpLayer == nil {
			continue
		}
		icmp := icmpLayer.(*layers.ICMPv6)
		if icmp.TypeCode.Type() != layers.ICMPv6TypeNeighborAdvertisement {
			continue
		}

		naLayer := packet.Layer(layers.LayerTypeICMPv6NeighborAdvertisement)
		if naLayer == nil {
			continue
		}
		na := naLayer.(*layers.ICMPv6NeighborAdvertisement)

		ethLayer := packet.Layer(layers.LayerTypeEthernet)
		if ethLayer == nil {
			continue
		}
		eth := ethLayer.(*layers.Ethernet)

		ipStr := na.TargetAddress.String()
		ethMAC := eth.SrcMAC.String()

		// Record the advertised address as an observed host.
		observe(observed, ipStr, ethMAC)
		now := time.Now()
		nowStr := now.Format("2006-01-02 15:04:05")

		// Extract Target Link-Layer Address from NA options
		var optionMAC string
		for _, opt := range na.Options {
			if opt.Type == layers.ICMPv6OptTargetAddress && len(opt.Data) >= 6 {
				optionMAC = net.HardwareAddr(opt.Data[:6]).String()
				break
			}
		}

		mu.Lock()

		// 1) MAC mismatch detection: Ethernet src MAC != NA option MAC
		if optionMAC != "" && ethMAC != optionMAC {
			key := "mismatch:" + ipStr + ":" + ethMAC + ":" + optionMAC
			alerts.add(key, nowStr, func() models.NDPSpoofAlert {
				return models.NDPSpoofAlert{
					IP:        ipStr,
					OldMAC:    ethMAC,
					NewMAC:    optionMAC,
					AlertType: "mac_mismatch",
					Severity:  "critical",
					Message:   fmt.Sprintf("Ethernet src MAC (%s) != NA option MAC (%s)", ethMAC, optionMAC),
					Count:     1,
					FirstSeen: nowStr,
					Timestamp: nowStr,
				}
			})
		}

		// Use Ethernet MAC as the advertised MAC for baseline/flapping checks
		macStr := ethMAC

		// 2) Baseline MAC change detection (existing "spoof" logic)
		if knownMACs, ok := baseline[ipStr]; ok {
			found := false
			for _, km := range knownMACs {
				if km == macStr {
					found = true
					break
				}
			}
			if !found {
				key := "spoof:" + ipStr + ":" + macStr
				alerts.add(key, nowStr, func() models.NDPSpoofAlert {
					severity := "warning"
					if ipStr == gatewayIPv6 {
						severity = "critical"
					}
					ndpMACsCopy := make([]string, len(knownMACs))
					copy(ndpMACsCopy, knownMACs)
					return models.NDPSpoofAlert{
						IP:        ipStr,
						OldMACs:   ndpMACsCopy,
						NewMAC:    macStr,
						AlertType: "spoof",
						Severity:  severity,
						Count:     1,
						FirstSeen: nowStr,
						Timestamp: nowStr,
					}
				})
			}

			// 3) MAC flapping detection (only for baseline IPs)
			if prev, hasPrev := lastMAC[ipStr]; hasPrev && prev != macStr {
				macHistory[ipStr] = append(macHistory[ipStr], macEvent{mac: macStr, time: now})
				cutoff := now.Add(-30 * time.Second)
				events := macHistory[ipStr]
				start := 0
				for start < len(events) && events[start].time.Before(cutoff) {
					start++
				}
				macHistory[ipStr] = events[start:]

				if len(macHistory[ipStr]) >= 3 && !flapAlerted[ipStr] {
					flapAlerted[ipStr] = true
					key := "flap:" + ipStr
					alerts.add(key, nowStr, func() models.NDPSpoofAlert {
						ndpFlapMACs := make([]string, len(knownMACs))
						copy(ndpFlapMACs, knownMACs)
						return models.NDPSpoofAlert{
							IP:        ipStr,
							OldMACs:   ndpFlapMACs,
							NewMAC:    macStr,
							AlertType: "mac_flap",
							Severity:  "critical",
							Message:   fmt.Sprintf("MAC changed %d times in 30s for %s", len(macHistory[ipStr]), ipStr),
							Count:     len(macHistory[ipStr]),
							FirstSeen: nowStr,
							Timestamp: nowStr,
						}
					})
				}
			}
			lastMAC[ipStr] = macStr
		}

		mu.Unlock()
	}

	return alerts.alerts, observed, nil
}

// Every answer of a DNS server is compared with every other one, and the
// servers come from DHCP answers, which any device on the link can send:
// MaxDNSCompared bounds the servers asked, maxDNSMismatches the pairs that
// differ listed for one domain, maxDNSShown the addresses of one answer an
// alert names. All pairs of 16 servers fit in maxDNSMismatches. Every DHCP
// server that is listed has at least one DNS server compared.
const (
	MaxDNSCompared   = maxDHCPServers
	maxDNSMismatches = 16 * 15 / 2
	maxDNSShown      = 16
)

// shownIPs joins the first maxDNSShown of ips and says how many are left out.
func shownIPs(ips []string, sep string) string {
	if len(ips) <= maxDNSShown {
		return strings.Join(ips, sep)
	}
	return fmt.Sprintf("%s%s... (%d more)", strings.Join(ips[:maxDNSShown], sep), sep, len(ips)-maxDNSShown)
}

// lookupDNSFn asks the DNS server srv for the addresses of domain; tests
// replace it so they send nothing.
var lookupDNSFn = func(srv, domain string) ([]string, error) {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "udp", srv+":53")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return resolver.LookupHost(ctx, domain)
}

// CheckDNSSpoofing asks the DNS servers, at most MaxDNSCompared of them, for
// a few well-known names and compares their answers.
func CheckDNSSpoofing(dnsServers []string) []models.DNSSpoofAlert {
	if len(dnsServers) < 2 {
		return nil
	}

	// Deduplicate servers
	serverSet := make(map[string]bool)
	var servers []string
	for _, s := range dnsServers {
		// A DNS server on the scan exclusion list is not asked either.
		if !serverSet[s] && !netutil.ExcludedString(s) {
			serverSet[s] = true
			servers = append(servers, s)
		}
	}

	if len(servers) < 2 {
		return nil
	}

	if len(servers) > MaxDNSCompared {
		logx.Warnf("DNS check: %d DNS servers named by DHCP, comparing %d", len(servers), MaxDNSCompared)
		servers = servers[:MaxDNSCompared]
	}

	testDomains := []string{
		"google.com",
		"naver.com",
		"cloudflare.com",
		"github.com",
	}

	var alerts []models.DNSSpoofAlert

	for _, domain := range testDomains {
		type dnsResult struct {
			server  string
			ips     []string
			elapsed time.Duration
			err     error
		}

		results := make([]dnsResult, len(servers))
		var wg sync.WaitGroup

		for i, server := range servers {
			wg.Add(1)
			go func(idx int, srv string) {
				defer wg.Done()
				start := time.Now()
				addrs, err := lookupDNSFn(srv, domain)
				elapsed := time.Since(start)

				results[idx] = dnsResult{
					server:  srv,
					ips:     addrs,
					elapsed: elapsed,
					err:     err,
				}
			}(i, server)
		}
		wg.Wait()

		// Compare results between servers
		mismatches := 0
		for i := 0; i < len(results); i++ {
			if results[i].err != nil {
				continue
			}

			// Check for suspiciously fast response (< 1ms)
			if results[i].elapsed < 1*time.Millisecond {
				alerts = append(alerts, models.DNSSpoofAlert{
					Domain:    domain,
					Server1:   results[i].server,
					Response1: shownIPs(results[i].ips, ", "),
					AlertType: "fast_response",
					Severity:  "warning",
					Message:   fmt.Sprintf("Abnormally fast DNS response: %s (server: %s, response time: %v) - possible local spoofing", domain, results[i].server, results[i].elapsed),
					Timestamp: time.Now().Format("2006-01-02 15:04:05"),
				})
			}

			for j := i + 1; j < len(results); j++ {
				if results[j].err != nil {
					continue
				}

				// Compare IP sets
				if !ipSetsOverlap(results[i].ips, results[j].ips) {
					if mismatches++; mismatches > maxDNSMismatches {
						continue
					}
					alerts = append(alerts, models.DNSSpoofAlert{
						Domain:    domain,
						Server1:   results[i].server,
						Response1: shownIPs(results[i].ips, ", "),
						Server2:   results[j].server,
						Response2: shownIPs(results[j].ips, ", "),
						AlertType: "mismatch",
						Severity:  "critical",
						Message:   fmt.Sprintf("DNS response mismatch: %s (server %s: %s vs server %s: %s)", domain, results[i].server, shownIPs(results[i].ips, ","), results[j].server, shownIPs(results[j].ips, ",")),
						Timestamp: time.Now().Format("2006-01-02 15:04:05"),
					})
				}
			}
		}
		if mismatches > maxDNSMismatches {
			logx.Warnf("DNS check: %d pairs of DNS servers differ on %s, listing the first %d", mismatches, domain, maxDNSMismatches)
		}
	}

	return alerts
}

// ipSetsOverlap checks if two IP lists have any common elements
func ipSetsOverlap(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return true // Don't alert on empty results
	}

	// Normalize and sort
	setA := make(map[string]bool)
	for _, ip := range a {
		setA[normalizeIP(ip)] = true
	}
	for _, ip := range b {
		if setA[normalizeIP(ip)] {
			return true
		}
	}
	return false
}

func normalizeIP(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed != nil {
		return parsed.String()
	}
	return ip
}
