package alert

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"gorm.io/gorm"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"time"

	"net-finder/internal/db"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

// AlertManager manages alert configurations and dispatches alerts. The rules
// are kept in the alert_rules table; configs is the copy the senders read,
// with the SMTP passwords opened.
type AlertManager struct {
	mu      sync.RWMutex
	configs []models.AlertConfig
	store   *db.Store
	// lostPass holds the IDs of rules whose stored password does not open
	// with the encryption key in use. Such a rule needs the password typed
	// again before it is saved with SMTP authentication.
	lostPass map[string]bool
	// hostMu makes checking and recording which hosts a rule mailed one
	// step (claimHosts).
	hostMu sync.Mutex
	// now is the clock the new host mails are spaced by.
	now func() time.Time
}

// NewAlertManager loads the alert rules from store. When the table is empty
// and no import was done before, the rules in the old alerts.dat in dir are
// copied in once; that file is never changed or removed.
func NewAlertManager(store *db.Store, dir string) (*AlertManager, error) {
	if err := store.DB.AutoMigrate(&ruleRow{}, &ruleImport{}, &hostMail{}); err != nil {
		return nil, fmt.Errorf("failed to prepare the alert rule tables: %w", err)
	}
	am := &AlertManager{store: store, lostPass: map[string]bool{}, now: time.Now}
	if err := am.importLegacy(dir); err != nil {
		return nil, err
	}
	if err := am.load(); err != nil {
		return nil, err
	}
	return am, nil
}

// GetConfigs returns all alert configurations
func (am *AlertManager) GetConfigs() []models.AlertConfig {
	am.mu.RLock()
	defer am.mu.RUnlock()
	result := make([]models.AlertConfig, len(am.configs))
	copy(result, am.configs)
	return result
}

// activeConfigs returns the rules that are switched on, the ones alerts are
// sent for.
func (am *AlertManager) activeConfigs() []models.AlertConfig {
	am.mu.RLock()
	defer am.mu.RUnlock()
	result := make([]models.AlertConfig, 0, len(am.configs))
	for _, c := range am.configs {
		if c.On() {
			result = append(result, c)
		}
	}
	return result
}

// AddConfig adds a new alert configuration and saves it. On an error nothing
// is added.
func (am *AlertManager) AddConfig(cfg models.AlertConfig) error {
	am.mu.Lock()
	defer am.mu.Unlock()
	if cfg.ID == "" {
		cfg.ID = fmt.Sprintf("%d", time.Now().UnixNano())
	}
	row, err := am.sealRow(cfg)
	if err != nil {
		return err
	}
	if err := am.store.DB.Create(&row).Error; err != nil {
		return fmt.Errorf("failed to save alert rule %s: %w", cfg.ID, err)
	}
	am.configs = append(am.configs, cfg)
	return nil
}

// ErrRuleNotFound is returned for an alert rule ID that is not stored.
var ErrRuleNotFound = errors.New("alert rule not found")

// ErrPassNeeded is returned when a rule leaves the SMTP password empty to
// keep the stored one, but names another SMTP server, port or user than the
// one the password was saved for. The stored password is never sent to
// another server or for another account.
var ErrPassNeeded = errors.New("the SMTP server, port or user changed, so the saved password is not used: enter the SMTP password again")

// errPassLost is ErrPassNeeded for a rule whose stored password does not
// open with the encryption key in use.
var errPassLost = fmt.Errorf("the saved SMTP password does not decrypt with the encryption key in use: %w", ErrPassNeeded)

// UpdateConfig updates an existing alert configuration by ID and saves it.
// A cfg that leaves Enabled out keeps the switch as it is stored. It returns
// ErrRuleNotFound, ErrPassNeeded or a database error and changes nothing then.
func (am *AlertManager) UpdateConfig(cfg models.AlertConfig) error {
	am.mu.Lock()
	defer am.mu.Unlock()
	for i, c := range am.configs {
		if c.ID == cfg.ID {
			next, err := am.withStoredPass(c, cfg)
			if err != nil {
				return err
			}
			if next.Enabled == nil {
				next.Enabled = c.Enabled
			}
			row, err := am.sealRow(next)
			if err != nil {
				return err
			}
			res := am.store.DB.Model(&ruleRow{}).Where("id = ?", row.ID).
				Updates(map[string]any{"data": row.Data, "smtp_pass": row.SmtpPass, "updated_at": time.Now().UTC()})
			if res.Error != nil {
				return fmt.Errorf("failed to save alert rule %s: %w", cfg.ID, res.Error)
			}
			if res.RowsAffected == 0 {
				return ErrRuleNotFound
			}
			am.configs[i] = next
			delete(am.lostPass, cfg.ID)
			return nil
		}
	}
	return ErrRuleNotFound
}

// SetEnabled switches the rule with the given ID on or off and saves it. The
// rest of the rule, its password included, stays as it is stored, so a rule
// whose password no longer opens can be switched too. It returns
// ErrRuleNotFound or a database error and changes nothing then.
func (am *AlertManager) SetEnabled(id string, on bool) error {
	am.mu.Lock()
	defer am.mu.Unlock()
	for i, c := range am.configs {
		if c.ID != id {
			continue
		}
		c.Enabled = &on
		data, err := ruleData(c)
		if err != nil {
			return err
		}
		res := am.store.DB.Model(&ruleRow{}).Where("id = ?", id).
			Updates(map[string]any{"data": data, "updated_at": time.Now().UTC()})
		if res.Error != nil {
			return fmt.Errorf("failed to save alert rule %s: %w", id, res.Error)
		}
		if res.RowsAffected == 0 {
			return ErrRuleNotFound
		}
		am.configs[i] = c
		return nil
	}
	return ErrRuleNotFound
}

// FillStoredPass returns cfg with the password stored for rule cfg.ID when
// cfg leaves it empty, as a form opened from a saved rule does. A cfg whose
// ID is empty or not stored comes back as it is.
func (am *AlertManager) FillStoredPass(cfg models.AlertConfig) (models.AlertConfig, error) {
	if cfg.ID == "" {
		return cfg, nil
	}
	am.mu.RLock()
	defer am.mu.RUnlock()
	for _, c := range am.configs {
		if c.ID == cfg.ID {
			return am.withStoredPass(c, cfg)
		}
	}
	return cfg, nil
}

// withStoredPass is withStoredPass for a rule of this manager: a rule whose
// stored password is lost needs a new one before it authenticates.
func (am *AlertManager) withStoredPass(stored, cfg models.AlertConfig) (models.AlertConfig, error) {
	if am.lostPass[stored.ID] && cfg.SmtpAuth && cfg.SmtpPass == "" {
		return cfg, errPassLost
	}
	return withStoredPass(stored, cfg)
}

// withStoredPass fills cfg's empty SMTP password from stored. The API never
// hands the password out, so an empty field means "keep the stored one",
// but only for the same server, port and user: otherwise it is
// ErrPassNeeded.
func withStoredPass(stored, cfg models.AlertConfig) (models.AlertConfig, error) {
	if !cfg.SmtpAuth || cfg.SmtpPass != "" || stored.SmtpPass == "" {
		return cfg, nil
	}
	if !strings.EqualFold(stored.SmtpHost, cfg.SmtpHost) || smtpPort(stored) != smtpPort(cfg) || stored.SmtpUser != cfg.SmtpUser {
		return cfg, ErrPassNeeded
	}
	cfg.SmtpPass = stored.SmtpPass
	return cfg, nil
}

// ReplaceConfigs puts cfgs in place of every stored rule, in one
// transaction: on an error nothing changes. A rule without an ID, or with
// one already taken in cfgs, gets a new ID. The passwords in cfgs are sealed.
func (am *AlertManager) ReplaceConfigs(cfgs []models.AlertConfig) error {
	am.mu.Lock()
	defer am.mu.Unlock()
	next := make([]models.AlertConfig, len(cfgs))
	rows := make([]ruleRow, 0, len(cfgs))
	seen := make(map[string]bool, len(cfgs))
	lost := map[string]bool{}
	for i, cfg := range cfgs {
		if err := CheckRule(cfg); err != nil {
			return fmt.Errorf("alert rule %d: %w", i+1, err)
		}
		if cfg.ID == "" || seen[cfg.ID] {
			cfg.ID = fmt.Sprintf("%d-%d", time.Now().UnixNano(), i)
		}
		seen[cfg.ID] = true
		migrateFields(&cfg)
		// A rule exported while its password could not be opened comes back
		// with authentication on and no password: it still needs one typed.
		if cfg.SmtpAuth && cfg.SmtpPass == "" {
			lost[cfg.ID] = true
		}
		row, err := am.sealRow(cfg)
		if err != nil {
			return err
		}
		next[i] = cfg
		rows = append(rows, row)
	}
	err := am.store.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("1 = 1").Delete(&ruleRow{}).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		return tx.Create(&rows).Error
	})
	if err != nil {
		return fmt.Errorf("failed to replace the alert rules: %w", err)
	}
	am.configs = next
	am.lostPass = lost
	return nil
}

// DeleteConfig removes an alert configuration by ID. It returns
// ErrRuleNotFound when the rule is not stored, or the database's error.
func (am *AlertManager) DeleteConfig(id string) error {
	am.mu.Lock()
	defer am.mu.Unlock()
	for i, c := range am.configs {
		if c.ID == id {
			if err := am.store.DB.Delete(&ruleRow{ID: id}).Error; err != nil {
				return fmt.Errorf("failed to delete alert rule %s: %w", id, err)
			}
			am.configs = append(am.configs[:i], am.configs[i+1:]...)
			delete(am.lostPass, id)
			return nil
		}
	}
	return ErrRuleNotFound
}

// CheckRule says what a rule lacks to be stored: the SMTP server, the
// sender and the recipient are required, as the API requires them, and a
// rule must leave something to send: an IP family with a subnet and an event.
func CheckRule(cfg models.AlertConfig) error {
	if cfg.SmtpHost == "" || cfg.SmtpTo == "" || cfg.SmtpFrom == "" {
		return errors.New("smtpFrom, smtpTo and smtpHost are required")
	}
	v4Off := noneChosen(cfg.EventsV4) || noneChosen(cfg.SubnetsV4)
	v6Off := noneChosen(cfg.EventsV6) || noneChosen(cfg.SubnetsV6)
	if v4Off && v6Off {
		return errors.New("no subnet or no event is chosen for IPv4 or for IPv6, so the rule would send nothing")
	}
	return nil
}

// noneChosen reports whether a subnet or event list is the one that stands
// for none of them, models.AlertNone. An empty list stands for all.
func noneChosen(list []string) bool {
	return len(list) == 1 && list[0] == models.AlertNone
}

// SendConflictAlerts groups conflicts by subnet and sends one email per subnet per config
func (am *AlertManager) SendConflictAlerts(conflicts []models.ConflictEntry) {
	if len(conflicts) == 0 {
		return
	}
	configs := am.activeConfigs()
	if len(configs) == 0 {
		return
	}

	// Group conflicts by subnet
	bySubnet := make(map[string][]models.ConflictEntry)
	var subnetOrder []string
	for _, c := range conflicts {
		key := c.Subnet
		if key == "" {
			key = "(unknown)"
		}
		if _, ok := bySubnet[key]; !ok {
			subnetOrder = append(subnetOrder, key)
		}
		bySubnet[key] = append(bySubnet[key], c)
	}

	for _, cfg := range configs {
		for _, subnet := range subnetOrder {
			entries := bySubnet[subnet]
			if !matchesSubnetStr(cfg, subnet) || !hasEventForSubnet(cfg, "conflicts", subnet) {
				continue
			}
			subject := fmt.Sprintf("[Net Finder] IP Conflict - %s (%d)", subnet, len(entries))
			body := buildHTMLReport(subnet, entries)
			if err := sendEmailHTML(cfg, subject, body); err != nil {
				logx.Errorf("alert send failed [%s] %s: %v", cfg.ID, subnet, err)
			}
		}
	}
}

// SendConflictResolvedAlerts sends email when conflicts are resolved
func (am *AlertManager) SendConflictResolvedAlerts(resolved []models.ConflictResolvedEntry) {
	if len(resolved) == 0 {
		return
	}
	configs := am.activeConfigs()
	if len(configs) == 0 {
		return
	}

	bySubnet := make(map[string][]models.ConflictResolvedEntry)
	var subnetOrder []string
	for _, r := range resolved {
		key := r.Subnet
		if key == "" {
			key = "(unknown)"
		}
		if _, ok := bySubnet[key]; !ok {
			subnetOrder = append(subnetOrder, key)
		}
		bySubnet[key] = append(bySubnet[key], r)
	}

	for _, cfg := range configs {
		for _, subnet := range subnetOrder {
			entries := bySubnet[subnet]
			if !matchesSubnetStr(cfg, subnet) || !hasEventForSubnet(cfg, "conflict_resolved", subnet) {
				continue
			}
			subject := fmt.Sprintf("[Net Finder] IP Conflict Resolved - %s (%d)", subnet, len(entries))
			body := buildConflictResolvedHTMLReport(subnet, entries)
			if err := sendEmailHTML(cfg, subject, body); err != nil {
				logx.Errorf("alert send failed [%s] %s: %v", cfg.ID, subnet, err)
			}
		}
	}
}

func buildConflictResolvedHTMLReport(subnet string, entries []models.ConflictResolvedEntry) string {
	now := time.Now().Format("2006-01-02 15:04:05")

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f5f5">`)
	b.WriteString(`<div style="max-width:800px;margin:20px auto;background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,0.1)">`)

	// Header (green for resolved)
	b.WriteString(`<div style="background:#2e7d32;color:#fff;padding:20px 24px;border-radius:8px 8px 0 0">`)
	b.WriteString(`<h2 style="margin:0 0 4px;font-size:18px">IP Conflict Resolved</h2>`)
	b.WriteString(fmt.Sprintf(`<div style="font-size:13px;opacity:0.9">Subnet: <strong>%s</strong> &nbsp;|&nbsp; %d resolved &nbsp;|&nbsp; %s</div>`,
		htmlEsc(subnet), len(entries), htmlEsc(now)))
	b.WriteString(`</div>`)

	// Each resolved conflict as a card
	b.WriteString(`<div style="padding:16px 24px">`)
	for i, r := range entries {
		hostname := r.Hostname
		if hostname == "" {
			hostname = "-"
		}
		if i > 0 {
			b.WriteString(`<hr style="border:none;border-top:1px solid #eee;margin:20px 0">`)
		}

		// IP + hostname header
		b.WriteString(fmt.Sprintf(`<div style="margin-bottom:12px"><span style="font-size:16px;font-weight:700">%s</span>`, htmlEsc(r.IP)))
		if r.Hostname != "" {
			b.WriteString(fmt.Sprintf(` <span style="color:#666;font-size:14px">(%s)</span>`, htmlEsc(r.Hostname)))
		}
		b.WriteString(`</div>`)

		// Conflict history: which MACs were conflicting
		b.WriteString(`<div style="margin-bottom:10px;font-size:13px;color:#666;font-weight:600">Conflicting MACs:</div>`)
		b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:13px;margin-bottom:12px">`)
		currentLower := strings.ToLower(r.CurrentMAC)
		for i, m := range r.PrevMACs {
			v := ""
			if i < len(r.PrevVendors) {
				v = r.PrevVendors[i]
			}
			isActive := strings.ToLower(m) == currentLower
			if isActive {
				// This MAC stays on the original IP
				b.WriteString(fmt.Sprintf(`<tr><td style="padding:4px 8px;width:24px"><span style="color:#1565c0">&#9679;</span></td><td style="padding:4px 8px;font-family:'Courier New',monospace;font-weight:600">%s</td><td style="padding:4px 8px">%s</td><td style="padding:4px 8px;color:#1565c0;font-size:12px">&rarr; %s (unchanged)</td></tr>`,
					htmlEsc(m), htmlEsc(v), htmlEsc(r.IP)))
			} else {
				// This MAC was removed - show where it went
				newIP := r.RemovedNewIPs[m]
				dest := "offline"
				if newIP != "" {
					dest = newIP
				}
				b.WriteString(fmt.Sprintf(`<tr><td style="padding:4px 8px;width:24px"><span style="color:#2e7d32">&#10004;</span></td><td style="padding:4px 8px;font-family:'Courier New',monospace;color:#999;text-decoration:line-through">%s</td><td style="padding:4px 8px;color:#999">%s</td><td style="padding:4px 8px;color:#2e7d32;font-size:12px;font-weight:600">&rarr; %s</td></tr>`,
					htmlEsc(m), htmlEsc(v), htmlEsc(dest)))
			}
		}
		b.WriteString(`</table></div>`)
	}
	b.WriteString(`</div>`)

	b.WriteString(`<div style="padding:12px 24px;background:#f5f5f5;font-size:12px;color:#999;text-align:center;border-radius:0 0 8px 8px">Sent by <strong>Net Finder</strong></div>`)
	b.WriteString(`</div></body></html>`)
	return b.String()
}

// TestAlert sends test alert emails based on cfg.Events
func (am *AlertManager) TestAlert(cfg models.AlertConfig) error {
	sent := 0
	var lastErr error

	if hasEventV4(cfg, "conflicts") {
		testConflicts := []models.ConflictEntry{
			{IP: "192.0.2.100", MACs: []string{"AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"}, Vendors: []string{"Vendor A", "Vendor B"}, Subnet: "192.0.2.0/24"},
			{IP: "192.0.2.200", MACs: []string{"11:22:33:44:55:01", "11:22:33:44:55:02", "11:22:33:44:55:03"}, Vendors: []string{"Vendor C", "Vendor D", "Vendor E"}, Subnet: "192.0.2.0/24"},
		}
		subject := fmt.Sprintf("[Net Finder] IP Conflict - %s (%d)", "192.0.2.0/24", len(testConflicts))
		body := buildHTMLReport("192.0.2.0/24", testConflicts)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			lastErr = err
		} else {
			sent++
		}
	}

	if hasEventV4(cfg, "conflict_resolved") {
		testResolved := []models.ConflictResolvedEntry{
			{IP: "192.0.2.100", PrevMACs: []string{"AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"}, PrevVendors: []string{"Vendor A", "Vendor B"}, CurrentMAC: "AA:BB:CC:DD:EE:01", CurrentVendor: "Vendor A", RemovedNewIPs: map[string]string{"AA:BB:CC:DD:EE:02": "192.0.2.150"}, Subnet: "192.0.2.0/24"},
		}
		subject := fmt.Sprintf("[Net Finder] IP Conflict Resolved - %s (%d)", "192.0.2.0/24", len(testResolved))
		body := buildConflictResolvedHTMLReport("192.0.2.0/24", testResolved)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			lastErr = err
		} else {
			sent++
		}
	}

	if hasEventV4(cfg, "hosts") {
		testHosts := []models.HostEntry{
			{IP: "192.0.2.1", Hostname: "gateway.local", MAC: "AA:BB:CC:DD:EE:01", Vendor: "Cisco Systems", Subnet: "192.0.2.0/24"},
			{IP: "192.0.2.10", Hostname: "server.local", MAC: "11:22:33:44:55:66", Vendor: "Dell Inc.", Subnet: "192.0.2.0/24"},
			{IP: "192.0.2.20", MAC: "FF:EE:DD:CC:BB:AA", Vendor: "HP Enterprise", Subnet: "192.0.2.0/24"},
		}
		subject := fmt.Sprintf("[Net Finder] Host Discovery - %s (%d hosts)", "192.0.2.0/24", len(testHosts))
		body := buildHostHTMLReport("192.0.2.0/24", testHosts)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			lastErr = err
		} else {
			sent++
		}
	}

	if hasEventV4(cfg, "dhcp") {
		testDHCP := []models.DHCPServerJSON{
			{ServerIP: "192.0.2.1", ServerMAC: "AA:BB:CC:DD:EE:01", Vendor: "Cisco Systems", OfferedIP: "192.0.2.100", SubnetMask: "255.255.255.0", Router: "192.0.2.1", DNS: []string{"8.8.8.8", "8.8.4.4"}, LeaseTime: 86400},
		}
		subject := fmt.Sprintf("[Net Finder] DHCP Servers Detected (%d)", len(testDHCP))
		body := buildDHCPHTMLReport(testDHCP)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			lastErr = err
		} else {
			sent++
		}
	}

	if hasEventV4(cfg, "hsrp_vrrp") || hasEventV6(cfg, "hsrp_vrrp") {
		testHSRP := []models.HSRPEntry{
			{Version: 2, Group: 1, Priority: 110, State: "Active", VirtualIP: "192.0.2.254", HelloTime: 3, HoldTime: 10, HelloTimeMs: 3000, HoldTimeMs: 10000, SourceIP: "192.0.2.2", SourceMAC: "00:00:0C:9F:F0:01", Timestamp: time.Now().Format("15:04:05")},
		}
		testVRRP := []models.VRRPEntry{
			{Version: 3, RouterID: 1, Priority: 100, IPAddresses: []string{"192.0.2.254"}, AdverInt: 1, AdverIntMs: 1000, SourceIP: "192.0.2.3", SourceMAC: "00:00:5E:00:01:01", Timestamp: time.Now().Format("15:04:05")},
		}
		subject := "[Net Finder] HSRP/VRRP Detected"
		body := buildProtocolHTMLReport(testHSRP, testVRRP)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			lastErr = err
		} else {
			sent++
		}
	}

	if hasEventV4(cfg, "lldp_cdp") || hasEventV6(cfg, "lldp_cdp") {
		testLLDP := []models.LLDPNeighbor{
			{ChassisID: "AA:BB:CC:DD:EE:01", PortID: "Gi0/1", SysName: "switch01.local", SysDesc: "Cisco IOS", MgmtAddr: "192.0.2.2", TTL: 120, SourceMAC: "AA:BB:CC:DD:EE:01", Timestamp: time.Now().Format("15:04:05")},
		}
		testCDP := []models.CDPNeighbor{
			{DeviceID: "switch02.local", Addresses: []string{"192.0.2.3"}, PortID: "Gi0/2", Platform: "cisco WS-C3750", Version: "15.0(2)SE", NativeVLAN: 1, SourceMAC: "11:22:33:44:55:66", Timestamp: time.Now().Format("15:04:05")},
		}
		subject := "[Net Finder] LLDP/CDP Neighbors Detected"
		body := buildDiscoveryHTMLReport(testLLDP, testCDP)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			lastErr = err
		} else {
			sent++
		}
	}

	if hasEventV4(cfg, "arp_spoofing") || hasEventV4(cfg, "dns_spoofing") || hasEventV6(cfg, "dns_spoofing") {
		var arpAlerts []models.ARPSpoofAlert
		var dnsAlerts []models.DNSSpoofAlert
		if hasEventV4(cfg, "arp_spoofing") {
			arpAlerts = []models.ARPSpoofAlert{
				{IP: "192.0.2.1", OldMACs: []string{"AA:BB:CC:DD:EE:01"}, NewMAC: "FF:FF:FF:00:11:22", OldVendors: []string{"Cisco Systems"}, NewVendor: "Unknown", AlertType: "gateway_mac_change", Severity: "critical", Message: "Gateway 192.0.2.1 MAC changed", Count: 5, FirstSeen: time.Now().Add(-2 * time.Minute).Format("15:04:05"), Timestamp: time.Now().Format("15:04:05"), Subnet: "192.0.2.0/24"},
			}
		}
		if hasEventV4(cfg, "dns_spoofing") || hasEventV6(cfg, "dns_spoofing") {
			dnsAlerts = []models.DNSSpoofAlert{
				{Domain: "example.com", Server1: "8.8.8.8", Response1: "93.184.216.34", Server2: "192.0.2.1", Response2: "10.0.0.99", AlertType: "dns_mismatch", Severity: "critical", Message: "DNS response mismatch for example.com", Timestamp: time.Now().Format("15:04:05")},
			}
		}
		subject := buildSecuritySubject(arpAlerts, dnsAlerts)
		body := buildSecurityHTMLReport(arpAlerts, dnsAlerts)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			lastErr = err
		} else {
			sent++
		}
	}

	if hasEventV6(cfg, "ndp_spoofing") {
		testNDP := []models.NDPSpoofAlert{
			{IP: "fe80::1", OldMACs: []string{"AA:BB:CC:DD:EE:01"}, NewMAC: "FF:FF:FF:00:11:22", OldVendors: []string{"Cisco Systems"}, NewVendor: "Unknown", AlertType: "spoof", Severity: "critical", Count: 3, FirstSeen: time.Now().Add(-1 * time.Minute).Format("15:04:05"), Timestamp: time.Now().Format("15:04:05")},
		}
		subject := fmt.Sprintf("[Net Finder] NDP Spoofing Alert (%d)", len(testNDP))
		body := buildNDPSecurityHTMLReport(testNDP)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			lastErr = err
		} else {
			sent++
		}
	}

	if hasEventV6(cfg, "dhcpv6") {
		testDHCPv6 := []models.DHCPv6ServerJSON{
			{ServerIP: "fe80::1", ServerMAC: "AA:BB:CC:DD:EE:01", Vendor: "Cisco Systems", Preference: 0, DNSServers: []string{"2001:4860:4860::8888"}, DomainSearch: []string{"example.com"}, ValidLifetime: 86400},
		}
		subject := fmt.Sprintf("[Net Finder] DHCPv6 Servers Detected (%d)", len(testDHCPv6))
		body := buildDHCPv6HTMLReport(testDHCPv6)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			lastErr = err
		} else {
			sent++
		}
	}

	// If no events selected, send default IP Conflict test for backward compatibility
	if sent == 0 && lastErr == nil {
		testConflicts := []models.ConflictEntry{
			{IP: "192.0.2.100", MACs: []string{"AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"}, Vendors: []string{"Vendor A", "Vendor B"}, Subnet: "192.0.2.0/24"},
		}
		subject := fmt.Sprintf("[Net Finder] IP Conflict - %s (%d)", "192.0.2.0/24", len(testConflicts))
		body := buildHTMLReport("192.0.2.0/24", testConflicts)
		return sendEmailHTML(cfg, subject, body)
	}
	return lastErr
}

func matchesSubnetStr(cfg models.AlertConfig, subnet string) bool {
	ip := strings.Split(subnet, "/")[0]
	if strings.Contains(ip, ":") {
		if len(cfg.SubnetsV6) == 0 {
			return true
		}
		for _, s := range cfg.SubnetsV6 {
			if s == subnet {
				return true
			}
		}
	} else {
		if len(cfg.SubnetsV4) == 0 {
			return true
		}
		for _, s := range cfg.SubnetsV4 {
			if s == subnet {
				return true
			}
		}
	}
	return false
}

func hasEventV4(cfg models.AlertConfig, event string) bool {
	if len(cfg.EventsV4) == 0 {
		return true
	}
	for _, e := range cfg.EventsV4 {
		if e == event {
			return true
		}
	}
	return false
}

func hasEventV6(cfg models.AlertConfig, event string) bool {
	if len(cfg.EventsV6) == 0 {
		return true
	}
	for _, e := range cfg.EventsV6 {
		if e == event {
			return true
		}
	}
	return false
}

func hasEventForSubnet(cfg models.AlertConfig, event, subnet string) bool {
	ip := strings.Split(subnet, "/")[0]
	if strings.Contains(ip, ":") {
		return hasEventV6(cfg, event)
	}
	return hasEventV4(cfg, event)
}

func buildHTMLReport(subnet string, conflicts []models.ConflictEntry) string {
	now := time.Now().Format("2006-01-02 15:04:05")

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f5f5">`)
	b.WriteString(`<div style="max-width:800px;margin:20px auto;background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,0.1)">`)

	// Header
	b.WriteString(`<div style="background:#d32f2f;color:#fff;padding:20px 24px;border-radius:8px 8px 0 0">`)
	b.WriteString(`<h2 style="margin:0 0 4px;font-size:18px">IP Conflict Detected</h2>`)
	b.WriteString(fmt.Sprintf(`<div style="font-size:13px;opacity:0.9">Subnet: <strong>%s</strong> &nbsp;|&nbsp; %d conflict(s) &nbsp;|&nbsp; %s</div>`,
		htmlEsc(subnet), len(conflicts), htmlEsc(now)))
	b.WriteString(`</div>`)

	// Table
	b.WriteString(`<div style="padding:16px 24px">`)
	b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px">`)
	b.WriteString(`<thead><tr style="background:#f5f5f5">`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #d32f2f;font-weight:600;white-space:nowrap">IP</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #d32f2f;font-weight:600;white-space:nowrap">Hostname</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #d32f2f;font-weight:600;white-space:nowrap">MAC Address</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #d32f2f;font-weight:600;white-space:nowrap">Vendor</th>`)
	b.WriteString(`</tr></thead><tbody>`)

	for _, c := range conflicts {
		hostname := c.Hostname
		if hostname == "" {
			hostname = "-"
		}
		macHTML := strings.Join(macsToHTML(c.MACs), "<br>")
		vendorHTML := strings.Join(vendorsToHTML(c.Vendors), "<br>")

		b.WriteString(`<tr style="border-bottom:1px solid #eee">`)
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;white-space:nowrap">%s</td>`, htmlEsc(c.IP)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;color:#666">%s</td>`, htmlEsc(hostname)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-family:'Courier New',monospace;font-size:13px;white-space:nowrap">%s</td>`, macHTML))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%s</td>`, vendorHTML))
		b.WriteString(`</tr>`)
	}

	b.WriteString(`</tbody></table></div></div>`)

	// Footer
	b.WriteString(`<div style="padding:12px 24px;background:#f5f5f5;font-size:12px;color:#999;text-align:center;border-radius:0 0 8px 8px">`)
	b.WriteString(`Sent by <strong>Net Finder</strong></div>`)
	b.WriteString(`</div></body></html>`)

	return b.String()
}

// overflowLabel and overflowNote stand for the address and the known MACs
// of an overflow alert, which counts the alerts past the limit of the list.
const (
	overflowLabel = "Alerts past the limit"
	overflowNote  = "Further new alerts of this type are counted on this row (Packets), not listed one by one."
)

// spoofIPCell returns the Target IP cell of an ARP or NDP spoofing alert,
// with the subnet of an overflow alert, if it has one.
func spoofIPCell(ip, subnet string) string {
	if ip != protocol.OverflowIP {
		return htmlEsc(ip)
	}
	if subnet == "" {
		return overflowLabel
	}
	return overflowLabel + "<br>" + htmlEsc(subnet)
}

// knownMACsCell returns the Known MAC cell of an ARP or NDP spoofing alert.
func knownMACsCell(ip string, macs []string) string {
	if ip == protocol.OverflowIP {
		return `<span style="font-family:inherit;white-space:normal">` + overflowNote + `</span>`
	}
	return strings.Join(mapSlice(macs, htmlEsc), "<br>")
}

func alertTypeLabel(t string) string {
	switch t {
	case "mac_mismatch":
		return "MAC Mismatch"
	case "mac_flap":
		return "MAC Flap"
	default:
		return "MAC Change"
	}
}

func htmlEsc(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, `"`, "&quot;")
	return s
}

func mapSlice(ss []string, fn func(string) string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = fn(s)
	}
	return out
}

func macsToHTML(macs []string) []string {
	out := make([]string, len(macs))
	for i, m := range macs {
		out[i] = htmlEsc(m)
	}
	return out
}

func vendorsToHTML(vendors []string) []string {
	out := make([]string, len(vendors))
	for i, v := range vendors {
		out[i] = htmlEsc(v)
	}
	return out
}

// errIncomplete is the error for a rule without an SMTP server, sender or
// recipient.
var errIncomplete = errors.New("SMTP host, sender and recipient required")

// The steps of sending a mail a SendError can fail at.
const (
	StageConnect  = "connection failed"
	StageStartTLS = "STARTTLS failed"
	StageAuth     = "authentication failed"
	StageSend     = "sending failed"
)

// SendError is a mail that could not be sent: the step that failed, and the
// error with what the connection or the mail server said. Error gives the
// error as it is; Stage alone says nothing about the server.
type SendError struct {
	Stage string
	Err   error
}

func (e *SendError) Error() string { return e.Err.Error() }

func (e *SendError) Unwrap() error { return e.Err }

func sendFailed(stage string, err error) error {
	return &SendError{Stage: stage, Err: err}
}

// Summary says what failed in err without what the connection or the mail
// server said, which would tell whether a port is open and what answers
// there: the step of a SendError, the message of a rule that lacks a
// server, sender or recipient, and StageSend for any other error.
func Summary(err error) string {
	var se *SendError
	switch {
	case errors.As(err, &se):
		return se.Stage
	case errors.Is(err, errIncomplete):
		return errIncomplete.Error()
	}
	return StageSend
}

func sendEmailHTML(cfg models.AlertConfig, subject, htmlBody string) error {
	if cfg.SmtpHost == "" || cfg.SmtpTo == "" || cfg.SmtpFrom == "" {
		return errIncomplete
	}
	addr := fmt.Sprintf("%s:%d", cfg.SmtpHost, smtpPort(cfg))

	from := cfg.SmtpFrom
	if from == "" {
		from = "netfinder@localhost"
	}

	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n%s",
		from, cfg.SmtpTo, subject, base64Lines(htmlBody))

	if cfg.SmtpSSL {
		return sendEmailSSL(cfg, addr, from, msg)
	}
	return sendEmailStartTLS(cfg, addr, from, msg)
}

// base64Line is the length of an encoded line, the longest MIME allows.
const base64Line = 76

// base64Lines encodes s for the body of a mail. The reports are one line of
// thousands of bytes, and a mail line may have 998 (RFC 5322 2.1.1).
func base64Lines(s string) string {
	enc := base64.StdEncoding.EncodeToString([]byte(s))
	var b strings.Builder
	b.Grow(len(enc) + 2*(len(enc)/base64Line+1))
	for len(enc) > base64Line {
		b.WriteString(enc[:base64Line])
		b.WriteString("\r\n")
		enc = enc[base64Line:]
	}
	b.WriteString(enc)
	return b.String()
}

// smtpPort is the port cfg connects to: its own, or 465 with SSL and 25
// without when none is set.
func smtpPort(cfg models.AlertConfig) int {
	if cfg.SmtpPort != 0 {
		return cfg.SmtpPort
	}
	if cfg.SmtpSSL {
		return 465
	}
	return 25
}

// An SMTP server that accepts the connection and then goes quiet would
// otherwise hold the sending goroutine and its socket forever, one per alert.
const (
	smtpDialTimeout    = 10 * time.Second
	smtpSessionTimeout = 60 * time.Second
)

// sendEmailSSL connects via implicit TLS (port 465)
func sendEmailSSL(cfg models.AlertConfig, addr, from, msg string) error {
	tlsCfg := &tls.Config{ServerName: cfg.SmtpHost}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: smtpDialTimeout}, "tcp", addr, tlsCfg)
	if err != nil {
		return sendFailed(StageConnect, fmt.Errorf("TLS dial failed: %v", err))
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(smtpSessionTimeout))

	client, err := smtp.NewClient(conn, cfg.SmtpHost)
	if err != nil {
		return sendFailed(StageConnect, fmt.Errorf("SMTP client failed: %v", err))
	}
	defer client.Close()

	if cfg.SmtpAuth && cfg.SmtpUser != "" && cfg.SmtpPass != "" {
		auth := smtp.PlainAuth("", cfg.SmtpUser, cfg.SmtpPass, cfg.SmtpHost)
		if err := client.Auth(auth); err != nil {
			return sendFailed(StageAuth, fmt.Errorf("SMTP auth failed: %v", err))
		}
	}

	if err := client.Mail(from); err != nil {
		return sendFailed(StageSend, err)
	}
	if err := client.Rcpt(cfg.SmtpTo); err != nil {
		return sendFailed(StageSend, err)
	}
	w, err := client.Data()
	if err != nil {
		return sendFailed(StageSend, err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return sendFailed(StageSend, err)
	}
	if err := w.Close(); err != nil {
		return sendFailed(StageSend, err)
	}
	if err := client.Quit(); err != nil {
		return sendFailed(StageSend, err)
	}
	return nil
}

// SendSecurityAlerts sends a security alert email for ARP/DNS spoofing events
func (am *AlertManager) SendSecurityAlerts(arpAlerts []models.ARPSpoofAlert, dnsAlerts []models.DNSSpoofAlert) {
	if len(arpAlerts) == 0 && len(dnsAlerts) == 0 {
		return
	}
	configs := am.activeConfigs()
	if len(configs) == 0 {
		return
	}

	for _, cfg := range configs {
		// Filter ARP alerts by subnet and event
		var filteredARP []models.ARPSpoofAlert
		if hasEventV4(cfg, "arp_spoofing") {
			for _, a := range arpAlerts {
				subnet := a.Subnet
				if subnet == "" {
					subnet = "(unknown)"
				}
				if matchesSubnetStr(cfg, subnet) {
					filteredARP = append(filteredARP, a)
				}
			}
		}

		// Filter DNS alerts by event
		var filteredDNS []models.DNSSpoofAlert
		if hasEventV4(cfg, "dns_spoofing") || hasEventV6(cfg, "dns_spoofing") {
			filteredDNS = dnsAlerts
		}

		if len(filteredARP) == 0 && len(filteredDNS) == 0 {
			continue
		}

		subject := buildSecuritySubject(filteredARP, filteredDNS)
		body := buildSecurityHTMLReport(filteredARP, filteredDNS)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			logx.Errorf("security alert send failed [%s]: %v", cfg.ID, err)
		}
	}
}

// SendHostAlerts sends host discovery alerts grouped by subnet
func (am *AlertManager) SendHostAlerts(hosts []models.HostEntry) {
	if len(hosts) == 0 {
		return
	}
	configs := am.activeConfigs()
	if len(configs) == 0 {
		return
	}

	bySubnet := make(map[string][]models.HostEntry)
	var subnetOrder []string
	for _, h := range hosts {
		key := h.Subnet
		if key == "" {
			key = "(unknown)"
		}
		if _, ok := bySubnet[key]; !ok {
			subnetOrder = append(subnetOrder, key)
		}
		bySubnet[key] = append(bySubnet[key], h)
	}

	for _, cfg := range configs {
		for _, subnet := range subnetOrder {
			if !matchesSubnetStr(cfg, subnet) || !hasEventForSubnet(cfg, "hosts", subnet) {
				continue
			}
			entries := am.claimHosts(cfg.ID, bySubnet[subnet])
			if len(entries) == 0 {
				continue
			}
			subject := fmt.Sprintf("[Net Finder] Host Discovery - %s (%d hosts)", subnet, len(entries))
			body := buildHostHTMLReport(subnet, entries)
			if err := sendEmailHTML(cfg, subject, body); err != nil {
				logx.Errorf("host alert send failed [%s] %s: %v", cfg.ID, subnet, err)
				am.unclaimHosts(cfg.ID, entries)
			}
		}
	}
}

// SendDHCPAlerts sends DHCP server detection alerts
func (am *AlertManager) SendDHCPAlerts(servers []models.DHCPServerJSON) {
	if len(servers) == 0 {
		return
	}
	configs := am.activeConfigs()
	if len(configs) == 0 {
		return
	}

	for _, cfg := range configs {
		if !hasEventV4(cfg, "dhcp") {
			continue
		}
		subject := fmt.Sprintf("[Net Finder] DHCP Servers Detected (%d)", len(servers))
		body := buildDHCPHTMLReport(servers)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			logx.Errorf("DHCP alert send failed [%s]: %v", cfg.ID, err)
		}
	}
}

// SendProtocolAlerts sends HSRP/VRRP detection alerts
func (am *AlertManager) SendProtocolAlerts(hsrp []models.HSRPEntry, vrrp []models.VRRPEntry) {
	if len(hsrp) == 0 && len(vrrp) == 0 {
		return
	}
	configs := am.activeConfigs()
	if len(configs) == 0 {
		return
	}

	for _, cfg := range configs {
		if !hasEventV4(cfg, "hsrp_vrrp") && !hasEventV6(cfg, "hsrp_vrrp") {
			continue
		}
		var parts []string
		if len(hsrp) > 0 {
			parts = append(parts, fmt.Sprintf("HSRP(%d)", len(hsrp)))
		}
		if len(vrrp) > 0 {
			parts = append(parts, fmt.Sprintf("VRRP(%d)", len(vrrp)))
		}
		subject := fmt.Sprintf("[Net Finder] %s Detected", strings.Join(parts, " / "))
		body := buildProtocolHTMLReport(hsrp, vrrp)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			logx.Errorf("protocol alert send failed [%s]: %v", cfg.ID, err)
		}
	}
}

// SendDiscoveryAlerts sends LLDP/CDP neighbor detection alerts
func (am *AlertManager) SendDiscoveryAlerts(lldp []models.LLDPNeighbor, cdp []models.CDPNeighbor) {
	if len(lldp) == 0 && len(cdp) == 0 {
		return
	}
	configs := am.activeConfigs()
	if len(configs) == 0 {
		return
	}

	for _, cfg := range configs {
		if !hasEventV4(cfg, "lldp_cdp") && !hasEventV6(cfg, "lldp_cdp") {
			continue
		}
		var parts []string
		if len(lldp) > 0 {
			parts = append(parts, fmt.Sprintf("LLDP(%d)", len(lldp)))
		}
		if len(cdp) > 0 {
			parts = append(parts, fmt.Sprintf("CDP(%d)", len(cdp)))
		}
		subject := fmt.Sprintf("[Net Finder] %s Neighbors Detected", strings.Join(parts, " / "))
		body := buildDiscoveryHTMLReport(lldp, cdp)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			logx.Errorf("discovery alert send failed [%s]: %v", cfg.ID, err)
		}
	}
}

// SendNDPAlerts sends NDP spoofing alert emails
func (am *AlertManager) SendNDPAlerts(alerts []models.NDPSpoofAlert) {
	if len(alerts) == 0 {
		return
	}
	configs := am.activeConfigs()
	if len(configs) == 0 {
		return
	}

	for _, cfg := range configs {
		if !hasEventV6(cfg, "ndp_spoofing") {
			continue
		}
		subject := fmt.Sprintf("[Net Finder] NDP Spoofing Alert (%d)", len(alerts))
		body := buildNDPSecurityHTMLReport(alerts)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			logx.Errorf("NDP security alert send failed [%s]: %v", cfg.ID, err)
		}
	}
}

// SendDHCPv6Alerts sends DHCPv6 server detection alerts
func (am *AlertManager) SendDHCPv6Alerts(servers []models.DHCPv6ServerJSON) {
	if len(servers) == 0 {
		return
	}
	configs := am.activeConfigs()
	if len(configs) == 0 {
		return
	}

	for _, cfg := range configs {
		if !hasEventV6(cfg, "dhcpv6") {
			continue
		}
		subject := fmt.Sprintf("[Net Finder] DHCPv6 Servers Detected (%d)", len(servers))
		body := buildDHCPv6HTMLReport(servers)
		if err := sendEmailHTML(cfg, subject, body); err != nil {
			logx.Errorf("DHCPv6 alert send failed [%s]: %v", cfg.ID, err)
		}
	}
}

func buildNDPSecurityHTMLReport(alerts []models.NDPSpoofAlert) string {
	now := time.Now().Format("2006-01-02 15:04:05")

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f5f5">`)
	b.WriteString(`<div style="max-width:800px;margin:20px auto;background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,0.1)">`)

	b.WriteString(`<div style="background:#e65100;color:#fff;padding:20px 24px;border-radius:8px 8px 0 0">`)
	b.WriteString(`<h2 style="margin:0 0 4px;font-size:18px">NDP Spoofing Alert</h2>`)
	b.WriteString(fmt.Sprintf(`<div style="font-size:13px;opacity:0.9">%d alert(s) &nbsp;|&nbsp; %s</div>`, len(alerts), htmlEsc(now)))
	b.WriteString(`</div>`)

	b.WriteString(`<div style="padding:16px 24px">`)
	b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px">`)
	b.WriteString(`<thead><tr style="background:#f5f5f5">`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Severity</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Type</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Target IP</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Known MAC</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Known Vendor</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Attacker MAC</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Attacker Vendor</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Packets</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Time</th>`)
	b.WriteString(`</tr></thead><tbody>`)

	for _, a := range alerts {
		sevColor := "#f57f17"
		if a.Severity == "critical" {
			sevColor = "#d32f2f"
		}
		b.WriteString(`<tr style="border-bottom:1px solid #eee">`)
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;color:%s;white-space:nowrap">%s</td>`, sevColor, htmlEsc(strings.ToUpper(a.Severity))))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(alertTypeLabel(a.AlertType))))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;white-space:nowrap">%s</td>`, spoofIPCell(a.IP, "")))
		b.WriteString(`<td style="padding:14px 16px;font-family:'Courier New',monospace;font-size:13px;white-space:nowrap">`)
		b.WriteString(knownMACsCell(a.IP, a.OldMACs))
		b.WriteString(`</td>`)
		b.WriteString(`<td style="padding:14px 16px">`)
		b.WriteString(strings.Join(mapSlice(a.OldVendors, htmlEsc), "<br>"))
		b.WriteString(`</td>`)
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-family:'Courier New',monospace;font-size:13px;white-space:nowrap">%s</td>`, htmlEsc(a.NewMAC)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%s</td>`, htmlEsc(a.NewVendor)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;text-align:center;font-weight:600">%d</td>`, a.Count))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(a.Timestamp)))
		b.WriteString(`</tr>`)
	}
	b.WriteString(`</tbody></table></div></div>`)

	b.WriteString(`<div style="padding:12px 24px;background:#f5f5f5;font-size:12px;color:#999;text-align:center;border-radius:0 0 8px 8px">`)
	b.WriteString(`Sent by <strong>Net Finder</strong></div>`)
	b.WriteString(`</div></body></html>`)
	return b.String()
}

func buildDHCPv6HTMLReport(servers []models.DHCPv6ServerJSON) string {
	now := time.Now().Format("2006-01-02 15:04:05")

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f5f5">`)
	b.WriteString(`<div style="max-width:800px;margin:20px auto;background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,0.1)">`)

	b.WriteString(`<div style="background:#388e3c;color:#fff;padding:20px 24px;border-radius:8px 8px 0 0">`)
	b.WriteString(`<h2 style="margin:0 0 4px;font-size:18px">DHCPv6 Servers Detected</h2>`)
	b.WriteString(fmt.Sprintf(`<div style="font-size:13px;opacity:0.9">%d server(s) &nbsp;|&nbsp; %s</div>`, len(servers), htmlEsc(now)))
	b.WriteString(`</div>`)

	b.WriteString(`<div style="padding:16px 24px">`)
	b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px">`)
	b.WriteString(`<thead><tr style="background:#f5f5f5">`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #388e3c;font-weight:600;white-space:nowrap">Server IP</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #388e3c;font-weight:600;white-space:nowrap">Server MAC</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #388e3c;font-weight:600;white-space:nowrap">Vendor</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #388e3c;font-weight:600;white-space:nowrap">Preference</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #388e3c;font-weight:600;white-space:nowrap">DNS</th>`)
	b.WriteString(`</tr></thead><tbody>`)

	for _, s := range servers {
		dns := strings.Join(s.DNSServers, ", ")
		b.WriteString(`<tr style="border-bottom:1px solid #eee">`)
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;white-space:nowrap">%s</td>`, htmlEsc(s.ServerIP)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-family:'Courier New',monospace;font-size:13px;white-space:nowrap">%s</td>`, htmlEsc(s.ServerMAC)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%s</td>`, htmlEsc(s.Vendor)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;text-align:center">%d</td>`, s.Preference))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%s</td>`, htmlEsc(dns)))
		b.WriteString(`</tr>`)
	}

	b.WriteString(`</tbody></table></div></div>`)
	b.WriteString(`<div style="padding:12px 24px;background:#f5f5f5;font-size:12px;color:#999;text-align:center;border-radius:0 0 8px 8px">`)
	b.WriteString(`Sent by <strong>Net Finder</strong></div>`)
	b.WriteString(`</div></body></html>`)
	return b.String()
}

func buildSecuritySubject(arpAlerts []models.ARPSpoofAlert, dnsAlerts []models.DNSSpoofAlert) string {
	var parts []string
	if len(arpAlerts) > 0 {
		parts = append(parts, fmt.Sprintf("ARP Spoofing (%d)", len(arpAlerts)))
	}
	if len(dnsAlerts) > 0 {
		parts = append(parts, fmt.Sprintf("DNS Spoofing (%d)", len(dnsAlerts)))
	}
	return fmt.Sprintf("[Net Finder] Security Alert - %s", strings.Join(parts, ", "))
}

func buildSecurityHTMLReport(arpAlerts []models.ARPSpoofAlert, dnsAlerts []models.DNSSpoofAlert) string {
	now := time.Now().Format("2006-01-02 15:04:05")
	total := len(arpAlerts) + len(dnsAlerts)

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f5f5">`)
	b.WriteString(`<div style="max-width:800px;margin:20px auto;background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,0.1)">`)

	b.WriteString(`<div style="background:#e65100;color:#fff;padding:20px 24px;border-radius:8px 8px 0 0">`)
	b.WriteString(`<h2 style="margin:0 0 4px;font-size:18px">Security Alert</h2>`)
	b.WriteString(fmt.Sprintf(`<div style="font-size:13px;opacity:0.9">%d alert(s) &nbsp;|&nbsp; %s</div>`, total, htmlEsc(now)))
	b.WriteString(`</div>`)

	if len(arpAlerts) > 0 {
		b.WriteString(`<div style="padding:16px 24px">`)
		b.WriteString(fmt.Sprintf(`<h3 style="margin:0 0 12px;font-size:15px;color:#e65100">ARP Spoofing (%d)</h3>`, len(arpAlerts)))
		b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px">`)
		b.WriteString(`<thead><tr style="background:#f5f5f5">`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Severity</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Type</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Target IP</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Known MAC</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Known Vendor</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Attacker MAC</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Attacker Vendor</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Packets</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">First Seen</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Last Seen</th>`)
		b.WriteString(`</tr></thead><tbody>`)

		for _, a := range arpAlerts {
			sevColor := "#f57f17"
			if a.Severity == "critical" {
				sevColor = "#d32f2f"
			}
			firstSeen := a.FirstSeen
			if firstSeen == "" {
				firstSeen = a.Timestamp
			}
			b.WriteString(`<tr style="border-bottom:1px solid #eee">`)
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;color:%s;white-space:nowrap">%s</td>`, sevColor, htmlEsc(strings.ToUpper(a.Severity))))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(alertTypeLabel(a.AlertType))))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;white-space:nowrap">%s</td>`, spoofIPCell(a.IP, a.Subnet)))
			b.WriteString(`<td style="padding:14px 16px;font-family:'Courier New',monospace;font-size:13px;white-space:nowrap">`)
			b.WriteString(knownMACsCell(a.IP, a.OldMACs))
			b.WriteString(`</td>`)
			b.WriteString(`<td style="padding:14px 16px">`)
			b.WriteString(strings.Join(mapSlice(a.OldVendors, htmlEsc), "<br>"))
			b.WriteString(`</td>`)
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-family:'Courier New',monospace;font-size:13px;white-space:nowrap">%s</td>`, htmlEsc(a.NewMAC)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%s</td>`, htmlEsc(a.NewVendor)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;text-align:center;font-weight:600">%d</td>`, a.Count))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(firstSeen)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(a.Timestamp)))
			b.WriteString(`</tr>`)
		}
		b.WriteString(`</tbody></table></div></div>`)
	}

	if len(dnsAlerts) > 0 {
		b.WriteString(`<div style="padding:16px 24px">`)
		b.WriteString(fmt.Sprintf(`<h3 style="margin:0 0 12px;font-size:15px;color:#e65100">DNS Spoofing (%d)</h3>`, len(dnsAlerts)))
		b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px">`)
		b.WriteString(`<thead><tr style="background:#f5f5f5">`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Severity</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Type</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Domain</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Message</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #e65100;font-weight:600;white-space:nowrap">Time</th>`)
		b.WriteString(`</tr></thead><tbody>`)

		for _, a := range dnsAlerts {
			sevColor := "#f57f17"
			if a.Severity == "critical" {
				sevColor = "#d32f2f"
			}
			b.WriteString(`<tr style="border-bottom:1px solid #eee">`)
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;color:%s;white-space:nowrap">%s</td>`, sevColor, htmlEsc(strings.ToUpper(a.Severity))))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(a.AlertType)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600">%s</td>`, htmlEsc(a.Domain)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%s</td>`, htmlEsc(a.Message)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(a.Timestamp)))
			b.WriteString(`</tr>`)
		}
		b.WriteString(`</tbody></table></div></div>`)
	}

	b.WriteString(`<div style="padding:12px 24px;background:#f5f5f5;font-size:12px;color:#999;text-align:center;border-radius:0 0 8px 8px">`)
	b.WriteString(`Sent by <strong>Net Finder</strong></div>`)
	b.WriteString(`</div></body></html>`)
	return b.String()
}

func buildHostHTMLReport(subnet string, hosts []models.HostEntry) string {
	now := time.Now().Format("2006-01-02 15:04:05")

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f5f5">`)
	b.WriteString(`<div style="max-width:800px;margin:20px auto;background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,0.1)">`)

	b.WriteString(`<div style="background:#1976d2;color:#fff;padding:20px 24px;border-radius:8px 8px 0 0">`)
	b.WriteString(`<h2 style="margin:0 0 4px;font-size:18px">Host Discovery</h2>`)
	b.WriteString(fmt.Sprintf(`<div style="font-size:13px;opacity:0.9">Subnet: <strong>%s</strong> &nbsp;|&nbsp; %d host(s) &nbsp;|&nbsp; %s</div>`,
		htmlEsc(subnet), len(hosts), htmlEsc(now)))
	b.WriteString(`</div>`)

	b.WriteString(`<div style="padding:16px 24px">`)
	b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px">`)
	b.WriteString(`<thead><tr style="background:#f5f5f5">`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #1976d2;font-weight:600;white-space:nowrap">IP</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #1976d2;font-weight:600;white-space:nowrap">Hostname</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #1976d2;font-weight:600;white-space:nowrap">MAC Address</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #1976d2;font-weight:600;white-space:nowrap">Vendor</th>`)
	b.WriteString(`</tr></thead><tbody>`)

	for _, h := range hosts {
		hn := h.Hostname
		if hn == "" {
			hn = "-"
		}
		b.WriteString(`<tr style="border-bottom:1px solid #eee">`)
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;white-space:nowrap">%s</td>`, htmlEsc(h.IP)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;color:#666">%s</td>`, htmlEsc(hn)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-family:'Courier New',monospace;font-size:13px;white-space:nowrap">%s</td>`, htmlEsc(h.MAC)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%s</td>`, htmlEsc(h.Vendor)))
		b.WriteString(`</tr>`)
	}

	b.WriteString(`</tbody></table></div></div>`)
	b.WriteString(`<div style="padding:12px 24px;background:#f5f5f5;font-size:12px;color:#999;text-align:center;border-radius:0 0 8px 8px">`)
	b.WriteString(`Sent by <strong>Net Finder</strong></div>`)
	b.WriteString(`</div></body></html>`)
	return b.String()
}

func buildDHCPHTMLReport(servers []models.DHCPServerJSON) string {
	now := time.Now().Format("2006-01-02 15:04:05")

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f5f5">`)
	b.WriteString(`<div style="max-width:800px;margin:20px auto;background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,0.1)">`)

	b.WriteString(`<div style="background:#388e3c;color:#fff;padding:20px 24px;border-radius:8px 8px 0 0">`)
	b.WriteString(`<h2 style="margin:0 0 4px;font-size:18px">DHCP Servers Detected</h2>`)
	b.WriteString(fmt.Sprintf(`<div style="font-size:13px;opacity:0.9">%d server(s) &nbsp;|&nbsp; %s</div>`, len(servers), htmlEsc(now)))
	b.WriteString(`</div>`)

	b.WriteString(`<div style="padding:16px 24px">`)
	b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px">`)
	b.WriteString(`<thead><tr style="background:#f5f5f5">`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #388e3c;font-weight:600;white-space:nowrap">Server IP</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #388e3c;font-weight:600;white-space:nowrap">Server MAC</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #388e3c;font-weight:600;white-space:nowrap">Vendor</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #388e3c;font-weight:600;white-space:nowrap">Offered IP</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #388e3c;font-weight:600;white-space:nowrap">Gateway</th>`)
	b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #388e3c;font-weight:600;white-space:nowrap">DNS</th>`)
	b.WriteString(`</tr></thead><tbody>`)

	for _, s := range servers {
		dns := strings.Join(s.DNS, ", ")
		b.WriteString(`<tr style="border-bottom:1px solid #eee">`)
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;white-space:nowrap">%s</td>`, htmlEsc(s.ServerIP)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-family:'Courier New',monospace;font-size:13px;white-space:nowrap">%s</td>`, htmlEsc(s.ServerMAC)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%s</td>`, htmlEsc(s.Vendor)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(s.OfferedIP)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(s.Router)))
		b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%s</td>`, htmlEsc(dns)))
		b.WriteString(`</tr>`)
	}

	b.WriteString(`</tbody></table></div></div>`)
	b.WriteString(`<div style="padding:12px 24px;background:#f5f5f5;font-size:12px;color:#999;text-align:center;border-radius:0 0 8px 8px">`)
	b.WriteString(`Sent by <strong>Net Finder</strong></div>`)
	b.WriteString(`</div></body></html>`)
	return b.String()
}

func buildProtocolHTMLReport(hsrp []models.HSRPEntry, vrrp []models.VRRPEntry) string {
	now := time.Now().Format("2006-01-02 15:04:05")
	total := len(hsrp) + len(vrrp)

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f5f5">`)
	b.WriteString(`<div style="max-width:800px;margin:20px auto;background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,0.1)">`)

	b.WriteString(`<div style="background:#7b1fa2;color:#fff;padding:20px 24px;border-radius:8px 8px 0 0">`)
	b.WriteString(`<h2 style="margin:0 0 4px;font-size:18px">HSRP/VRRP Detected</h2>`)
	b.WriteString(fmt.Sprintf(`<div style="font-size:13px;opacity:0.9">%d entry(ies) &nbsp;|&nbsp; %s</div>`, total, htmlEsc(now)))
	b.WriteString(`</div>`)

	if len(hsrp) > 0 {
		b.WriteString(`<div style="padding:16px 24px">`)
		b.WriteString(fmt.Sprintf(`<h3 style="margin:0 0 12px;font-size:15px;color:#7b1fa2">HSRP (%d)</h3>`, len(hsrp)))
		b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px"><thead><tr style="background:#f5f5f5">`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Version</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Group</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">State</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Priority</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Virtual IP</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Source IP</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Time</th>`)
		b.WriteString(`</tr></thead><tbody>`)
		for _, e := range hsrp {
			b.WriteString(`<tr style="border-bottom:1px solid #eee">`)
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">v%d</td>`, e.Version))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%d</td>`, e.Group))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%s</td>`, htmlEsc(e.State)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%d</td>`, e.Priority))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;white-space:nowrap">%s</td>`, htmlEsc(e.VirtualIP)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(e.SourceIP)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(e.Timestamp)))
			b.WriteString(`</tr>`)
		}
		b.WriteString(`</tbody></table></div></div>`)
	}

	if len(vrrp) > 0 {
		b.WriteString(`<div style="padding:16px 24px">`)
		b.WriteString(fmt.Sprintf(`<h3 style="margin:0 0 12px;font-size:15px;color:#7b1fa2">VRRP (%d)</h3>`, len(vrrp)))
		b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px"><thead><tr style="background:#f5f5f5">`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Version</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Router ID</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Priority</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Virtual IP</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Source IP</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Adver Int</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #7b1fa2;font-weight:600;white-space:nowrap">Time</th>`)
		b.WriteString(`</tr></thead><tbody>`)
		for _, e := range vrrp {
			ips := strings.Join(e.IPAddresses, ", ")
			b.WriteString(`<tr style="border-bottom:1px solid #eee">`)
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">v%d</td>`, e.Version))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%d</td>`, e.RouterID))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%d</td>`, e.Priority))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;white-space:nowrap">%s</td>`, htmlEsc(ips)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(e.SourceIP)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px">%gs</td>`, float64(e.AdverIntMs)/1000))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(e.Timestamp)))
			b.WriteString(`</tr>`)
		}
		b.WriteString(`</tbody></table></div></div>`)
	}

	b.WriteString(`<div style="padding:12px 24px;background:#f5f5f5;font-size:12px;color:#999;text-align:center;border-radius:0 0 8px 8px">`)
	b.WriteString(`Sent by <strong>Net Finder</strong></div>`)
	b.WriteString(`</div></body></html>`)
	return b.String()
}

func buildDiscoveryHTMLReport(lldp []models.LLDPNeighbor, cdp []models.CDPNeighbor) string {
	now := time.Now().Format("2006-01-02 15:04:05")
	total := len(lldp) + len(cdp)

	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="UTF-8"></head><body style="margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f5f5f5">`)
	b.WriteString(`<div style="max-width:800px;margin:20px auto;background:#fff;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,0.1)">`)

	b.WriteString(`<div style="background:#0097a7;color:#fff;padding:20px 24px;border-radius:8px 8px 0 0">`)
	b.WriteString(`<h2 style="margin:0 0 4px;font-size:18px">LLDP/CDP Neighbors Detected</h2>`)
	b.WriteString(fmt.Sprintf(`<div style="font-size:13px;opacity:0.9">%d neighbor(s) &nbsp;|&nbsp; %s</div>`, total, htmlEsc(now)))
	b.WriteString(`</div>`)

	if len(lldp) > 0 {
		b.WriteString(`<div style="padding:16px 24px">`)
		b.WriteString(fmt.Sprintf(`<h3 style="margin:0 0 12px;font-size:15px;color:#0097a7">LLDP (%d)</h3>`, len(lldp)))
		b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px"><thead><tr style="background:#f5f5f5">`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #0097a7;font-weight:600;white-space:nowrap">Chassis ID</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #0097a7;font-weight:600;white-space:nowrap">Port ID</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #0097a7;font-weight:600;white-space:nowrap">System Name</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #0097a7;font-weight:600;white-space:nowrap">Mgmt Address</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #0097a7;font-weight:600;white-space:nowrap">Time</th>`)
		b.WriteString(`</tr></thead><tbody>`)
		for _, e := range lldp {
			b.WriteString(`<tr style="border-bottom:1px solid #eee">`)
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-family:'Courier New',monospace;font-size:13px;white-space:nowrap">%s</td>`, htmlEsc(e.ChassisID)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(e.PortID)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;white-space:nowrap">%s</td>`, htmlEsc(e.SysName)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(e.MgmtAddr)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(e.Timestamp)))
			b.WriteString(`</tr>`)
		}
		b.WriteString(`</tbody></table></div></div>`)
	}

	if len(cdp) > 0 {
		b.WriteString(`<div style="padding:16px 24px">`)
		b.WriteString(fmt.Sprintf(`<h3 style="margin:0 0 12px;font-size:15px;color:#0097a7">CDP (%d)</h3>`, len(cdp)))
		b.WriteString(`<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:14px"><thead><tr style="background:#f5f5f5">`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #0097a7;font-weight:600;white-space:nowrap">Device ID</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #0097a7;font-weight:600;white-space:nowrap">Address</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #0097a7;font-weight:600;white-space:nowrap">Platform</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #0097a7;font-weight:600;white-space:nowrap">Port ID</th>`)
		b.WriteString(`<th style="padding:12px 16px;text-align:left;border-bottom:2px solid #0097a7;font-weight:600;white-space:nowrap">Time</th>`)
		b.WriteString(`</tr></thead><tbody>`)
		for _, e := range cdp {
			addrs := strings.Join(e.Addresses, ", ")
			b.WriteString(`<tr style="border-bottom:1px solid #eee">`)
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;font-weight:600;white-space:nowrap">%s</td>`, htmlEsc(e.DeviceID)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(addrs)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(e.Platform)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(e.PortID)))
			b.WriteString(fmt.Sprintf(`<td style="padding:14px 16px;white-space:nowrap">%s</td>`, htmlEsc(e.Timestamp)))
			b.WriteString(`</tr>`)
		}
		b.WriteString(`</tbody></table></div></div>`)
	}

	b.WriteString(`<div style="padding:12px 24px;background:#f5f5f5;font-size:12px;color:#999;text-align:center;border-radius:0 0 8px 8px">`)
	b.WriteString(`Sent by <strong>Net Finder</strong></div>`)
	b.WriteString(`</div></body></html>`)
	return b.String()
}

// sendEmailStartTLS connects plain then upgrades via STARTTLS if available
func sendEmailStartTLS(cfg models.AlertConfig, addr, from, msg string) error {
	conn, err := net.DialTimeout("tcp", addr, smtpDialTimeout)
	if err != nil {
		return sendFailed(StageConnect, fmt.Errorf("dial failed: %v", err))
	}
	defer conn.Close()
	// The deadline also covers the TLS connection StartTLS wraps around conn.
	_ = conn.SetDeadline(time.Now().Add(smtpSessionTimeout))

	client, err := smtp.NewClient(conn, cfg.SmtpHost)
	if err != nil {
		return sendFailed(StageConnect, fmt.Errorf("SMTP client failed: %v", err))
	}
	defer client.Close()

	// Try STARTTLS if server supports it. With authentication on, a server
	// that does not offer it gets nothing: a man in the middle can strip the
	// STARTTLS line from the greeting to make the session plaintext.
	if ok, _ := client.Extension("STARTTLS"); ok {
		tlsCfg := &tls.Config{ServerName: cfg.SmtpHost}
		if err := client.StartTLS(tlsCfg); err != nil {
			return sendFailed(StageStartTLS, fmt.Errorf("STARTTLS failed: %v", err))
		}
	} else if cfg.SmtpAuth {
		return sendFailed(StageStartTLS, fmt.Errorf("%s does not offer STARTTLS; not sending over plaintext with authentication on", addr))
	}

	if cfg.SmtpAuth && cfg.SmtpUser != "" && cfg.SmtpPass != "" {
		auth := smtp.PlainAuth("", cfg.SmtpUser, cfg.SmtpPass, cfg.SmtpHost)
		if err := client.Auth(auth); err != nil {
			return sendFailed(StageAuth, fmt.Errorf("SMTP auth failed: %v", err))
		}
	}

	if err := client.Mail(from); err != nil {
		return sendFailed(StageSend, err)
	}
	if err := client.Rcpt(cfg.SmtpTo); err != nil {
		return sendFailed(StageSend, err)
	}
	w, err := client.Data()
	if err != nil {
		return sendFailed(StageSend, err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return sendFailed(StageSend, err)
	}
	if err := w.Close(); err != nil {
		return sendFailed(StageSend, err)
	}
	if err := client.Quit(); err != nil {
		return sendFailed(StageSend, err)
	}
	return nil
}
