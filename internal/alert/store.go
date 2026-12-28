package alert

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gorm.io/gorm"

	"net-finder/internal/logx"
	"net-finder/internal/models"
)

// LegacyFile is the file the alert rules were kept in before the database,
// in the config folder, encrypted with a key derived from the machine-id.
const LegacyFile = "alerts.dat"

// legacySource names the alerts.dat import in alert_rule_imports.
const legacySource = LegacyFile

// ruleRow is one alert rule as stored. Data is the rule as JSON without the
// SMTP password; SmtpPass is the password sealed with the store's cipher, or
// empty when the rule has none.
type ruleRow struct {
	ID        string `gorm:"primaryKey"`
	Data      string `gorm:"not null"`
	SmtpPass  string `gorm:"not null;default:''"`
	CreatedAt time.Time
	UpdatedAt time.Time
}

func (ruleRow) TableName() string { return "alert_rules" }

// ruleImport records that an old file was copied into alert_rules, so rules
// deleted afterwards are not brought back from it at the next start.
type ruleImport struct {
	Source     string `gorm:"primaryKey"`
	ImportedAt time.Time
}

func (ruleImport) TableName() string { return "alert_rule_imports" }

// hostMailEvery is how often a rule mails the same IP and MAC as a new host.
// A device that goes quiet and comes back is a new host to the scan each
// time; it is mailed again only after this long.
const hostMailEvery = 24 * time.Hour

// hostMail records that rule RuleID mailed IP with MAC as a new host at
// SentAt. Rows older than hostMailEvery are removed.
type hostMail struct {
	RuleID string    `gorm:"primaryKey"`
	IP     string    `gorm:"primaryKey"`
	MAC    string    `gorm:"primaryKey"`
	SentAt time.Time `gorm:"not null;index"`
}

func (hostMail) TableName() string { return "alert_host_mails" }

// claimHosts returns the hosts of entries rule ruleID has not mailed within
// hostMailEvery and records them as mailed now, all under hostMu so two
// sends at once do not both take a host. Rows past hostMailEvery are
// removed first. On a database error every entry is returned, as mailing a
// host twice is better than not at all.
func (am *AlertManager) claimHosts(ruleID string, entries []models.HostEntry) []models.HostEntry {
	am.hostMu.Lock()
	defer am.hostMu.Unlock()
	now := am.now().UTC()
	var fresh []models.HostEntry
	err := am.store.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("sent_at <= ?", now.Add(-hostMailEvery)).Delete(&hostMail{}).Error; err != nil {
			return err
		}
		var rows []hostMail
		if err := tx.Where("rule_id = ?", ruleID).Find(&rows).Error; err != nil {
			return err
		}
		sent := make(map[[2]string]bool, len(rows))
		for _, r := range rows {
			sent[[2]string{r.IP, r.MAC}] = true
		}
		var claim []hostMail
		for _, h := range entries {
			key := [2]string{h.IP, strings.ToLower(h.MAC)}
			if sent[key] {
				continue
			}
			sent[key] = true
			fresh = append(fresh, h)
			claim = append(claim, hostMail{RuleID: ruleID, IP: key[0], MAC: key[1], SentAt: now})
		}
		if len(claim) == 0 {
			return nil
		}
		return tx.CreateInBatches(&claim, 500).Error
	})
	if err != nil {
		logx.Errorf("could not check which new hosts alert rule %s mailed in the last %v, so all %d are mailed: %v", ruleID, hostMailEvery, len(entries), err)
		return entries
	}
	return fresh
}

// unclaimHosts removes the records claimHosts made for entries, after the
// mail about them could not be sent, so the next time they are new they are
// mailed again.
func (am *AlertManager) unclaimHosts(ruleID string, entries []models.HostEntry) {
	am.hostMu.Lock()
	defer am.hostMu.Unlock()
	err := am.store.DB.Transaction(func(tx *gorm.DB) error {
		for _, h := range entries {
			if err := tx.Where("rule_id = ? AND ip = ? AND mac = ?", ruleID, h.IP, strings.ToLower(h.MAC)).Delete(&hostMail{}).Error; err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		logx.Errorf("could not forget the new host mail of alert rule %s that was not sent: %v", ruleID, err)
	}
}

// ruleData returns the Data column of cfg: the rule without its password.
func ruleData(cfg models.AlertConfig) (string, error) {
	cfg.SmtpPass = ""
	data, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("failed to encode alert rule %s: %w", cfg.ID, err)
	}
	return string(data), nil
}

// sealRow returns the row cfg is stored as.
func (am *AlertManager) sealRow(cfg models.AlertConfig) (ruleRow, error) {
	pass := cfg.SmtpPass
	data, err := ruleData(cfg)
	if err != nil {
		return ruleRow{}, err
	}
	row := ruleRow{ID: cfg.ID, Data: data}
	if pass != "" {
		if am.store.Cipher == nil {
			return ruleRow{}, errors.New("the SMTP password is sealed with the encryption key, and no key was given")
		}
		if row.SmtpPass, err = am.store.Cipher.Encrypt(pass); err != nil {
			return ruleRow{}, fmt.Errorf("failed to encrypt the SMTP password of alert rule %s: %w", cfg.ID, err)
		}
	}
	return row, nil
}

// load reads every rule into configs, in the order they were added.
func (am *AlertManager) load() error {
	var rows []ruleRow
	if err := am.store.DB.Order("rowid").Find(&rows).Error; err != nil {
		return fmt.Errorf("failed to read the alert rules: %w", err)
	}
	configs := make([]models.AlertConfig, 0, len(rows))
	for _, r := range rows {
		var cfg models.AlertConfig
		if err := json.Unmarshal([]byte(r.Data), &cfg); err != nil {
			logx.Errorf("alert rule %s is not readable and is skipped: %v", r.ID, err)
			continue
		}
		cfg.ID = r.ID
		cfg.SmtpPass = ""
		if r.SmtpPass != "" {
			pass, err := am.store.Cipher.Decrypt(r.SmtpPass)
			if err != nil {
				logx.Warnf("the SMTP password of alert rule %s does not decrypt with the encryption key in use; enter it again: %v", r.ID, err)
				am.lostPass[r.ID] = true
			} else {
				cfg.SmtpPass = pass
			}
		}
		migrateFields(&cfg)
		configs = append(configs, cfg)
	}
	am.configs = configs
	logx.Infof("loaded %d alert config(s) from the database", len(configs))
	return nil
}

// machineIDPath is where the key of alerts.dat was derived from.
var machineIDPath = "/etc/machine-id"

// legacyKey is the key alerts.dat was encrypted with: SHA-256 of a fixed
// salt and the machine-id, or the hostname when there is no machine-id.
func legacyKey() [32]byte {
	machineID, err := os.ReadFile(machineIDPath)
	if err != nil {
		h, _ := os.Hostname()
		machineID = []byte(h)
	}
	return sha256.Sum256(append([]byte("net-finder-alerts:"), machineID...))
}

func legacyDecrypt(key [32]byte, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, data := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, data, nil)
}

// importLegacy copies the rules of alerts.dat in dir into alert_rules once,
// when the table is empty and no import was recorded. A file that cannot be
// read is reported and left as it is; only a database error stops the start.
func (am *AlertManager) importLegacy(dir string) error {
	var done, rules int64
	if err := am.store.DB.Model(&ruleImport{}).Where("source = ?", legacySource).Count(&done).Error; err != nil {
		return fmt.Errorf("failed to read the alert rule imports: %w", err)
	}
	if err := am.store.DB.Model(&ruleRow{}).Count(&rules).Error; err != nil {
		return fmt.Errorf("failed to count the alert rules: %w", err)
	}
	if done > 0 || rules > 0 {
		return nil
	}
	path := filepath.Join(dir, LegacyFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		logx.Warnf("the alert rules in %s could not be read and must be entered again: %v", path, err)
		return nil
	}
	plaintext, err := legacyDecrypt(legacyKey(), data)
	if err != nil {
		logx.Warnf("the alert rules in %s could not be read (it does not decrypt with this machine-id) and must be entered again; the file is left as it is: %v", path, err)
		return nil
	}
	var configs []models.AlertConfig
	if err := json.Unmarshal(plaintext, &configs); err != nil {
		logx.Warnf("the alert rules in %s could not be read and must be entered again; the file is left as it is: %v", path, err)
		return nil
	}
	rows := make([]ruleRow, 0, len(configs))
	seen := map[string]bool{}
	for i, cfg := range configs {
		if cfg.ID == "" || seen[cfg.ID] {
			cfg.ID = fmt.Sprintf("%d-%d", time.Now().UnixNano(), i)
		}
		seen[cfg.ID] = true
		migrateFields(&cfg)
		row, err := am.sealRow(cfg)
		if err != nil {
			return err
		}
		rows = append(rows, row)
	}
	err = am.store.DB.Transaction(func(tx *gorm.DB) error {
		for i := range rows {
			if err := tx.Create(&rows[i]).Error; err != nil {
				return err
			}
		}
		return tx.Create(&ruleImport{Source: legacySource, ImportedAt: time.Now().UTC()}).Error
	})
	if err != nil {
		return fmt.Errorf("failed to import the alert rules of %s: %w", path, err)
	}
	logx.Infof("imported %d alert rule(s) from %s; the file is no longer read and can be removed", len(rows), path)
	return nil
}

// migrateFields moves the old Subnets and Events fields into their IPv4 and
// IPv6 forms.
func migrateFields(cfg *models.AlertConfig) {
	eventsV4Set := map[string]bool{
		"hosts": true, "conflicts": true, "dhcp": true,
		"hsrp_vrrp": true, "lldp_cdp": true, "arp_spoofing": true, "dns_spoofing": true,
	}
	eventsV6Set := map[string]bool{
		"hosts": true, "conflicts": true, "dhcpv6": true,
		"hsrp_vrrp": true, "lldp_cdp": true, "dns_spoofing": true, "ndp_spoofing": true,
	}
	if len(cfg.Subnets) > 0 {
		for _, s := range cfg.Subnets {
			ip := strings.Split(s, "/")[0]
			if strings.Contains(ip, ":") {
				cfg.SubnetsV6 = append(cfg.SubnetsV6, s)
			} else {
				cfg.SubnetsV4 = append(cfg.SubnetsV4, s)
			}
		}
		cfg.Subnets = nil
	}
	if len(cfg.Events) > 0 {
		for _, e := range cfg.Events {
			if eventsV4Set[e] {
				cfg.EventsV4 = append(cfg.EventsV4, e)
			}
			if eventsV6Set[e] {
				cfg.EventsV6 = append(cfg.EventsV6, e)
			}
		}
		cfg.Events = nil
	}
}
