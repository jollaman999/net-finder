// Package settings keeps the options the web UI can change in the database,
// next to the alert rules and the web UI accounts. A flag given on the
// command line still wins over the stored value, so a deployment that runs
// on flags keeps doing what its flags say.
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"net-finder/internal/db"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/netutil"
)

// FileName is the settings file inside the config directory that older
// versions kept the settings in. Load imports it once.
const FileName = "settings.json"

// General holds the options that used to come only from the command line.
type General struct {
	Port         int    `json:"port"`
	Interface    string `json:"interface"`
	Subnets      string `json:"subnets"`
	Mode         string `json:"mode"`
	AutoScan     bool   `json:"autoScan"`
	ARPRate      int    `json:"arpRate"`
	ProbeRate    int    `json:"probeRate"`
	PortscanRate int    `json:"portscanRate"`
	SYNRate      int    `json:"synRate"`
	// LearnedSubnets is the most subnets taken from the ARP heard at the
	// start, and then again the most IPv4 and the most IPv6 ones learned
	// from ARP and NDP while running.
	LearnedSubnets int `json:"learnedSubnets"`
	// ScanExclude is the scan exclusion list, one rule a line (see
	// netutil.ParseExcludeRules).
	ScanExclude string `json:"scanExclude"`
}

// LogFile is where the log is also written and how that file rotates.
// Path empty means logs/net-finder.log in the config directory.
type LogFile struct {
	Enabled    bool   `json:"enabled"`
	Path       string `json:"path"`
	MaxSizeMB  int    `json:"maxSizeMB"`
	MaxBackups int    `json:"maxBackups"`
	MaxAgeDays int    `json:"maxAgeDays"`
	Compress   bool   `json:"compress"`
}

// Log is the log section of the file.
type Log struct {
	Level string  `json:"level"`
	File  LogFile `json:"file"`
}

// HTTPS is whether the web UI is served over HTTPS.
type HTTPS struct {
	Enabled bool `json:"enabled"`
}

// Update is how net-finder looks for a newer release and whether it installs
// one on its own.
type Update struct {
	CheckEnabled       bool `json:"checkEnabled"`
	CheckIntervalHours int  `json:"checkIntervalHours"`
	AutoInstall        bool `json:"autoInstall"`
}

// Settings is the whole file. General is embedded so its fields sit at the
// top level of the JSON; later sections go in their own objects.
type Settings struct {
	General
	Log    Log    `json:"log"`
	HTTPS  HTTPS  `json:"https"`
	Update Update `json:"update"`
}

// GeneralPatch is a partial update of General: a nil field is left alone.
type GeneralPatch struct {
	Port           *int    `json:"port,omitempty"`
	Interface      *string `json:"interface,omitempty"`
	Subnets        *string `json:"subnets,omitempty"`
	Mode           *string `json:"mode,omitempty"`
	AutoScan       *bool   `json:"autoScan,omitempty"`
	ARPRate        *int    `json:"arpRate,omitempty"`
	ProbeRate      *int    `json:"probeRate,omitempty"`
	PortscanRate   *int    `json:"portscanRate,omitempty"`
	SYNRate        *int    `json:"synRate,omitempty"`
	LearnedSubnets *int    `json:"learnedSubnets,omitempty"`
	ScanExclude    *string `json:"scanExclude,omitempty"`
}

// LogFilePatch is a partial update of LogFile.
type LogFilePatch struct {
	Enabled    *bool   `json:"enabled,omitempty"`
	Path       *string `json:"path,omitempty"`
	MaxSizeMB  *int    `json:"maxSizeMB,omitempty"`
	MaxBackups *int    `json:"maxBackups,omitempty"`
	MaxAgeDays *int    `json:"maxAgeDays,omitempty"`
	Compress   *bool   `json:"compress,omitempty"`
}

// LogPatch is a partial update of Log.
type LogPatch struct {
	Level *string       `json:"level,omitempty"`
	File  *LogFilePatch `json:"file,omitempty"`
}

// HTTPSPatch is a partial update of HTTPS.
type HTTPSPatch struct {
	Enabled *bool `json:"enabled,omitempty"`
}

// UpdatePatch is a partial update of Update.
type UpdatePatch struct {
	CheckEnabled       *bool `json:"checkEnabled,omitempty"`
	CheckIntervalHours *int  `json:"checkIntervalHours,omitempty"`
	AutoInstall        *bool `json:"autoInstall,omitempty"`
}

// Patch is a partial update of Settings, shaped like it.
type Patch struct {
	GeneralPatch
	Log    *LogPatch    `json:"log,omitempty"`
	HTTPS  *HTTPSPatch  `json:"https,omitempty"`
	Update *UpdatePatch `json:"update,omitempty"`
}

// Defaults are the values used when neither the file nor the command line
// sets one. The command-line flags take their defaults from here too.
func Defaults() Settings {
	return Settings{General: General{
		Port:           9090,
		Mode:           string(models.IPModeBoth),
		AutoScan:       true,
		ARPRate:        10,
		ProbeRate:      300,
		PortscanRate:   500,
		SYNRate:        50000,
		LearnedSubnets: 64,
	}, Log: Log{
		Level: "info",
		File: LogFile{
			MaxSizeMB:  100,
			MaxBackups: 5,
			MaxAgeDays: 30,
			Compress:   true,
		},
	}, HTTPS: HTTPS{Enabled: true}, Update: Update{
		CheckEnabled:       true,
		CheckIntervalHours: 24,
		AutoInstall:        false,
	}}
}

// LogDir is the directory the log file goes in when no path is set.
const LogDir = "logs"

// LogFilePath is the log file for s: its path, or logs/net-finder.log in
// configDir when none is set.
func LogFilePath(configDir string, s Settings) string {
	if s.Log.File.Path != "" {
		return s.Log.File.Path
	}
	return filepath.Join(configDir, LogDir, "net-finder.log")
}

// AppliedRestart marks a value that takes effect on the next start.
const AppliedRestart = "restart"

// AppliedNow marks a value the running process takes on as soon as it is
// saved.
const AppliedNow = "now"

type field struct {
	name    string // JSON name
	flag    string // command-line flag, "" if there is none
	applied string
	get     func(*Settings) any
	set     func(dst, src *Settings)
	patch   func(*Patch, *Settings) bool
}

func patchOne[T any](p *T, dst *T) bool {
	if p == nil {
		return false
	}
	*dst = *p
	return true
}

func updatePatch(p *Patch) *UpdatePatch {
	if p.Update == nil {
		return &UpdatePatch{}
	}
	return p.Update
}

func logFilePatch(p *Patch) *LogFilePatch {
	if p.Log == nil || p.Log.File == nil {
		return &LogFilePatch{}
	}
	return p.Log.File
}

var fields = []field{
	{"port", "p", AppliedRestart,
		func(s *Settings) any { return s.Port },
		func(d, s *Settings) { d.Port = s.Port },
		func(p *Patch, s *Settings) bool { return patchOne(p.Port, &s.Port) }},
	{"interface", "i", AppliedRestart,
		func(s *Settings) any { return s.Interface },
		func(d, s *Settings) { d.Interface = s.Interface },
		func(p *Patch, s *Settings) bool { return patchOne(p.Interface, &s.Interface) }},
	{"subnets", "s", AppliedRestart,
		func(s *Settings) any { return s.Subnets },
		func(d, s *Settings) { d.Subnets = s.Subnets },
		func(p *Patch, s *Settings) bool { return patchOne(p.Subnets, &s.Subnets) }},
	{"mode", "mode", AppliedRestart,
		func(s *Settings) any { return s.Mode },
		func(d, s *Settings) { d.Mode = s.Mode },
		func(p *Patch, s *Settings) bool { return patchOne(p.Mode, &s.Mode) }},
	{"autoScan", "auto", AppliedRestart,
		func(s *Settings) any { return s.AutoScan },
		func(d, s *Settings) { d.AutoScan = s.AutoScan },
		func(p *Patch, s *Settings) bool { return patchOne(p.AutoScan, &s.AutoScan) }},
	{"arpRate", "arp-rate", AppliedRestart,
		func(s *Settings) any { return s.ARPRate },
		func(d, s *Settings) { d.ARPRate = s.ARPRate },
		func(p *Patch, s *Settings) bool { return patchOne(p.ARPRate, &s.ARPRate) }},
	{"probeRate", "probe-rate", AppliedRestart,
		func(s *Settings) any { return s.ProbeRate },
		func(d, s *Settings) { d.ProbeRate = s.ProbeRate },
		func(p *Patch, s *Settings) bool { return patchOne(p.ProbeRate, &s.ProbeRate) }},
	{"portscanRate", "portscan-rate", AppliedRestart,
		func(s *Settings) any { return s.PortscanRate },
		func(d, s *Settings) { d.PortscanRate = s.PortscanRate },
		func(p *Patch, s *Settings) bool { return patchOne(p.PortscanRate, &s.PortscanRate) }},
	{"synRate", "syn-rate", AppliedRestart,
		func(s *Settings) any { return s.SYNRate },
		func(d, s *Settings) { d.SYNRate = s.SYNRate },
		func(p *Patch, s *Settings) bool { return patchOne(p.SYNRate, &s.SYNRate) }},
	{"learnedSubnets", "learned-subnets", AppliedRestart,
		func(s *Settings) any { return s.LearnedSubnets },
		func(d, s *Settings) { d.LearnedSubnets = s.LearnedSubnets },
		func(p *Patch, s *Settings) bool { return patchOne(p.LearnedSubnets, &s.LearnedSubnets) }},
	{"scanExclude", "", AppliedNow,
		func(s *Settings) any { return s.ScanExclude },
		func(d, s *Settings) { d.ScanExclude = s.ScanExclude },
		func(p *Patch, s *Settings) bool { return patchOne(p.ScanExclude, &s.ScanExclude) }},
	{"log.level", "", AppliedNow,
		func(s *Settings) any { return s.Log.Level },
		func(d, s *Settings) { d.Log.Level = s.Log.Level },
		func(p *Patch, s *Settings) bool { return p.Log != nil && patchOne(p.Log.Level, &s.Log.Level) }},
	{"log.file.enabled", "", AppliedRestart,
		func(s *Settings) any { return s.Log.File.Enabled },
		func(d, s *Settings) { d.Log.File.Enabled = s.Log.File.Enabled },
		func(p *Patch, s *Settings) bool { return patchOne(logFilePatch(p).Enabled, &s.Log.File.Enabled) }},
	{"log.file.path", "", AppliedRestart,
		func(s *Settings) any { return s.Log.File.Path },
		func(d, s *Settings) { d.Log.File.Path = s.Log.File.Path },
		func(p *Patch, s *Settings) bool { return patchOne(logFilePatch(p).Path, &s.Log.File.Path) }},
	{"log.file.maxSizeMB", "", AppliedRestart,
		func(s *Settings) any { return s.Log.File.MaxSizeMB },
		func(d, s *Settings) { d.Log.File.MaxSizeMB = s.Log.File.MaxSizeMB },
		func(p *Patch, s *Settings) bool { return patchOne(logFilePatch(p).MaxSizeMB, &s.Log.File.MaxSizeMB) }},
	{"log.file.maxBackups", "", AppliedRestart,
		func(s *Settings) any { return s.Log.File.MaxBackups },
		func(d, s *Settings) { d.Log.File.MaxBackups = s.Log.File.MaxBackups },
		func(p *Patch, s *Settings) bool { return patchOne(logFilePatch(p).MaxBackups, &s.Log.File.MaxBackups) }},
	{"log.file.maxAgeDays", "", AppliedRestart,
		func(s *Settings) any { return s.Log.File.MaxAgeDays },
		func(d, s *Settings) { d.Log.File.MaxAgeDays = s.Log.File.MaxAgeDays },
		func(p *Patch, s *Settings) bool { return patchOne(logFilePatch(p).MaxAgeDays, &s.Log.File.MaxAgeDays) }},
	{"log.file.compress", "", AppliedRestart,
		func(s *Settings) any { return s.Log.File.Compress },
		func(d, s *Settings) { d.Log.File.Compress = s.Log.File.Compress },
		func(p *Patch, s *Settings) bool { return patchOne(logFilePatch(p).Compress, &s.Log.File.Compress) }},
	{"https.enabled", "https", AppliedRestart,
		func(s *Settings) any { return s.HTTPS.Enabled },
		func(d, s *Settings) { d.HTTPS.Enabled = s.HTTPS.Enabled },
		func(p *Patch, s *Settings) bool { return p.HTTPS != nil && patchOne(p.HTTPS.Enabled, &s.HTTPS.Enabled) }},
	// The update loop reads these on every pass, so they apply at once.
	{"update.checkEnabled", "", AppliedNow,
		func(s *Settings) any { return s.Update.CheckEnabled },
		func(d, s *Settings) { d.Update.CheckEnabled = s.Update.CheckEnabled },
		func(p *Patch, s *Settings) bool { return patchOne(updatePatch(p).CheckEnabled, &s.Update.CheckEnabled) }},
	{"update.checkIntervalHours", "", AppliedNow,
		func(s *Settings) any { return s.Update.CheckIntervalHours },
		func(d, s *Settings) { d.Update.CheckIntervalHours = s.Update.CheckIntervalHours },
		func(p *Patch, s *Settings) bool {
			return patchOne(updatePatch(p).CheckIntervalHours, &s.Update.CheckIntervalHours)
		}},
	{"update.autoInstall", "", AppliedNow,
		func(s *Settings) any { return s.Update.AutoInstall },
		func(d, s *Settings) { d.Update.AutoInstall = s.Update.AutoInstall },
		func(p *Patch, s *Settings) bool { return patchOne(updatePatch(p).AutoInstall, &s.Update.AutoInstall) }},
}

// Log file limits accepted by Validate.
const (
	MaxLogSizeMB  = 10240
	MaxLogBackups = 10000
	MaxLogAgeDays = 36500
	minLogSizeMB  = 1
)

// Update check interval accepted by Validate: an hour to a year.
const (
	MinUpdateCheckIntervalHours = 1
	MaxUpdateCheckIntervalHours = 8760
)

// The most packets or connections a second each send rate may be set to.
// Higher ones swamp a switch or an IDS long before they speed a scan up.
const (
	MaxARPRate      = 1000
	MaxProbeRate    = 10000
	MaxPortscanRate = 10000
	MaxSYNRate      = 100000
)

// MaxLearnedSubnets is the most subnets learned from ARP and NDP that may be
// asked for. Each is swept, which can take a minute.
const MaxLearnedSubnets = 1024

// Range is the smallest and the largest value a numeric setting takes.
type Range struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// Ranges holds the range of every numeric setting, by its name. Validate
// checks against it, the command line flags too, and the settings screen
// shows it.
var Ranges = map[string]Range{
	"port":                      {1, 65535},
	"arpRate":                   {1, MaxARPRate},
	"probeRate":                 {1, MaxProbeRate},
	"portscanRate":              {1, MaxPortscanRate},
	"synRate":                   {1, MaxSYNRate},
	"learnedSubnets":            {1, MaxLearnedSubnets},
	"log.file.maxSizeMB":        {minLogSizeMB, MaxLogSizeMB},
	"log.file.maxBackups":       {0, MaxLogBackups},
	"log.file.maxAgeDays":       {0, MaxLogAgeDays},
	"update.checkIntervalHours": {MinUpdateCheckIntervalHours, MaxUpdateCheckIntervalHours},
}

// CheckRange says whether v is in the range of the numeric setting name.
func CheckRange(name string, v int) error {
	r, ok := Ranges[name]
	if !ok || (v >= r.Min && v <= r.Max) {
		return nil
	}
	return &FieldError{Field: name, Msg: fmt.Sprintf("must be %d-%d (got %d)", r.Min, r.Max, v)}
}

// rates are the send rates, which had no maximum before 5.1.2.
func rates(s *Settings) map[string]*int {
	return map[string]*int{"arpRate": &s.ARPRate, "probeRate": &s.ProbeRate, "portscanRate": &s.PortscanRate, "synRate": &s.SYNRate}
}

// lowerRates brings a stored rate above its maximum down to it, so settings
// saved before the maxima were set still load; the next save stores it.
func lowerRates(s *Settings) {
	for name, v := range rates(s) {
		if max := Ranges[name].Max; *v > max {
			logx.Warnf("Setting %s is %d, above its maximum %d: %d is used", name, *v, max, max)
			*v = max
		}
	}
}

// Resolve takes each value from the command line when its flag was given
// (given holds flag names, as flag.Visit reports them) and from stored
// otherwise. It also returns the JSON names of the fields the command line
// set, in field order: those are locked against changes from the web UI.
func Resolve(stored, flags Settings, given map[string]bool) (Settings, []string) {
	out := stored
	var locked []string
	for _, f := range fields {
		if f.flag != "" && given[f.flag] {
			f.set(&out, &flags)
			locked = append(locked, f.name)
		}
	}
	return out, locked
}

// FieldError is a rejected value, or a change to a field the command line
// holds (Locked).
type FieldError struct {
	Field  string
	Msg    string
	Locked bool
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Msg }

// maxScanExcludeBytes bounds the scan exclusion list as stored.
const maxScanExcludeBytes = 64 << 10

// ScanExcludeRules parses the scan exclusion list of s.
func ScanExcludeRules(s Settings) (*netutil.ExcludeRules, error) {
	return netutil.ParseExcludeRules(strings.Split(s.ScanExclude, "\n"))
}

// Validate checks every value. ifaceExists reports whether a network
// interface of that name is present; nil skips that check.
func Validate(s Settings, ifaceExists func(string) bool) error {
	if err := CheckRange("port", s.Port); err != nil {
		return err
	}
	if s.Interface != "" && ifaceExists != nil && !ifaceExists(s.Interface) {
		return &FieldError{Field: "interface", Msg: fmt.Sprintf("no network interface named %q", s.Interface)}
	}
	if strings.TrimSpace(s.Subnets) != "" {
		for _, part := range strings.Split(s.Subnets, ",") {
			if _, _, err := net.ParseCIDR(strings.TrimSpace(part)); err != nil {
				return &FieldError{Field: "subnets", Msg: fmt.Sprintf("%q is not a CIDR such as 192.0.2.0/24", strings.TrimSpace(part))}
			}
		}
	}
	if len(s.ScanExclude) > maxScanExcludeBytes {
		return &FieldError{Field: "scanExclude", Msg: fmt.Sprintf("must be at most %d bytes", maxScanExcludeBytes)}
	}
	if _, err := ScanExcludeRules(s); err != nil {
		return &FieldError{Field: "scanExclude", Msg: err.Error()}
	}
	switch models.IPMode(s.Mode) {
	case models.IPModeIPv4, models.IPModeIPv6, models.IPModeBoth:
	default:
		return &FieldError{Field: "mode", Msg: fmt.Sprintf("must be ipv4, ipv6 or both (got %q)", s.Mode)}
	}
	for _, name := range []string{"arpRate", "probeRate", "portscanRate", "synRate"} {
		if err := CheckRange(name, *rates(&s)[name]); err != nil {
			return err
		}
	}
	if err := CheckRange("learnedSubnets", s.LearnedSubnets); err != nil {
		return err
	}
	if _, err := logx.ParseLevel(s.Log.Level); err != nil {
		return &FieldError{Field: "log.level", Msg: fmt.Sprintf("must be debug, info, warn or error (got %q)", s.Log.Level)}
	}
	lf := s.Log.File
	if lf.Path != "" && !filepath.IsAbs(lf.Path) {
		return &FieldError{Field: "log.file.path", Msg: fmt.Sprintf("must be an absolute path, or empty for the default (got %q)", lf.Path)}
	}
	for _, r := range []struct {
		name     string
		val      int
		min, max int
	}{
		{"log.file.maxSizeMB", lf.MaxSizeMB, minLogSizeMB, MaxLogSizeMB},
		{"log.file.maxBackups", lf.MaxBackups, 0, MaxLogBackups},
		{"log.file.maxAgeDays", lf.MaxAgeDays, 0, MaxLogAgeDays},
	} {
		if r.val < r.min || r.val > r.max {
			return &FieldError{Field: r.name, Msg: fmt.Sprintf("must be %d-%d (got %d)", r.min, r.max, r.val)}
		}
	}
	if h := s.Update.CheckIntervalHours; h < MinUpdateCheckIntervalHours || h > MaxUpdateCheckIntervalHours {
		return &FieldError{Field: "update.checkIntervalHours", Msg: fmt.Sprintf("must be %d-%d (got %d)",
			MinUpdateCheckIntervalHours, MaxUpdateCheckIntervalHours, h)}
	}
	return nil
}

// InterfaceExists reports whether the host has a network interface by that
// name.
func InterfaceExists(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

// Change is one value an update changed.
type Change struct {
	Name    string `json:"name"`
	From    any    `json:"from"`
	To      any    `json:"to"`
	Applied string `json:"applied"`
}

// Pending is a stored value that differs from the one the process started
// with and only takes effect on a restart.
type Pending struct {
	Name    string `json:"name"`
	Running any    `json:"running"`
	Stored  any    `json:"stored"`
}

// PendingRestart lists the fields whose stored value is not what the process
// runs with. Locked fields are left out: the command line keeps winning
// over the file, so a restart would not change them.
func PendingRestart(running, stored Settings, locked []string) []Pending {
	out := []Pending{}
	for _, f := range fields {
		if f.applied != AppliedRestart || contains(locked, f.name) {
			continue
		}
		r, s := f.get(&running), f.get(&stored)
		if !reflect.DeepEqual(r, s) {
			out = append(out, Pending{Name: f.name, Running: r, Stored: s})
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// rowID is the id of the one row that holds the settings.
const rowID = 1

// row is the settings in the database: one row holding them as the JSON
// settings.json used to hold.
type row struct {
	ID        uint   `gorm:"primaryKey"`
	Data      string `gorm:"not null"`
	UpdatedAt time.Time
}

func (row) TableName() string { return "settings" }

// Store is the stored settings and their current contents.
type Store struct {
	db   *gorm.DB
	path string
	mu   sync.Mutex
	cur  Settings
}

// Load reads the settings from the database. With no settings stored yet it
// imports dir/settings.json when that file is there, and leaves the file as
// it is. Nothing stored and no file gives the defaults. A field missing from
// the stored JSON keeps its default. Stored settings or a settings.json that
// do not parse or hold a bad value are an error naming where they are, so
// they are never replaced with defaults behind the operator's back.
func Load(store *db.Store, dir string) (*Store, error) {
	if err := store.DB.AutoMigrate(&row{}); err != nil {
		return nil, fmt.Errorf("failed to prepare the settings table: %w", err)
	}
	st := &Store{db: store.DB, path: store.Path + "#settings", cur: Defaults()}
	var r row
	err := st.db.Take(&r, rowID).Error
	if err == nil {
		s, err := parse([]byte(r.Data))
		if err != nil {
			return nil, fmt.Errorf("%s: %v", st.path, err)
		}
		st.cur = s
		return st, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("failed to read the settings from %s: %w", st.path, err)
	}
	return st, st.importFile(filepath.Join(dir, FileName))
}

// importFile stores the settings of an older version's settings.json, if
// there is one.
func (st *Store) importFile(path string) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	s, err := parse(b)
	if err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	if err := st.write(s, false); err != nil {
		return err
	}
	st.cur = s
	logx.Infof("Settings imported from %s into %s; the file is no longer read", path, st.path)
	return nil
}

// parse reads settings JSON over the defaults and validates the result.
func parse(b []byte) (Settings, error) {
	s := Defaults()
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("damaged: %v", err)
	}
	lowerRates(&s)
	// Whether an interface exists is left to startup, which reports a
	// missing one the same way as a missing -i interface.
	if err := Validate(s, nil); err != nil {
		return s, err
	}
	return s, nil
}

// write stores s in one transaction. With replace false an already stored
// row is kept, so an import never overwrites settings saved meanwhile.
func (st *Store) write(s Settings, replace bool) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	r := row{ID: rowID, Data: string(b) + "\n"}
	onConflict := clause.OnConflict{DoNothing: true}
	if replace {
		onConflict = clause.OnConflict{DoUpdates: clause.AssignmentColumns([]string{"data", "updated_at"})}
	}
	err = st.db.Transaction(func(tx *gorm.DB) error {
		return tx.Clauses(onConflict).Create(&r).Error
	})
	if err != nil {
		return fmt.Errorf("failed to save the settings in %s: %w", st.path, err)
	}
	return nil
}

// Path is where the settings are kept: the database file, with #settings
// naming the table.
func (st *Store) Path() string { return st.path }

// Get returns the stored settings.
func (st *Store) Get() Settings {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.cur
}

// Update applies p, validates the result and stores it. Setting a locked
// field to a value other than the stored one is refused with a FieldError,
// as is an invalid value; nothing is written then. Fields sent with their
// current value are not reported as changes.
func (st *Store) Update(p Patch, locked []string, ifaceExists func(string) bool) (Settings, []Change, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	next := st.cur
	changes := []Change{}
	for _, f := range fields {
		if !f.patch(&p, &next) {
			continue
		}
		from, to := f.get(&st.cur), f.get(&next)
		if reflect.DeepEqual(from, to) {
			continue
		}
		if contains(locked, f.name) {
			return st.cur, nil, &FieldError{Field: f.name, Msg: "set on the command line; change it there", Locked: true}
		}
		changes = append(changes, Change{Name: f.name, From: from, To: to, Applied: f.applied})
	}
	// The interface is checked only when it changes: one that went away
	// since it was saved must not block every other change.
	check := ifaceExists
	if ifaceExists != nil {
		check = func(n string) bool { return n == st.cur.Interface || ifaceExists(n) }
	}
	if err := Validate(next, check); err != nil {
		return st.cur, nil, err
	}
	// The log file is written as root, so a path set from the web UI may
	// not name a system file or a file of another program. The default
	// path, in the config directory, is not checked.
	if lp := next.Log.File.Path; lp != "" && lp != st.cur.Log.File.Path {
		if err := logx.CheckPath(lp); err != nil {
			return st.cur, nil, &FieldError{Field: "log.file.path", Msg: err.Error()}
		}
	}
	if len(changes) == 0 {
		return st.cur, changes, nil
	}
	if err := st.write(next, true); err != nil {
		return st.cur, nil, err
	}
	st.cur = next
	return next, changes, nil
}
