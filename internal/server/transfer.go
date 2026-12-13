package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"net-finder/internal/alert"
	"net-finder/internal/auth"
	"net-finder/internal/crypto"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/settings"
	"net-finder/internal/sshtarget"
)

// The settings export and import carry the settings, the email alert rules
// and the SSH targets from one installation to another as a file sealed with
// a password the caller picks (crypto.EncryptWithPassword). The users and
// the HTTPS certificate are not in it.
//
// Both are POSTs: the password is in the body, and a password in a URL ends
// up in access logs and browser history. Both ask for the account password
// again, since the file holds in the clear the SMTP passwords and the SSH
// target secrets the database keeps sealed.

// transferFormatVersion is written into every file and checked on import, so
// a file of a later layout is refused instead of read as far as it parses.
const transferFormatVersion = 1

const transferKindSettings = "settings"

// transferFile is what is sealed with the password.
type transferFile struct {
	Kind          string          `json:"kind"`
	FormatVersion int             `json:"formatVersion"`
	ExportedAt    time.Time       `json:"exportedAt"`
	ExportedBy    string          `json:"exportedBy"`
	Content       json.RawMessage `json:"content"`
}

// settingsContent is the content of a settings file. The alert rules carry
// their SMTP passwords and the SSH targets their secrets in the clear; the
// file as a whole is sealed. A file without sshTargets (written before they
// existed) leaves the SSH targets as they are on import.
type settingsContent struct {
	Settings   json.RawMessage      `json:"settings"`
	Alerts     []models.AlertConfig `json:"alerts"`
	SSHTargets []sshtarget.Exported `json:"sshTargets"`
}

type transferAPI struct {
	am     *auth.Manager
	st     *settings.Store
	alerts *alert.AlertManager
	// targets is nil where the SSH targets are not served; they are then
	// neither exported nor imported.
	targets *sshtarget.Store
	// reloadTargets tells the SSH collection that an import replaced the
	// targets; nil where none runs.
	reloadTargets func()
	locked        []string
	running       settings.Settings // values the process started with
	version       string
	// setLevel puts an imported log level in effect at once, as a save on
	// the Logs tab does.
	setLevel func(logx.Level)
	// writeMu is the settings API's writeMu. An import holds it from
	// storing the settings to putting them in effect or back, so two
	// imports do not leave the settings of one file and the rules of the
	// other, and a failed import puts back nothing saved meanwhile. An
	// export holds it while reading, so it does not take half an import.
	writeMu *sync.Mutex
	// ifaceExists says whether a network interface named in a file is on
	// this machine; tests replace it.
	ifaceExists func(string) bool
}

func (a *transferAPI) register(mux *http.ServeMux) {
	if a.writeMu == nil {
		a.writeMu = new(sync.Mutex)
	}
	mux.HandleFunc("/api/export/settings", a.exportSettings)
	mux.HandleFunc("/api/import/settings", a.importSettings)
}

// checkAccount checks the account password the request carries, answering
// the request itself when it is wrong. It reports whether to go on.
func (a *transferAPI) checkAccount(w http.ResponseWriter, r *http.Request, password string) bool {
	ip := clientIP(r)
	if err := a.am.VerifyPassword(sessionFrom(r).Token, password, ip); err != nil {
		authError(w, r, a.am, ip, err)
		return false
	}
	return true
}

func (a *transferAPI) exportSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Password        string `json:"password"`
		AccountPassword string `json:"accountPassword"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if utf8.RuneCountInString(body.Password) < minFilePassword {
		jsonError(w, http.StatusBadRequest, "the file password must be at least 8 characters")
		return
	}
	if !a.checkAccount(w, r, body.AccountPassword) {
		return
	}
	a.writeMu.Lock()
	st, rules := a.st.Get(), a.alerts.GetConfigs()
	var (
		targets []sshtarget.Exported
		err     error
	)
	if a.targets != nil {
		targets, err = a.targets.Export()
	}
	a.writeMu.Unlock()
	if err != nil {
		logx.Errorf("Settings export: %v", err)
		jsonError(w, http.StatusInternalServerError, "could not read the SSH targets")
		return
	}
	cur, err := json.Marshal(st)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	content, err := json.Marshal(settingsContent{Settings: cur, Alerts: rules, SSHTargets: targets})
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC()
	plain, err := json.Marshal(transferFile{Kind: transferKindSettings, FormatVersion: transferFormatVersion,
		ExportedAt: now, ExportedBy: "net-finder " + a.version, Content: content})
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sealed, err := crypto.EncryptWithPassword(string(plain), body.Password)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	logx.Infof("Settings exported by %q from %s", sessionFrom(r).Username, clientIP(r))
	writeJSON(w, map[string]any{"kind": transferKindSettings, "file": sealed, "exportedAt": now, "alerts": len(rules), "sshTargets": len(targets)})
}

func (a *transferAPI) importSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Password        string `json:"password"`
		File            string `json:"file"`
		AccountPassword string `json:"accountPassword"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		jsonError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if !a.checkAccount(w, r, body.AccountPassword) {
		return
	}
	plain, err := crypto.DecryptWithPassword(strings.TrimSpace(body.File), body.Password)
	switch {
	case errors.Is(err, crypto.ErrWrongPassword):
		jsonError(w, http.StatusBadRequest, "the file does not open with this password")
		return
	case errors.Is(err, crypto.ErrNotPasswordEncrypted):
		jsonError(w, http.StatusBadRequest, "this is not a Net Finder settings file")
		return
	case err != nil:
		jsonError(w, http.StatusBadRequest, err.Error())
		return
	}
	var f transferFile
	if err := json.Unmarshal([]byte(plain), &f); err != nil {
		jsonError(w, http.StatusBadRequest, "the file is damaged")
		return
	}
	if f.Kind != transferKindSettings {
		jsonError(w, http.StatusBadRequest, "the file holds "+f.Kind+", not settings")
		return
	}
	if f.FormatVersion > transferFormatVersion {
		jsonError(w, http.StatusBadRequest, "the file was written by a later version of Net Finder ("+f.ExportedBy+")")
		return
	}
	var c settingsContent
	if err := json.Unmarshal(f.Content, &c); err != nil {
		jsonError(w, http.StatusBadRequest, "the file is damaged")
		return
	}

	for i, rule := range c.Alerts {
		if err := alert.CheckRule(rule); err != nil {
			jsonError(w, http.StatusBadRequest, fmt.Sprintf("alert rule %d in the file: %v", i+1, err))
			return
		}
	}
	importTargets := c.SSHTargets != nil && a.targets != nil
	var checked *sshtarget.Checked
	if importTargets {
		if checked, err = a.targets.CheckImport(c.SSHTargets); err != nil {
			jsonError(w, http.StatusBadRequest, "in the file: "+err.Error())
			return
		}
	}
	patch, skipped, err := a.patchFrom(c.Settings)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "the settings in the file are damaged")
		return
	}

	stored, changes, ok := a.store(w, patch, c.Alerts, checked)
	if !ok {
		return
	}
	if importTargets && a.reloadTargets != nil {
		a.reloadTargets()
	}
	logx.Infof("Settings imported by %q from %s: %d settings changed, %d alert rules, SSH targets %s", sessionFrom(r).Username, clientIP(r), len(changes), len(c.Alerts), importedCount(importTargets, len(c.SSHTargets)))
	restart := len(settings.PendingRestart(a.running, stored, a.locked)) > 0
	out := map[string]any{"status": "ok", "changes": changes, "skipped": skipped,
		"alerts": len(c.Alerts), "restartRequired": restart, "exportedAt": f.ExportedAt, "exportedBy": f.ExportedBy}
	if importTargets {
		out["sshTargets"] = len(c.SSHTargets)
	}
	writeJSON(w, out)
}

// store stores the settings, alert rules and SSH targets (none when targets
// is nil) of an import and puts the settings in effect, or on an error
// answers the request, puts back what it changed and reports false.
func (a *transferAPI) store(w http.ResponseWriter, patch settings.Patch, rules []models.AlertConfig, targets *sshtarget.Checked) (settings.Settings, []settings.Change, bool) {
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	before := a.st.Get()
	beforeAlerts := a.alerts.GetConfigs()
	stored, changes, err := a.st.Update(patch, a.locked, a.ifaceExists)
	if err != nil {
		var fe *settings.FieldError
		if errors.As(err, &fe) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": fe.Error(), "field": fe.Field})
			return settings.Settings{}, nil, false
		}
		jsonError(w, http.StatusInternalServerError, err.Error())
		return settings.Settings{}, nil, false
	}
	// Put the settings back, so a failed import changes nothing.
	putBack := func(err error) {
		if back, _, perr := a.patchFrom(mustJSON(before)); perr == nil {
			if _, _, uerr := a.st.Update(back, a.locked, func(string) bool { return true }); uerr != nil {
				logx.Errorf("Settings import: %v, and the settings could not be put back: %v", err, uerr)
			}
		}
		logx.Errorf("Settings import: %v", err)
	}
	if err := a.alerts.ReplaceConfigs(rules); err != nil {
		putBack(err)
		jsonError(w, http.StatusInternalServerError, "could not store the alert rules; nothing was imported")
		return settings.Settings{}, nil, false
	}
	if targets != nil {
		if err := a.targets.ImportChecked(targets); err != nil {
			if aerr := a.alerts.ReplaceConfigs(beforeAlerts); aerr != nil {
				logx.Errorf("Settings import: the alert rules could not be put back: %v", aerr)
			}
			putBack(err)
			jsonError(w, http.StatusInternalServerError, "could not store the SSH targets; nothing was imported")
			return settings.Settings{}, nil, false
		}
	}
	for _, ch := range changes {
		if ch.Name == "log.level" && a.setLevel != nil {
			if lv, err := logx.ParseLevel(stored.Log.Level); err == nil {
				a.setLevel(lv)
			}
		}
	}
	applyScanExclude(changes, stored)
	return stored, changes, true
}

// importedCount says how many SSH targets an import stored, or that the file
// had none to import.
func importedCount(imported bool, n int) string {
	if !imported {
		return "not in the file"
	}
	return fmt.Sprint(n)
}

// minFilePassword is the shortest password a settings file is sealed with:
// the file holds the SMTP passwords, and scrypt makes a guess cost about a
// twentieth of a second, which a short password does not survive.
const minFilePassword = 8

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// patchFrom turns the settings of a file into a patch that names every
// setting in it, leaving out the ones this installation cannot take from a
// file: those set on the command line, and a network interface this machine
// does not have. Those are returned as skipped.
func (a *transferAPI) patchFrom(raw json.RawMessage) (settings.Patch, []string, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return settings.Patch{}, nil, err
	}
	var skipped []string
	for _, name := range a.locked {
		if deletePath(m, name) {
			skipped = append(skipped, name)
		}
	}
	if iface, ok := m["interface"].(string); ok && iface != "" && a.ifaceExists != nil && !a.ifaceExists(iface) {
		delete(m, "interface")
		skipped = append(skipped, "interface")
	}
	b, err := json.Marshal(m)
	if err != nil {
		return settings.Patch{}, nil, err
	}
	var p settings.Patch
	if err := json.Unmarshal(b, &p); err != nil {
		return settings.Patch{}, nil, err
	}
	return p, skipped, nil
}

// deletePath removes the setting named like "log.file.path" from m and
// reports whether it was there.
func deletePath(m map[string]any, name string) bool {
	parts := strings.Split(name, ".")
	for _, p := range parts[:len(parts)-1] {
		next, ok := m[p].(map[string]any)
		if !ok {
			return false
		}
		m = next
	}
	last := parts[len(parts)-1]
	if _, ok := m[last]; !ok {
		return false
	}
	delete(m, last)
	return true
}
