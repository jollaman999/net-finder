package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"net-finder/internal/alert"
	"net-finder/internal/auth"
	"net-finder/internal/crypto"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/settings"
)

// The settings export and import carry the settings and the email alert
// rules from one installation to another as a file sealed with a password
// the caller picks, in tunnel-manager's format (crypto.EncryptWithPassword).
// The users and the HTTPS certificate are not in it.
//
// Both are POSTs: the password is in the body, and a password in a URL ends
// up in access logs and browser history. Both ask for the account password
// again, since the file holds in the clear the SMTP passwords the database
// keeps sealed.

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
// their SMTP passwords in the clear; the file as a whole is sealed.
type settingsContent struct {
	Settings json.RawMessage      `json:"settings"`
	Alerts   []models.AlertConfig `json:"alerts"`
}

type transferAPI struct {
	am      *auth.Manager
	st      *settings.Store
	alerts  *alert.AlertManager
	locked  []string
	version string
	// ifaceExists says whether a network interface named in a file is on
	// this machine; tests replace it.
	ifaceExists func(string) bool
}

func (a *transferAPI) register(mux *http.ServeMux) {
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
	if body.Password == "" {
		jsonError(w, http.StatusBadRequest, "a password for the file is required")
		return
	}
	if !a.checkAccount(w, r, body.AccountPassword) {
		return
	}
	cur, err := json.Marshal(a.st.Get())
	if err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	content, err := json.Marshal(settingsContent{Settings: cur, Alerts: a.alerts.GetConfigs()})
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
	writeJSON(w, map[string]any{"kind": transferKindSettings, "file": sealed, "exportedAt": now, "alerts": len(a.alerts.GetConfigs())})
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

	patch, skipped, err := a.patchFrom(c.Settings)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "the settings in the file are damaged")
		return
	}
	_, changes, err := a.st.Update(patch, a.locked, a.ifaceExists)
	if err != nil {
		var fe *settings.FieldError
		if errors.As(err, &fe) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": fe.Error(), "field": fe.Field})
			return
		}
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := a.alerts.ReplaceConfigs(c.Alerts); err != nil {
		jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	logx.Infof("Settings imported by %q from %s: %d settings changed, %d alert rules", sessionFrom(r).Username, clientIP(r), len(changes), len(c.Alerts))
	restart := false
	for _, ch := range changes {
		if ch.Applied == settings.AppliedRestart {
			restart = true
		}
	}
	writeJSON(w, map[string]any{"status": "ok", "changes": changes, "skipped": skipped,
		"alerts": len(c.Alerts), "restartRequired": restart, "exportedAt": f.ExportedAt, "exportedBy": f.ExportedBy})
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
