package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"net-finder/internal/auth"
	"net-finder/internal/logx"
	"net-finder/internal/netutil"
	"net-finder/internal/settings"
)

// execProcess replaces the process image; tests swap it out.
var execProcess = syscall.Exec

// settingsAPI serves /api/settings and /api/restart.
type settingsAPI struct {
	store       *settings.Store
	am          *auth.Manager
	running     settings.Settings
	locked      []string
	ifaceExists func(string) bool
	setLevel    func(logx.Level)
	// writeMu makes a save one step from reading the stored settings to
	// putting the saved ones in effect. The settings import and the alert
	// rule API hold it too.
	writeMu *sync.Mutex

	restartDelay time.Duration
	cleanup      func()
	executable   func() (string, error)
	exec         func(argv0 string, argv []string, envv []string) error
	restarting   atomic.Bool
}

func newSettingsAPI(st *settings.Store, am *auth.Manager, running settings.Settings, locked []string) *settingsAPI {
	if locked == nil {
		locked = []string{}
	}
	return &settingsAPI{
		store:        st,
		am:           am,
		running:      running,
		locked:       locked,
		ifaceExists:  settings.InterfaceExists,
		setLevel:     logx.SetLevel,
		writeMu:      new(sync.Mutex),
		restartDelay: time.Second,
		cleanup:      netutil.RemoveScanNotrack,
		executable:   os.Executable,
		exec:         execProcess,
	}
}

func (a *settingsAPI) register(mux *http.ServeMux) {
	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			stored := a.store.Get()
			running := a.running
			running.Log.Level = logx.GetLevel().String()
			writeJSON(w, map[string]any{
				"settings":       stored,
				"running":        running,
				"locked":         a.locked,
				"pendingRestart": settings.PendingRestart(a.running, stored, a.locked),
				"ranges":         settings.Ranges,
			})
		case http.MethodPut:
			var body struct {
				settings.Patch
				CurrentPassword string `json:"currentPassword"`
			}
			dec := json.NewDecoder(r.Body)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&body); err != nil {
				jsonError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
				return
			}
			p := body.Patch
			a.writeMu.Lock()
			if needsReauth(p, a.store.Get()) {
				// The password check is slow, so it runs without the lock.
				// Once it passes the save may go on whatever is stored then.
				a.writeMu.Unlock()
				if !reauth(w, r, a.am, body.CurrentPassword) {
					return
				}
				a.writeMu.Lock()
			}
			stored, changes, err := a.saveLocked(p)
			a.writeMu.Unlock()
			var fe *settings.FieldError
			switch {
			case errors.As(err, &fe):
				body := map[string]string{"error": fe.Error(), "field": fe.Field}
				if fe.Locked {
					body["code"] = "locked"
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(body)
				return
			case err != nil:
				logx.Errorf("Saving settings: %v", err)
				jsonError(w, http.StatusInternalServerError, "could not save the settings")
				return
			}
			if len(changes) > 0 {
				logx.Infof("Settings changed from %s: %v", clientIP(r), changes)
			}
			writeJSON(w, map[string]any{
				"settings":        stored,
				"changes":         changes,
				"restartRequired": len(settings.PendingRestart(a.running, stored, a.locked)) > 0,
			})
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/api/restart", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			// The process replaces itself, so this works the same under
			// systemd, docker or a plain shell.
			writeJSON(w, map[string]bool{"inPlace": true})
		case http.MethodPost:
			if !a.restarting.CompareAndSwap(false, true) {
				writeJSON(w, map[string]string{"status": "restarting"})
				return
			}
			logx.Infof("Restart requested from %s", clientIP(r))
			writeJSON(w, map[string]string{"status": "restarting"})
			http.NewResponseController(w).Flush()
			go a.restart()
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// needsReauth reports whether p takes the account password again against
// the stored settings cur: turning HTTPS off and letting updates install on
// their own both do.
func needsReauth(p settings.Patch, cur settings.Settings) bool {
	httpsOff := p.HTTPS != nil && p.HTTPS.Enabled != nil && !*p.HTTPS.Enabled && cur.HTTPS.Enabled
	autoOn := p.Update != nil && p.Update.AutoInstall != nil && *p.Update.AutoInstall && !cur.Update.AutoInstall
	return httpsOff || autoOn
}

// saveLocked stores p and puts the log level and the scan exclusion list
// it changes in effect. The caller holds writeMu.
func (a *settingsAPI) saveLocked(p settings.Patch) (settings.Settings, []settings.Change, error) {
	stored, changes, err := a.store.Update(p, a.locked, a.ifaceExists)
	if err != nil {
		return stored, changes, err
	}
	for _, c := range changes {
		if c.Name == "log.level" {
			if lv, err := logx.ParseLevel(stored.Log.Level); err == nil {
				a.setLevel(lv)
			}
		}
	}
	applyScanExclude(changes, stored)
	return stored, changes, nil
}

// restart waits for the answer to reach the browser, takes the conntrack
// exemption down as an exit would, and execs the same binary with the same
// arguments and environment. The new process reads settings.json again.
func (a *settingsAPI) restart() {
	time.Sleep(a.restartDelay)
	exe, err := a.executable()
	if err != nil {
		logx.Errorf("Restart failed: cannot find the executable: %v", err)
		a.restarting.Store(false)
		return
	}
	a.cleanup()
	if err := a.exec(exe, os.Args, os.Environ()); err != nil {
		logx.Errorf("Restart failed: exec %s: %v (the SYN scan is no longer exempt from conntrack until net-finder is restarted)", exe, err)
		a.restarting.Store(false)
	}
}

// applyScanExclude puts a changed scan exclusion list in effect at once. The
// stored list has been validated, so it parses.
func applyScanExclude(changes []settings.Change, stored settings.Settings) {
	for _, c := range changes {
		if c.Name != "scanExclude" {
			continue
		}
		rules, err := settings.ScanExcludeRules(stored)
		if err != nil {
			logx.Errorf("Scan exclusion list not put in effect: %v", err)
			return
		}
		netutil.SetExcludeRules(rules)
		logx.Infof("Scan exclusion list now holds %d rule(s)", rules.Len())
		return
	}
}
