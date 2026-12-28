package server

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"sync"
	"time"

	"net-finder/internal/alert"
	"net-finder/internal/auth"
	"net-finder/internal/collect"
	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/scanner"
	"net-finder/internal/settings"
	"net-finder/internal/sshtarget"
	"net-finder/internal/tlscert"
)

//go:embed web/index.html
var webFS embed.FS

// Config is what StartWebServer serves.
type Config struct {
	Port    int
	Scanner *scanner.Scanner
	Alerts  *alert.AlertManager
	Auth    *auth.Manager
	Iface   string // interface the scanner runs on
	Version string

	Settings *settings.Store
	Running  settings.Settings // values the process started with
	Locked   []string          // settings fields set on the command line

	// TLS is the HTTPS certificate. It is served when Running.HTTPS is on,
	// and can be replaced from the web UI either way.
	TLS *tlscert.Store

	// Update serves the Update tab of Settings; nil leaves it out.
	Update *UpdateHandler

	// SSHTargets serves the SSH collection tab of Settings and goes into the
	// settings export; nil leaves both out.
	SSHTargets *sshtarget.Store
	// Collector collects from the SSH targets. It is told of every change
	// to them, and gives their status and the connection test; nil leaves
	// those out.
	Collector *collect.Manager
}

// StartWebServer starts the HTTP server with API endpoints
func StartWebServer(cfg Config) error {
	port, sc, alertMgr, am := cfg.Port, cfg.Scanner, cfg.Alerts, cfg.Auth
	currentIface, version := cfg.Iface, cfg.Version
	mux := http.NewServeMux()
	registerAuth(mux, am)
	sets := newSettingsAPI(cfg.Settings, am, cfg.Running, cfg.Locked)
	sets.register(mux)
	writeMu := sets.writeMu
	registerLogs(mux)
	var (
		coll   sshCollector
		reload func()
	)
	if cfg.Collector != nil {
		coll, reload = cfg.Collector, cfg.Collector.Reload
	}
	(&transferAPI{am: am, st: cfg.Settings, alerts: alertMgr, targets: cfg.SSHTargets, reloadTargets: reload, locked: cfg.Locked, running: cfg.Running, version: version,
		ifaceExists: settings.InterfaceExists, setLevel: logx.SetLevel, writeMu: writeMu}).register(mux)
	if cfg.SSHTargets != nil {
		(&sshTargetAPI{st: cfg.SSHTargets, coll: coll, am: am}).register(mux)
	}
	if cfg.Update != nil {
		cfg.Update.register(mux, am)
	}
	if cfg.TLS != nil {
		(&certAPI{certs: cfg.TLS, am: am, settings: cfg.Settings, running: cfg.Running.HTTPS.Enabled, now: time.Now}).register(mux)
	}

	// Serve SPA
	webSub, err := fs.Sub(webFS, "web")
	if err != nil {
		return fmt.Errorf("embed FS error: %v", err)
	}
	mux.Handle("/", noCacheHandler(http.FileServer(http.FS(webSub))))
	mux.HandleFunc("/favicon.ico", favicon)

	// API endpoints
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetStatus())
	})

	mux.HandleFunc("/api/scan/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if sc.IsRunning() {
			writeJSON(w, map[string]string{"error": "scan is already running"})
			return
		}
		sc.Start()
		writeJSON(w, map[string]string{"status": "started"})
	})

	mux.HandleFunc("/api/scan/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sc.Stop()
		writeJSON(w, map[string]string{"status": "stopped"})
	})

	mux.HandleFunc("/api/hosts", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetHosts())
	})

	mux.HandleFunc("/api/conflicts", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetConflicts())
	})

	mux.HandleFunc("/api/dhcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetDHCPServers())
	})

	mux.HandleFunc("/api/hsrp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetHSRP())
	})

	mux.HandleFunc("/api/vrrp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetVRRP())
	})

	mux.HandleFunc("/api/lldp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetLLDP())
	})

	mux.HandleFunc("/api/cdp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetCDP())
	})

	mux.HandleFunc("/api/hostnames", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetHostnames())
	})

	mux.HandleFunc("/api/security/arp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetARPAlerts())
	})

	mux.HandleFunc("/api/security/dns", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetDNSAlerts())
	})

	mux.HandleFunc("/api/security/ndp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetNDPAlerts())
	})

	mux.HandleFunc("/api/dhcpv6", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, sc.GetDHCPv6Servers())
	})

	mux.HandleFunc("/api/mode", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, map[string]string{"mode": string(sc.GetIPMode())})
		case http.MethodPut:
			var body struct {
				Mode string `json:"mode"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "Invalid JSON", http.StatusBadRequest)
				return
			}
			mode := models.ParseIPMode(body.Mode)
			sc.Restart(mode)
			writeJSON(w, map[string]string{"status": "ok", "mode": string(mode)})
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/api/version", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		v := version
		if v == "" {
			v = "dev"
		}
		writeJSON(w, map[string]string{"version": v})
	})

	mux.HandleFunc("/api/interfaces", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, scanner.GetInterfaces(currentIface))
	})

	registerAlertRules(mux, alertMgr, writeMu)

	registerAlertTest(mux, alertMgr)

	// Every API call but login needs a session (requireAuth). Cross-origin
	// protection also turns away state-changing requests a browser sends
	// from another site, the login form included.
	server := newHTTPServer(fmt.Sprintf(":%d", port), webHandler(am, cfg.TLS, mux))

	if !cfg.Running.HTTPS.Enabled {
		return server.ListenAndServe()
	}
	if cfg.TLS == nil || cfg.TLS.Current() == nil {
		return fmt.Errorf("HTTPS is on but no certificate is loaded")
	}
	ln, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return err
	}
	return serveHTTPS(ln, server, port, cfg.TLS)
}

// webHandler puts mux behind what every answer goes through: the session
// check, gzip, the body size limit, cross-origin protection, the security
// headers and the debug log of the request.
func webHandler(am *auth.Manager, certs *tlscert.Store, mux http.Handler) http.Handler {
	h := gzipResponses(requireAuth(am, mux))
	h = http.NewCrossOriginProtection().Handler(limitBody(h))
	return logMiddleware(hsts(certs, securityHeaders(h)))
}

// registerAlertTest serves /api/alerts/test, which sends test mails for a
// rule. A failure is logged as it is; the answer has it as it is for an
// admin and only the failed step (alert.Summary) for anyone else.
func registerAlertTest(mux *http.ServeMux, alertMgr *alert.AlertManager) {
	mux.HandleFunc("/api/alerts/test", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var cfg models.AlertConfig
		if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
			http.Error(w, "Invalid JSON", http.StatusBadRequest)
			return
		}
		// A form opened from a saved rule comes back without the password,
		// which is never sent out; test with the one that is stored.
		cfg, err := alertMgr.FillStoredPass(cfg)
		if err != nil {
			passNeeded(w)
			return
		}
		if err := alertMgr.TestAlert(cfg); err != nil {
			s := sessionFrom(r)
			user := ""
			if s != nil {
				user = s.Username
			}
			logx.Warnf("Alert test by %q failed: %v", user, err)
			msg := alert.Summary(err)
			if s != nil && s.Role == auth.RoleAdmin {
				msg = err.Error()
			}
			writeJSON(w, map[string]interface{}{"status": "error", "message": msg})
			return
		}
		writeJSON(w, map[string]string{"status": "ok"})
	})
}

// registerAlertRules serves /api/alerts, which lists, adds, changes, switches
// on or off and deletes the email alert rules. A change holds writeMu, the settings API's,
// so a failed settings import does not put back the rules over it.
func registerAlertRules(mux *http.ServeMux, alertMgr *alert.AlertManager, writeMu *sync.Mutex) {
	mux.HandleFunc("/api/alerts", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, alertViews(alertMgr.GetConfigs()))
		case http.MethodPost:
			var cfg models.AlertConfig
			if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
				http.Error(w, "Invalid JSON", http.StatusBadRequest)
				return
			}
			if err := alert.CheckRule(cfg); err != nil {
				writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
				return
			}
			writeMu.Lock()
			err := alertMgr.AddConfig(cfg)
			writeMu.Unlock()
			if err != nil {
				logx.Errorf("Saving an alert rule: %v", err)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": "could not save the alert rule"})
				return
			}
			writeJSON(w, map[string]string{"status": "ok"})
		case http.MethodPut:
			var cfg models.AlertConfig
			if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
				http.Error(w, "Invalid JSON", http.StatusBadRequest)
				return
			}
			if cfg.ID == "" {
				http.Error(w, "id required", http.StatusBadRequest)
				return
			}
			if err := alert.CheckRule(cfg); err != nil {
				writeJSON(w, map[string]interface{}{"status": "error", "message": err.Error()})
				return
			}
			writeMu.Lock()
			err := alertMgr.UpdateConfig(cfg)
			writeMu.Unlock()
			switch {
			case err == nil:
				writeJSON(w, map[string]string{"status": "ok"})
			case errors.Is(err, alert.ErrPassNeeded):
				passNeeded(w)
			case errors.Is(err, alert.ErrRuleNotFound):
				http.Error(w, "not found", http.StatusNotFound)
			default:
				logx.Errorf("Saving an alert rule: %v", err)
				http.Error(w, "could not save the alert rule", http.StatusInternalServerError)
			}
		case http.MethodPatch:
			// The on/off switch of a rule, without sending the rest of it.
			var b struct {
				ID      string `json:"id"`
				Enabled *bool  `json:"enabled"`
			}
			if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
				http.Error(w, "Invalid JSON", http.StatusBadRequest)
				return
			}
			if b.ID == "" || b.Enabled == nil {
				http.Error(w, "id and enabled required", http.StatusBadRequest)
				return
			}
			writeMu.Lock()
			err := alertMgr.SetEnabled(b.ID, *b.Enabled)
			writeMu.Unlock()
			switch {
			case err == nil:
				writeJSON(w, map[string]any{"status": "ok", "enabled": *b.Enabled})
			case errors.Is(err, alert.ErrRuleNotFound):
				http.Error(w, "not found", http.StatusNotFound)
			default:
				logx.Errorf("Switching an alert rule on or off: %v", err)
				http.Error(w, "could not save the alert rule", http.StatusInternalServerError)
			}
		case http.MethodDelete:
			id := r.URL.Query().Get("id")
			if id == "" {
				http.Error(w, "id required", http.StatusBadRequest)
				return
			}
			writeMu.Lock()
			err := alertMgr.DeleteConfig(id)
			writeMu.Unlock()
			switch {
			case err == nil:
				writeJSON(w, map[string]string{"status": "ok"})
			case errors.Is(err, alert.ErrRuleNotFound):
				http.Error(w, "not found", http.StatusNotFound)
			default:
				logx.Errorf("Deleting an alert rule: %v", err)
				http.Error(w, "could not delete the alert rule", http.StatusInternalServerError)
			}
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// readTimeout bounds reading a whole request, body included, so a client
// that sends its body a byte at a time cannot hold a connection open. It
// does not bound writing the response. Tests shorten it.
var readTimeout = 30 * time.Second

// newHTTPServer is the web server for addr with its timeouts.
func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       readTimeout,
		IdleTimeout:       120 * time.Second,
	}
}

// passNeeded answers an alert rule that asks to keep the stored SMTP
// password for another server, port or user. The body has the same shape
// as the other alert errors, so the form shows the message.
func passNeeded(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": alert.ErrPassNeeded.Error()})
}

// alertView is an alert rule as the API hands it out: the SMTP password is
// left out and only whether one is stored is told. Enabled is always there.
type alertView struct {
	models.AlertConfig
	SmtpPassSet bool `json:"smtpPassSet,omitempty"`
}

func alertViews(cfgs []models.AlertConfig) []alertView {
	out := make([]alertView, len(cfgs))
	for i, c := range cfgs {
		out[i].SmtpPassSet = c.SmtpPass != ""
		c.SmtpPass = ""
		on := c.On()
		c.Enabled = &on
		out[i].AlertConfig = c
	}
	return out
}

// maxBodyBytes caps a request body. The largest legitimate one is an alert
// rule, a few hundred bytes, except a settings import, which carries the
// whole exported file (maxImportBytes).
const (
	maxBodyBytes   = 64 << 10
	maxImportBytes = 2 << 20
)

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(maxBodyBytes)
		if r.URL.Path == "/api/import/settings" {
			limit = maxImportBytes
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(data); err != nil {
		logx.Errorf("JSON encode error: %v", err)
	}
}

func noCacheHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")
		next.ServeHTTP(w, r)
	})
}

func logMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/status" && r.URL.Path != "/api/hosts" && r.URL.Path != "/api/logs" {
			logx.Debugf("%s %q", r.Method, r.URL.Path)
		}
		next.ServeHTTP(w, r)
	})
}
