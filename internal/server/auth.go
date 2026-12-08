package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"

	"net-finder/internal/auth"
	"net-finder/internal/logx"
)

const sessionCookie = "nf_session"

type ctxKey struct{}

// requireAuth lets the page itself and the login endpoints through and
// demands a session for every other /api/ path. A request that changes
// state must also carry the session's CSRF token in X-CSRF-Token. A setup
// session may only finish the setup.
func requireAuth(am *auth.Manager, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if !strings.HasPrefix(p, "/api/") || p == "/api/login" || p == "/api/session" {
			next.ServeHTTP(w, r)
			return
		}
		var s *auth.Session
		if c, err := r.Cookie(sessionCookie); err == nil {
			s = am.Session(c.Value)
		}
		if s == nil {
			jsonError(w, http.StatusUnauthorized, "login required")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead &&
			!constantEqual(r.Header.Get("X-CSRF-Token"), s.CSRF) {
			jsonError(w, http.StatusForbidden, "missing or wrong CSRF token")
			return
		}
		if s.Setup && p != "/api/setup" && p != "/api/logout" {
			jsonError(w, http.StatusForbidden, "account setup required")
			return
		}
		if !s.Setup && !permitted(s.Role, r.Method, p) {
			jsonError(w, http.StatusForbidden, "forbidden")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, s)))
	})
}

// readPaths are the results every role may read.
var readPaths = map[string]bool{
	"/api/status": true, "/api/hosts": true, "/api/conflicts": true, "/api/dhcp": true,
	"/api/dhcpv6": true, "/api/hsrp": true, "/api/vrrp": true, "/api/lldp": true,
	"/api/cdp": true, "/api/hostnames": true, "/api/security/arp": true,
	"/api/security/dns": true, "/api/security/ndp": true, "/api/mode": true,
	"/api/version": true,
}

// permitted says whether role may make a method request to path. An admin
// may do everything. An operator may also start and stop scans, switch the
// IP mode and manage the alert rules. Everyone may read the results and
// change their own account. Settings, logs, the certificate, restarting and
// the users are the admin's.
func permitted(role, method, path string) bool {
	if role == auth.RoleAdmin {
		return true
	}
	switch path {
	case "/api/logout", "/api/account":
		return true
	case "/api/scan/start", "/api/scan/stop", "/api/alerts", "/api/alerts/test":
		return role == auth.RoleOperator
	case "/api/mode":
		return method == http.MethodGet || method == http.MethodHead || role == auth.RoleOperator
	}
	return readPaths[path] && (method == http.MethodGet || method == http.MethodHead)
}

func constantEqual(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func sessionFrom(r *http.Request) *auth.Session {
	s, _ := r.Context().Value(ctxKey{}).(*auth.Session)
	return s
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// sessionView is what the page learns about its session.
type sessionView struct {
	LoggedIn     bool   `json:"loggedIn"`
	Username     string `json:"username,omitempty"`
	Role         string `json:"role,omitempty"`
	Setup        bool   `json:"setup,omitempty"`
	CSRF         string `json:"csrf,omitempty"`
	SetupPending bool   `json:"setupPending,omitempty"`
	// Page fingerprints the web UI this server serves. A page loaded from
	// another build (opened before an update or a restart) sees it change
	// and loads itself again.
	Page string `json:"page"`
}

// pageFingerprint is the start of the SHA-256 of the embedded page: it tells
// one build's page from another's and says nothing else about the server.
var pageFingerprint = func() string {
	b, err := webFS.ReadFile("web/index.html")
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}()

func viewOf(s *auth.Session) sessionView {
	return sessionView{LoggedIn: true, Username: s.Username, Role: s.Role, Setup: s.Setup, CSRF: s.CSRF, Page: pageFingerprint}
}

// authError answers a failed login or account change. A wrong password is
// 401 on login but 403 on an account change: the session is fine there, and
// the page takes a 401 to mean it has to log in again. Either way the body's
// code is "bad_credentials".
func authError(w http.ResponseWriter, r *http.Request, am *auth.Manager, ip string, err error) {
	switch {
	case errors.Is(err, auth.ErrRateLimited):
		secs := int(math.Ceil(am.RetryAfter(ip).Seconds()))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		w.WriteHeader(http.StatusTooManyRequests)
		json.NewEncoder(w).Encode(map[string]any{"error": err.Error(), "retryAfter": secs})
	case errors.Is(err, auth.ErrBadCredentials):
		code := http.StatusUnauthorized
		if sessionFrom(r) != nil {
			code = http.StatusForbidden
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "code": "bad_credentials"})
	case errors.Is(err, auth.ErrBadInput):
		jsonError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, auth.ErrNotSetup), errors.Is(err, auth.ErrForbidden):
		jsonError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, auth.ErrNoUser):
		jsonError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, auth.ErrUserExists), errors.Is(err, auth.ErrLastAdmin):
		jsonError(w, http.StatusConflict, err.Error())
	default:
		logx.Errorf("account error: %v", err)
		jsonError(w, http.StatusInternalServerError, "could not save the account")
	}
}

func registerAuth(mux *http.ServeMux, am *auth.Manager) {
	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if c, err := r.Cookie(sessionCookie); err == nil {
			if s := am.Session(c.Value); s != nil {
				writeJSON(w, viewOf(s))
				return
			}
		}
		writeJSON(w, sessionView{SetupPending: am.SetupPending(), Page: pageFingerprint})
	})

	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			jsonError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		ip := clientIP(r)
		s, err := am.Login(body.Username, body.Password, ip)
		if err != nil {
			logx.Warnf("Login failed from %s: %v", ip, err)
			authError(w, r, am, ip, err)
			return
		}
		logx.Infof("Login of %q from %s (setup=%v)", s.Username, ip, s.Setup)
		setSessionCookie(w, r, s.Token, 0)
		writeJSON(w, viewOf(s))
	})

	mux.HandleFunc("/api/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		am.Logout(sessionFrom(r).Token)
		setSessionCookie(w, r, "", -1)
		writeJSON(w, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/api/setup", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			jsonError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		s, err := am.Setup(sessionFrom(r).Token, body.Username, body.Password)
		if err != nil {
			authError(w, r, am, clientIP(r), err)
			return
		}
		logx.Infof("Account %q set up from %s", s.Username, clientIP(r))
		setSessionCookie(w, r, s.Token, 0)
		writeJSON(w, viewOf(s))
	})

	mux.HandleFunc("/api/account", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			Current  string `json:"current"`
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			jsonError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		ip := clientIP(r)
		s, err := am.ChangeAccount(sessionFrom(r).Token, body.Current, body.Username, body.Password, ip)
		if err != nil {
			authError(w, r, am, ip, err)
			return
		}
		logx.Infof("Account changed to %q from %s", s.Username, ip)
		setSessionCookie(w, r, s.Token, 0)
		writeJSON(w, viewOf(s))
	})

	// /api/users is the admin's (see permitted). Every change needs the
	// admin's current password and is logged with who made it.
	mux.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			self := sessionFrom(r).Username
			type userView struct {
				auth.User
				Self bool `json:"self"`
			}
			var out []userView
			for _, u := range am.Users() {
				out = append(out, userView{User: u, Self: u.Username == self})
			}
			writeJSON(w, out)
			return
		}
		var body struct {
			Current  string `json:"current"`
			Username string `json:"username"`
			Password string `json:"password"`
			Role     string `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			jsonError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		s, ip := sessionFrom(r), clientIP(r)
		switch r.Method {
		case http.MethodPost:
			u, err := am.AddUser(s.Token, body.Current, body.Username, body.Password, body.Role, ip)
			if err != nil {
				authError(w, r, am, ip, err)
				return
			}
			logx.Infof("User %q (%s) added by %q from %s", u.Username, u.Role, s.Username, ip)
			writeJSON(w, u)
		case http.MethodPut:
			u, err := am.UpdateUser(s.Token, body.Current, body.Username, body.Role, body.Password, ip)
			if err != nil {
				authError(w, r, am, ip, err)
				return
			}
			what := "role " + u.Role
			if body.Password != "" {
				what += ", new password"
			}
			logx.Infof("User %q changed (%s) by %q from %s", u.Username, what, s.Username, ip)
			writeJSON(w, u)
		case http.MethodDelete:
			if err := am.DeleteUser(s.Token, body.Current, body.Username, ip); err != nil {
				authError(w, r, am, ip, err)
				return
			}
			logx.Infof("User %q deleted by %q from %s", body.Username, s.Username, ip)
			writeJSON(w, map[string]string{"status": "ok"})
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})
}
