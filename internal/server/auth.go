package server

import (
	"context"
	"crypto/subtle"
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
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, s)))
	})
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
	Setup        bool   `json:"setup,omitempty"`
	CSRF         string `json:"csrf,omitempty"`
	SetupPending bool   `json:"setupPending,omitempty"`
}

func viewOf(s *auth.Session) sessionView {
	return sessionView{LoggedIn: true, Username: s.Username, Setup: s.Setup, CSRF: s.CSRF}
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
	case errors.Is(err, auth.ErrNotSetup):
		jsonError(w, http.StatusForbidden, err.Error())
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
		writeJSON(w, sessionView{SetupPending: am.SetupPending()})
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
		logx.Infof("Login from %s (setup=%v)", ip, s.Setup)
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
}
