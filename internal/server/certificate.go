package server

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"net-finder/internal/auth"
	"net-finder/internal/logx"
	"net-finder/internal/settings"
	"net-finder/internal/tlscert"
)

// certAPI serves /api/certificate and /api/certificate/renew.
type certAPI struct {
	certs    *tlscert.Store
	am       *auth.Manager
	settings *settings.Store
	running  bool // HTTPS is being served now
	now      func() time.Time
	mu       sync.Mutex
}

// certView is the certificate in use as the API hands it out. The private
// key is never part of it.
type certView struct {
	FingerprintSHA256 string    `json:"fingerprintSha256"`
	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer"`
	SelfSigned        bool      `json:"selfSigned"`
	Hosts             []string  `json:"hosts"`
	NotBefore         time.Time `json:"notBefore"`
	NotAfter          time.Time `json:"notAfter"`
	DaysRemaining     int       `json:"daysRemaining"`
	CertPEM           string    `json:"certPem"`
}

func viewCert(c *tls.Certificate, now time.Time) *certView {
	if c == nil || c.Leaf == nil {
		return nil
	}
	l := c.Leaf
	return &certView{
		FingerprintSHA256: tlscert.Fingerprint(l),
		Subject:           l.Subject.String(),
		Issuer:            l.Issuer.String(),
		SelfSigned:        tlscert.SelfSigned(l),
		Hosts:             tlscert.Hosts(l),
		NotBefore:         l.NotBefore,
		NotAfter:          l.NotAfter,
		DaysRemaining:     int(l.NotAfter.Sub(now) / (24 * time.Hour)),
		CertPEM:           tlscert.ChainPEM(c),
	}
}

// reauth checks the current password sent with a change that needs it
// again. When the change must not go ahead it answers the request itself
// and returns false.
func reauth(w http.ResponseWriter, r *http.Request, am *auth.Manager, password string) bool {
	if password == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "the current password is required", "code": "reauth_required"})
		return false
	}
	ip := clientIP(r)
	if err := am.VerifyPassword(sessionFrom(r).Token, password, ip); err != nil {
		if errors.Is(err, auth.ErrBadCredentials) {
			logx.Warnf("Wrong current password from %s for %s %s", ip, r.Method, r.URL.Path)
		}
		authError(w, r, am, ip, err)
		return false
	}
	return true
}

func (a *certAPI) register(mux *http.ServeMux) {
	mux.HandleFunc("/api/certificate", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, struct {
				*certView
				HTTPSEnabled bool `json:"httpsEnabled"`
				HTTPSRunning bool `json:"httpsRunning"`
			}{viewCert(a.certs.Current(), a.now()), a.settings.Get().HTTPS.Enabled, a.running})
		case http.MethodPut:
			var body struct {
				CertPEM         string `json:"certPem"`
				KeyPEM          string `json:"keyPem"`
				KeyPassphrase   string `json:"keyPassphrase"`
				CurrentPassword string `json:"currentPassword"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				jsonError(w, http.StatusBadRequest, "invalid JSON")
				return
			}
			if !reauth(w, r, a.am, body.CurrentPassword) {
				return
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			prev, warning, err := a.certs.Install(body.CertPEM, body.KeyPEM, body.KeyPassphrase, a.now())
			if err != nil {
				a.refused(w, err)
				return
			}
			a.replaced(w, r, "installed", prev, warning)
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/api/certificate/renew", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			CurrentPassword string `json:"currentPassword"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			jsonError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
		if !reauth(w, r, a.am, body.CurrentPassword) {
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		prev, err := a.certs.Renew(a.now())
		if err != nil {
			logx.Errorf("Making a new certificate: %v", err)
			jsonError(w, http.StatusInternalServerError, "could not make a new certificate")
			return
		}
		a.replaced(w, r, "renewed (self-signed)", prev, "")
	})
}

func (a *certAPI) refused(w http.ResponseWriter, err error) {
	var ie *tlscert.InputError
	code := "bad_certificate"
	switch {
	case errors.Is(err, tlscert.ErrKeyPassRequired):
		code = "key_pass_required"
	case errors.Is(err, tlscert.ErrKeyPassWrong):
		code = "key_pass_wrong"
	case !errors.As(err, &ie):
		logx.Errorf("Storing the certificate: %v", err)
		jsonError(w, http.StatusInternalServerError, "could not store the certificate")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "code": code})
}

func (a *certAPI) replaced(w http.ResponseWriter, r *http.Request, how string, prev *tls.Certificate, warning string) {
	now := a.now()
	cur := viewCert(a.certs.Current(), now)
	prevFP := ""
	if prev != nil && prev.Leaf != nil {
		prevFP = tlscert.Fingerprint(prev.Leaf)
	}
	logx.Infof("TLS certificate %s from %s: %s -> %s, valid until %s, for %v",
		how, clientIP(r), prevFP, cur.FingerprintSHA256, cur.NotAfter.Format(time.RFC3339), cur.Hosts)
	if warning != "" {
		logx.Warnf("TLS certificate: %s", warning)
	}
	writeJSON(w, struct {
		Certificate *certView `json:"certificate"`
		Previous    string    `json:"previousFingerprintSha256"`
		Warning     string    `json:"warning,omitempty"`
		Running     bool      `json:"httpsRunning"`
	}{cur, prevFP, warning, a.running})
}
