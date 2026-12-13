package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"net-finder/internal/tlscert"
)

func jsonBody(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestCertificateGetHidesKey(t *testing.T) {
	s := newHTTPSServer(t)
	req, _ := http.NewRequest("GET", s.base+"/api/certificate", nil)
	resp, err := s.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || strings.Contains(string(raw), "PRIVATE") {
		t.Fatalf("GET: %d, private key in the answer: %v", resp.StatusCode, strings.Contains(string(raw), "PRIVATE"))
	}
	var out map[string]any
	json.Unmarshal(raw, &out)
	leaf := s.certs.Current().Leaf
	if out["fingerprintSha256"] != tlscert.Fingerprint(leaf) || out["selfSigned"] != true ||
		out["httpsEnabled"] != true || out["httpsRunning"] != true ||
		out["daysRemaining"] != float64(824) || !strings.Contains(out["certPem"].(string), "CERTIFICATE") {
		t.Fatalf("GET body %v", out)
	}
	hosts, _ := out["hosts"].([]any)
	if len(hosts) < 3 || hosts[0] != "localhost" {
		t.Fatalf("hosts %v", hosts)
	}
	for k := range out {
		if strings.Contains(strings.ToLower(k), "key") {
			t.Errorf("field %q in the answer", k)
		}
	}
}

func TestCertificateChangesNeedThePassword(t *testing.T) {
	s := newHTTPSServer(t)
	old := tlscert.Fingerprint(s.certs.Current().Leaf)

	code, out := s.do("POST", "/api/certificate/renew", `{}`, true)
	if code != 400 || out["code"] != "reauth_required" {
		t.Fatalf("renew without the password: %d %v", code, out)
	}
	code, out = s.do("POST", "/api/certificate/renew", `{"currentPassword":"wrong"}`, true)
	if code != 403 || out["code"] != "bad_credentials" {
		t.Fatalf("renew with a wrong password: %d %v", code, out)
	}
	if tlscert.Fingerprint(s.certs.Current().Leaf) != old {
		t.Fatal("certificate changed without the password")
	}
	code, out = s.do("POST", "/api/certificate/renew", jsonBody(map[string]string{"currentPassword": adminPass}), true)
	cert, _ := out["certificate"].(map[string]any)
	if code != 200 || out["previousFingerprintSha256"] != old || cert["fingerprintSha256"] == old ||
		cert["fingerprintSha256"] != tlscert.Fingerprint(s.certs.Current().Leaf) || out["httpsRunning"] != true {
		t.Fatalf("renew: %d %v", code, out)
	}
	// The page goes on working on the connection it already has.
	if code, _ := s.do("GET", "/api/certificate", "", false); code != 200 {
		t.Fatalf("GET after renew: %d", code)
	}

	certPEM, keyPEM := caIssued(t)
	code, out = s.do("PUT", "/api/certificate", jsonBody(map[string]string{"certPem": certPEM, "keyPem": keyPEM, "currentPassword": "wrong"}), true)
	if code != 403 || out["code"] != "bad_credentials" {
		t.Fatalf("install with a wrong password: %d %v", code, out)
	}
	code, out = s.do("PUT", "/api/certificate", jsonBody(map[string]string{"certPem": keyPEM, "keyPem": certPEM, "currentPassword": adminPass}), true)
	if code != 400 || out["code"] != "bad_certificate" || !strings.Contains(out["error"].(string), "swapped") {
		t.Fatalf("install swapped: %d %v", code, out)
	}
}

func TestCertificateInstallEncryptedKey(t *testing.T) {
	s := newHTTPSServer(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	sec1, _ := x509.MarshalECPrivateKey(key)
	//lint:ignore SA1019 writes the old Proc-Type: 4,ENCRYPTED key the server accepts
	blk, err := x509.EncryptPEMBlock(rand.Reader, "EC PRIVATE KEY", sec1, []byte("key secret"), x509.PEMCipherAES256)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(blk))
	put := func(pass string) (int, map[string]any) {
		return s.do("PUT", "/api/certificate", jsonBody(map[string]string{
			"certPem": certPEM, "keyPem": keyPEM, "keyPassphrase": pass, "currentPassword": adminPass}), true)
	}
	if code, out := put(""); code != 400 || out["code"] != "key_pass_required" {
		t.Fatalf("no key passphrase: %d %v", code, out)
	}
	if code, out := put("not it"); code != 400 || out["code"] != "key_pass_wrong" {
		t.Fatalf("wrong key passphrase: %d %v", code, out)
	}
	old := tlscert.Fingerprint(s.certs.Current().Leaf)
	code, out := put("key secret")
	if code != 200 || out["previousFingerprintSha256"] != old {
		t.Fatalf("install: %d %v", code, out)
	}
	if got := servedFingerprint(t, s.port); got != tlscert.Fingerprint(s.certs.Current().Leaf) || got == old {
		t.Fatalf("a new connection is served %s", got)
	}
}

func TestSettingsTurnHTTPSOffNeedsThePassword(t *testing.T) {
	s := newHTTPSServer(t)
	code, out := s.do("PUT", "/api/settings", `{"https":{"enabled":false}}`, true)
	if code != 400 || out["code"] != "reauth_required" {
		t.Fatalf("without the password: %d %v", code, out)
	}
	code, out = s.do("PUT", "/api/settings", `{"https":{"enabled":false},"currentPassword":"wrong"}`, true)
	if code != 403 || out["code"] != "bad_credentials" {
		t.Fatalf("with a wrong password: %d %v", code, out)
	}
	if !s.st.Get().HTTPS.Enabled {
		t.Fatal("HTTPS turned off without the password")
	}
	// Other settings need no password.
	if code, out := s.do("PUT", "/api/settings", `{"synRate":5000}`, true); code != 200 {
		t.Fatalf("other setting: %d %v", code, out)
	}
	code, out = s.do("PUT", "/api/settings", jsonBody(map[string]any{"https": map[string]bool{"enabled": false}, "currentPassword": adminPass}), true)
	if code != 200 || out["restartRequired"] != true || s.st.Get().HTTPS.Enabled {
		t.Fatalf("with the password: %d %v", code, out)
	}
	if code, out := s.do("PUT", "/api/settings", `{"https":{"enabled":true}}`, true); code != 200 || !s.st.Get().HTTPS.Enabled {
		t.Fatalf("turning it back on: %d %v", code, out)
	}
}
