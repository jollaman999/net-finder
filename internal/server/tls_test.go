package server

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"net-finder/internal/auth"
	"net-finder/internal/settings"
	"net-finder/internal/tlscert"
)

const adminPass = "correct horse"

type httpsServer struct {
	*authClient
	port  int
	certs *tlscert.Store
	st    *settings.Store
}

// newHTTPSServer serves the login, settings and certificate APIs over the
// split HTTPS port the way StartWebServer does, and returns a client logged
// in over TLS.
func newHTTPSServer(t *testing.T) *httpsServer {
	t.Helper()
	dir := t.TempDir()
	am, _, err := auth.New(testDB(t, dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := settings.Load(testDB(t, dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	certs := tlscert.New(testDB(t, dir), dir)
	if _, err := certs.LoadOrCreate(time.Now()); err != nil {
		t.Fatal(err)
	}
	running := st.Get()
	mux := http.NewServeMux()
	registerAuth(mux, am)
	newSettingsAPI(st, am, running, nil).register(mux)
	(&certAPI{certs: certs, am: am, settings: st, running: true, now: time.Now}).register(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "page") })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: webHandler(am, certs, mux)}
	go serveHTTPS(ln, srv, port, certs)
	t.Cleanup(func() { srv.Close() })

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	a := &authClient{t: t, base: fmt.Sprintf("https://127.0.0.1:%d", port), c: c}
	b, _ := os.ReadFile(filepath.Join(dir, "initial-password"))
	if code, _ := a.do("POST", "/api/login", `{"password":"`+strings.TrimSpace(string(b))+`"}`, false); code != 200 {
		t.Fatalf("initial login: %d", code)
	}
	if code, _ := a.do("POST", "/api/setup", jsonBody(map[string]string{"username": "admin", "password": adminPass}), true); code != 200 {
		t.Fatalf("setup: %d", code)
	}
	return &httpsServer{authClient: a, port: port, certs: certs, st: st}
}

// plainRequest sends raw HTTP/1.1 to the port and returns the response
// without following a redirect.
func plainRequest(t *testing.T, port int, method, path, host, body string) *http.Response {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", method, path, host, len(body), body)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func servedFingerprint(t *testing.T, port int) string {
	t.Helper()
	c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if v := c.ConnectionState().Version; v < tls.VersionTLS12 {
		t.Errorf("TLS version %x", v)
	}
	return tlscert.Fingerprint(c.ConnectionState().PeerCertificates[0])
}

func TestHTTPSPortRedirectsPlainHTTP(t *testing.T) {
	s := newHTTPSServer(t)

	resp := plainRequest(t, s.port, "POST", "/api/login?x=1", "localhost:7777", `{"password":"sent in the clear"}`)
	want := fmt.Sprintf("https://localhost:%d/api/login?x=1", s.port)
	if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != want {
		t.Fatalf("plain POST: %d Location %q, want 307 %q", resp.StatusCode, resp.Header.Get("Location"), want)
	}
	resp = plainRequest(t, s.port, "GET", "/", "[::1]", "")
	if want := fmt.Sprintf("https://[::1]:%d/", s.port); resp.Header.Get("Location") != want {
		t.Fatalf("IPv6 host: Location %q, want %q", resp.Header.Get("Location"), want)
	}
	for _, host := range []string{"evil.example", "evil.example:" + fmt.Sprint(s.port), ""} {
		resp = plainRequest(t, s.port, "GET", "/", host, "")
		if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
			t.Errorf("Host %q: %d Location %q, want 400 and no Location", host, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

func TestHTTPSPortServesAndSwapsCertificate(t *testing.T) {
	s := newHTTPSServer(t)
	first := tlscert.Fingerprint(s.certs.Current().Leaf)
	if got := servedFingerprint(t, s.port); got != first {
		t.Fatalf("served %s, holder has %s", got, first)
	}

	req, _ := http.NewRequest("GET", s.base+"/", nil)
	resp, err := s.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "page" || resp.Header.Get("Strict-Transport-Security") != "" {
		t.Fatalf("over TLS: %q HSTS %q (want no HSTS with a self-signed certificate)", b, resp.Header.Get("Strict-Transport-Security"))
	}

	if _, err := s.certs.Renew(time.Now()); err != nil {
		t.Fatal(err)
	}
	second := tlscert.Fingerprint(s.certs.Current().Leaf)
	if got := servedFingerprint(t, s.port); got != second || got == first {
		t.Fatalf("after renew a new connection got %s, want %s", got, second)
	}

	certPEM, keyPEM := caIssued(t)
	if _, _, err := s.certs.Install(certPEM, keyPEM, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	s.c.CloseIdleConnections()
	resp, err = s.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Strict-Transport-Security") != hstsHeader {
		t.Fatalf("CA-issued certificate: HSTS %q", resp.Header.Get("Strict-Transport-Security"))
	}
	if resp.TLS == nil || resp.TLS.PeerCertificates[0].Issuer.CommonName != "Test CA" {
		t.Fatalf("not served the installed certificate")
	}
}

func TestSessionCookieSecureOverTLS(t *testing.T) {
	s := newHTTPSServer(t)
	req, _ := http.NewRequest("POST", s.base+"/api/login", strings.NewReader(jsonBody(map[string]string{"username": "admin", "password": adminPass})))
	resp, err := s.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if sc := resp.Header.Get("Set-Cookie"); resp.StatusCode != 200 || !strings.Contains(sc, "; Secure") {
		t.Fatalf("login over TLS: %d Set-Cookie %q", resp.StatusCode, sc)
	}
}

func TestSplitterClosesSilentConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sp := newSplitter(ln, 100*time.Millisecond)
	defer sp.close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("silent connection: read %v, want EOF once the splitter gives up", err)
	}
	sp.close()
	if _, err := sp.tls.Accept(); err == nil {
		t.Fatal("Accept after close returned a connection")
	}
}

// caIssued is a certificate for localhost and 127.0.0.1 from a throwaway
// CA, followed by the CA, and its key.
func caIssued(t *testing.T) (string, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

// TestHTTPSAnswersCarryPolicyAndGzip checks an answer over TLS goes
// through the same middleware as one over plain HTTP: it has the policy
// and comes gzipped to a client that takes gzip.
func TestHTTPSAnswersCarryPolicyAndGzip(t *testing.T) {
	s := newHTTPSServer(t)
	get := func(accept string) (*http.Response, []byte) {
		req, _ := http.NewRequest("GET", s.base+"/api/settings", nil)
		if accept != "" {
			req.Header.Set("Accept-Encoding", accept)
		}
		resp, err := s.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, b
	}
	plainResp, plain := get("identity")
	zResp, z := get("gzip")
	for _, r := range []*http.Response{plainResp, zResp} {
		if r.StatusCode != 200 || r.TLS == nil {
			t.Fatalf("status %d, TLS %v", r.StatusCode, r.TLS != nil)
		}
		if got := r.Header.Get("Content-Security-Policy"); got != contentSecurityPolicy {
			t.Errorf("Content-Security-Policy %q", got)
		}
	}
	if len(plain) < minGzipBytes {
		t.Fatalf("settings answer %d bytes, too short to be gzipped", len(plain))
	}
	if plainResp.Header.Get("Content-Encoding") != "" || zResp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding %q and %q", plainResp.Header.Get("Content-Encoding"), zResp.Header.Get("Content-Encoding"))
	}
	if !bytes.Equal(gunzip(t, z), plain) {
		t.Fatal("the gzipped settings are not the plain ones")
	}
}
