package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"net-finder/internal/auth"
)

// TestSecurityHeadersEveryAnswer sends requests that end in every part of
// the handler chain, and checks each answer carries the policy.
func TestSecurityHeadersEveryAnswer(t *testing.T) {
	dir := t.TempDir()
	am, _, err := auth.New(testDB(t, dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAuth(mux, am)
	mux.HandleFunc("/api/hosts", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, testHosts(50)) })
	mux.HandleFunc("/favicon.ico", favicon)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "<!DOCTYPE html><html></html>")
	})
	ts := httptest.NewServer(webHandler(am, nil, mux))
	t.Cleanup(ts.Close)

	for _, tc := range []struct {
		method, path, origin string
		body                 string
		status               int
	}{
		{"GET", "/", "", "", 200},
		{"GET", "/nope", "", "", 404},
		{"GET", "/api/session", "", "", 200},
		{"GET", "/api/hosts", "", "", 401},
		{"POST", "/api/login", "", `{"password":"wrong"}`, 401}, // hook:allow (a fake test password)
		{"POST", "/api/login", "https://elsewhere.example", `{}`, 403},
		{"POST", "/api/login", "", strings.Repeat("x", maxBodyBytes+1), 400},
		{"GET", "/favicon.ico", "", "", 204},
		{"DELETE", "/favicon.ico", "", "", 405},
	} {
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, strings.NewReader(tc.body))
		req.Header.Set("Accept-Encoding", "gzip")
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		name := tc.method + " " + tc.path
		if resp.StatusCode != tc.status {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, tc.status)
		}
		if got := resp.Header.Get("Content-Security-Policy"); got != contentSecurityPolicy {
			t.Errorf("%s: Content-Security-Policy %q", name, got)
		}
	}
}

func TestContentSecurityPolicyValue(t *testing.T) {
	want := "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
		"connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
	if contentSecurityPolicy != want {
		t.Fatalf("policy %q\nwant   %q", contentSecurityPolicy, want)
	}
}

func TestFavicon(t *testing.T) {
	for _, method := range []string{"GET", "HEAD"} {
		w := httptest.NewRecorder()
		favicon(w, httptest.NewRequest(method, "/favicon.ico", nil))
		if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
			t.Errorf("%s: %d with %d bytes", method, w.Code, w.Body.Len())
		}
		if cc := w.Header().Get("Cache-Control"); cc != "public, max-age=86400" {
			t.Errorf("%s: Cache-Control %q", method, cc)
		}
	}
}

// TestRedirectCarriesPolicy checks the plain HTTP answers of the HTTPS
// port, served by another handler, carry the policy as well.
func TestRedirectCarriesPolicy(t *testing.T) {
	s := newHTTPSServer(t)
	for _, host := range []string{"localhost", "evil.example"} {
		resp := plainRequest(t, s.port, "GET", "/", host, "")
		if got := resp.Header.Get("Content-Security-Policy"); got != contentSecurityPolicy {
			t.Errorf("Host %q: %d with Content-Security-Policy %q", host, resp.StatusCode, got)
		}
	}
}
