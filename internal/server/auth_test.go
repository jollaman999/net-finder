package server

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-finder/internal/auth"
)

type authClient struct {
	t    *testing.T
	base string
	c    *http.Client
	csrf string
}

func newAuthServer(t *testing.T) (*authClient, string) {
	t.Helper()
	dir := t.TempDir()
	am, _, err := auth.New(testDB(t, dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAuth(mux, am)
	mux.HandleFunc("/api/hosts", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, []string{"h"}) })
	mux.HandleFunc("/api/scan/stop", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, "stopped") })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>")) })
	ts := httptest.NewServer(http.NewCrossOriginProtection().Handler(limitBody(requireAuth(am, mux))))
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	b, _ := os.ReadFile(filepath.Join(dir, "initial-password"))
	return &authClient{t: t, base: ts.URL, c: &http.Client{Jar: jar}}, strings.TrimSpace(string(b))
}

func (a *authClient) do(method, path, body string, csrf bool) (int, map[string]any) {
	a.t.Helper()
	req, _ := http.NewRequest(method, a.base+path, strings.NewReader(body))
	if csrf {
		req.Header.Set("X-CSRF-Token", a.csrf)
	}
	resp, err := a.c.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	if v, ok := out["csrf"].(string); ok {
		a.csrf = v
	}
	return resp.StatusCode, out
}

func TestAuthFlowOverHTTP(t *testing.T) {
	a, initPass := newAuthServer(t)

	// The page loads without a session; the API does not.
	if code, _ := a.do("GET", "/", "", false); code != 200 {
		t.Fatalf("page: %d", code)
	}
	if code, _ := a.do("GET", "/api/hosts", "", false); code != 401 {
		t.Fatalf("hosts without a session: %d", code)
	}
	if code, out := a.do("GET", "/api/session", "", false); code != 200 || out["loggedIn"] != false || out["setupPending"] != true {
		t.Fatalf("session before login: %d %v", code, out)
	}

	if code, out := a.do("POST", "/api/login", `{"password":"nope"}`, false); code != 401 || out["code"] != "bad_credentials" {
		t.Fatalf("wrong initial password: %d %v", code, out)
	}
	code, out := a.do("POST", "/api/login", `{"password":"`+initPass+`"}`, false)
	if code != 200 || out["setup"] != true {
		t.Fatalf("initial login: %d %v", code, out)
	}
	// A setup session reaches nothing but the setup.
	if code, _ := a.do("GET", "/api/hosts", "", false); code != 403 {
		t.Fatalf("hosts from a setup session: %d", code)
	}
	if code, _ := a.do("POST", "/api/setup", `{"username":"admin","password":"correct horse"}`, false); code != 403 {
		t.Fatalf("setup without CSRF token: %d", code)
	}
	if code, out := a.do("POST", "/api/setup", `{"username":"admin","password":"correct horse"}`, true); code != 200 || out["username"] != "admin" {
		t.Fatalf("setup: %d %v", code, out)
	}

	if code, _ := a.do("GET", "/api/hosts", "", false); code != 200 {
		t.Fatalf("hosts after setup: %d", code)
	}
	if code, _ := a.do("POST", "/api/scan/stop", "", false); code != 403 {
		t.Fatalf("state change without CSRF token: %d", code)
	}
	if code, _ := a.do("POST", "/api/scan/stop", "", true); code != 200 {
		t.Fatalf("state change with CSRF token: %d", code)
	}

	// 403, not 401: the session is still good and must not look logged out.
	if code, out := a.do("PUT", "/api/account", `{"current":"bad","username":"admin","password":"new password"}`, true); code != 403 || out["code"] != "bad_credentials" {
		t.Fatalf("account change with a wrong password: %d %v", code, out)
	}
	if code, _ := a.do("GET", "/api/hosts", "", false); code != 200 {
		t.Fatalf("session after a wrong current password: %d", code)
	}
	if code, _ := a.do("PUT", "/api/account", `{"current":"correct horse","username":"admin","password":"new password"}`, true); code != 200 {
		t.Fatalf("account change: %d", code)
	}
	if code, _ := a.do("GET", "/api/hosts", "", false); code != 200 {
		t.Fatalf("the changing session should stay logged in: %d", code)
	}

	if code, _ := a.do("POST", "/api/logout", "", true); code != 200 {
		t.Fatalf("logout: %d", code)
	}
	if code, _ := a.do("GET", "/api/hosts", "", false); code != 401 {
		t.Fatalf("hosts after logout: %d", code)
	}
	if code, _ := a.do("POST", "/api/login", `{"username":"admin","password":"correct horse"}`, false); code != 401 {
		t.Fatalf("old password: %d", code)
	}
	if code, _ := a.do("POST", "/api/login", `{"username":"admin","password":"new password"}`, false); code != 200 {
		t.Fatalf("new password: %d", code)
	}
}

func TestLoginRateLimitOverHTTP(t *testing.T) {
	a, _ := newAuthServer(t)
	for i := 0; i < 5; i++ {
		a.do("POST", "/api/login", `{"password":"nope"}`, false)
	}
	req, _ := http.NewRequest("POST", a.base+"/api/login", strings.NewReader(`{"password":"nope"}`))
	resp, err := a.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") != "60" {
		t.Fatalf("6th try: %d Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}

func TestSessionCookieFlags(t *testing.T) {
	a, initPass := newAuthServer(t)
	req, _ := http.NewRequest("POST", a.base+"/api/login", strings.NewReader(`{"password":"`+initPass+`"}`))
	resp, err := a.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	sc := resp.Header.Get("Set-Cookie")
	for _, want := range []string{"nf_session=", "HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(sc, want) {
			t.Errorf("Set-Cookie %q lacks %s", sc, want)
		}
	}
}
