package server

import (
	"net/http"
	"net/http/cookiejar"
	"testing"

	"net-finder/internal/auth"
)

func TestPermitted(t *testing.T) {
	type c struct {
		method, path      string
		admin, op, viewer bool
	}
	for _, tc := range []c{
		{"GET", "/api/hosts", true, true, true},
		{"GET", "/api/status", true, true, true},
		{"GET", "/api/security/arp", true, true, true},
		{"GET", "/api/mode", true, true, true},
		{"PUT", "/api/mode", true, true, false},
		{"POST", "/api/scan/start", true, true, false},
		{"POST", "/api/scan/stop", true, true, false},
		{"GET", "/api/alerts", true, true, false},
		{"PUT", "/api/alerts", true, true, false},
		{"PATCH", "/api/alerts", true, true, false},
		{"POST", "/api/alerts/test", true, true, false},
		{"GET", "/api/settings", true, false, false},
		{"PUT", "/api/settings", true, false, false},
		{"POST", "/api/restart", true, false, false},
		{"GET", "/api/logs", true, false, false},
		{"GET", "/api/logs/download", true, false, false},
		{"GET", "/api/certificate", true, false, false},
		{"GET", "/api/interfaces", true, false, false},
		{"GET", "/api/users", true, false, false},
		{"POST", "/api/users", true, false, false},
		{"PUT", "/api/account", true, true, true},
		{"POST", "/api/logout", true, true, true},
		{"POST", "/api/hosts", true, false, false},
		{"GET", "/api/unknown", true, false, false},
		{"POST", "/api/export/settings", true, false, false},
		{"POST", "/api/import/settings", true, false, false},
		{"GET", "/api/update", true, false, false},
		{"POST", "/api/update/check", true, false, false},
		{"POST", "/api/update/install", true, false, false},
	} {
		for role, want := range map[string]bool{auth.RoleAdmin: tc.admin, auth.RoleOperator: tc.op, auth.RoleViewer: tc.viewer} {
			if got := permitted(role, tc.method, tc.path); got != want {
				t.Errorf("%s %s %s = %v, want %v", role, tc.method, tc.path, got, want)
			}
		}
	}
}

// An admin adds an operator over HTTP; the operator may stop a scan but
// gets 403 for the users list, and loses the session when made a viewer.
func TestUsersOverHTTP(t *testing.T) {
	a, initPass := newAuthServer(t)
	a.do("POST", "/api/login", `{"password":"`+initPass+`"}`, false)
	if code, out := a.do("POST", "/api/setup", `{"username":"admin","password":"correct horse"}`, true); code != 200 || out["role"] != "admin" {
		t.Fatalf("setup: %d %v", code, out)
	}
	if code, out := a.do("POST", "/api/users", `{"current":"wrong","username":"op","password":"op password","role":"operator"}`, true); code != 403 || out["code"] != "bad_credentials" {
		t.Fatalf("add with a wrong current password: %d %v", code, out)
	}
	if code, out := a.do("POST", "/api/users", `{"current":"correct horse","username":"op","password":"op password","role":"operator"}`, true); code != 200 || out["role"] != "operator" {
		t.Fatalf("add operator: %d %v", code, out)
	}
	if code, _ := a.do("POST", "/api/users", `{"current":"correct horse","username":"op","password":"op password","role":"viewer"}`, true); code != 409 {
		t.Fatalf("duplicate user: %d", code)
	}
	if code, out := a.do("DELETE", "/api/users", `{"current":"correct horse","username":"admin"}`, true); code != 409 {
		t.Fatalf("delete the last admin: %d %v", code, out)
	}

	jar, _ := cookiejar.New(nil)
	op := &authClient{t: t, base: a.base, c: &http.Client{Jar: jar}}
	if code, out := op.do("POST", "/api/login", `{"username":"op","password":"op password"}`, false); code != 200 || out["role"] != "operator" {
		t.Fatalf("operator login: %d %v", code, out)
	}
	if code, _ := op.do("POST", "/api/scan/stop", "", true); code != 200 {
		t.Fatalf("operator stopping a scan: %d", code)
	}
	if code, out := op.do("GET", "/api/users", "", false); code != 403 || out["error"] != "forbidden" {
		t.Fatalf("operator listing users: %d %v", code, out)
	}

	if code, _ := a.do("PUT", "/api/users", `{"current":"correct horse","username":"op","role":"viewer"}`, true); code != 200 {
		t.Fatalf("role change: %d", code)
	}
	if code, _ := op.do("GET", "/api/hosts", "", false); code != 401 {
		t.Fatalf("operator's session after the role change: %d, want 401", code)
	}
	op.do("POST", "/api/login", `{"username":"op","password":"op password"}`, false)
	if code, _ := op.do("POST", "/api/scan/stop", "", true); code != 403 {
		t.Fatalf("viewer stopping a scan: %d", code)
	}
	if code, _ := op.do("GET", "/api/hosts", "", false); code != 200 {
		t.Fatalf("viewer reading hosts: %d", code)
	}
	if code, _ := a.do("DELETE", "/api/users", `{"current":"correct horse","username":"op"}`, true); code != 200 {
		t.Fatalf("delete: %d", code)
	}
}
