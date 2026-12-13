package server

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"net-finder/internal/alert"
	"net-finder/internal/auth"
)

// bannerSMTP is a mail server on 127.0.0.1 that greets with greeting and
// answers MAIL with mailReply.
func bannerSMTP(t *testing.T, greeting, mailReply string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				c.Write([]byte(greeting + "\r\n"))
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch strings.ToUpper(strings.Fields(line + " x")[0]) {
					case "EHLO":
						c.Write([]byte("250 banner-host\r\n"))
					case "MAIL":
						c.Write([]byte(mailReply + "\r\n"))
					case "QUIT":
						c.Write([]byte("221 bye\r\n"))
						return
					default:
						c.Write([]byte("250 ok\r\n"))
					}
				}
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// closedPort is a port on 127.0.0.1 nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

// An operator testing a rule learns which step failed, not what the mail
// server or the connection said: that would let it probe the ports and
// banners of inside addresses. An admin still gets the error as it is.
func TestAlertTestErrorByRole(t *testing.T) {
	dir := t.TempDir()
	store := testDB(t, dir)
	am, _, err := auth.New(store, dir)
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := alert.NewAlertManager(store, dir)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAuth(mux, am)
	registerAlertTest(mux, alerts)
	ts := httptest.NewServer(http.NewCrossOriginProtection().Handler(limitBody(requireAuth(am, mux))))
	t.Cleanup(ts.Close)

	jar, _ := cookiejar.New(nil)
	admin := &authClient{t: t, base: ts.URL, c: &http.Client{Jar: jar}}
	b, _ := os.ReadFile(filepath.Join(dir, "initial-password"))
	admin.do("POST", "/api/login", `{"password":"`+strings.TrimSpace(string(b))+`"}`, false)
	if code, _ := admin.do("POST", "/api/setup", `{"username":"admin","password":"correct horse"}`, true); code != 200 { // hook:allow (a fake test password)
		t.Fatalf("setup: %d", code)
	}
	if code, out := admin.do("POST", "/api/users", `{"current":"correct horse","username":"op","password":"op password","role":"operator"}`, true); code != 200 { // hook:allow (a fake test password)
		t.Fatalf("add operator: %d %v", code, out)
	}
	jar2, _ := cookiejar.New(nil)
	op := &authClient{t: t, base: ts.URL, c: &http.Client{Jar: jar2}}
	if code, out := op.do("POST", "/api/login", `{"username":"op","password":"op password"}`, false); code != 200 || out["role"] != "operator" { // hook:allow (a fake test password)
		t.Fatalf("operator login: %d %v", code, out)
	}

	closed := closedPort(t)
	greet := bannerSMTP(t, "554 5.3.2 secret-banner-greet", "")
	mail := bannerSMTP(t, "220 secret-banner-ok ESMTP", "550 secret-banner-mail")
	for _, tc := range []struct {
		name  string
		port  int
		extra string
		stage string
		raw   []string
	}{
		{"closed port", closed, "", "connection failed", []string{strconv.Itoa(closed), "refused"}},
		{"closed port over SSL", closed, `,"smtpSSL":true`, "connection failed", []string{strconv.Itoa(closed), "refused"}},
		{"greeting refused", greet, "", "connection failed", []string{"secret-banner-greet"}},
		{"no STARTTLS with auth", mail, `,"smtpAuth":true,"smtpUser":"u","smtpPass":"p"`, "STARTTLS failed", []string{strconv.Itoa(mail)}}, // hook:allow (a fake test password)
		{"mail refused", mail, "", "sending failed", []string{"secret-banner-mail"}},
	} {
		body := fmt.Sprintf(`{"smtpHost":"127.0.0.1","smtpPort":%d,"smtpFrom":"a@example.com","smtpTo":"b@example.com","eventsV4":["hosts"],"eventsV6":["none"]%s}`, tc.port, tc.extra)

		code, out := op.do("POST", "/api/alerts/test", body, true)
		msg, _ := out["message"].(string)
		if code != 200 || out["status"] != "error" || msg != tc.stage {
			t.Errorf("%s: operator got %d %v, want the message %q", tc.name, code, out, tc.stage)
		}
		for _, r := range tc.raw {
			if strings.Contains(msg, r) {
				t.Errorf("%s: operator message %q has %q", tc.name, msg, r)
			}
		}

		code, out = admin.do("POST", "/api/alerts/test", body, true)
		msg, _ = out["message"].(string)
		if code != 200 || out["status"] != "error" {
			t.Errorf("%s: admin got %d %v", tc.name, code, out)
		}
		for _, r := range tc.raw {
			if !strings.Contains(msg, r) {
				t.Errorf("%s: admin message %q lacks %q", tc.name, msg, r)
			}
		}
	}
}
