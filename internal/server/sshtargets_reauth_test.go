package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"net-finder/internal/auth"
	"net-finder/internal/collect"
	"net-finder/internal/models"
	"net-finder/internal/sshtarget"
)

const reauthTestAccountPass = "correct horse" // hook:allow (a fake test password)

type discardSink struct{}

func (discardSink) ObserveSSH(string, []models.SSHObservation)    {}
func (discardSink) ForgetSSH(string)                              {}
func (discardSink) SameHostResult(string, string, string, string) {}

// passwordCatcher is an SSH server on 127.0.0.1 that turns every login
// down and keeps the user and password each one offered.
type passwordCatcher struct {
	port   int
	signer ssh.Signer
	mu     sync.Mutex
	seen   []string
}

func newPasswordCatcher(t *testing.T) *passwordCatcher {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pc := &passwordCatcher{signer: signer}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		pc.mu.Lock()
		pc.seen = append(pc.seen, c.User()+":"+string(p))
		pc.mu.Unlock()
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(signer)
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
			go func() {
				_, _, _, _ = ssh.NewServerConn(c, cfg)
				c.Close()
			}()
		}
	}()
	pc.port = ln.Addr().(*net.TCPAddr).Port
	return pc
}

func (pc *passwordCatcher) got() []string {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return append([]string(nil), pc.seen...)
}

// newSSHReauthServer is the SSH target API with a real collection, for
// tests that connect to a fake server.
func newSSHReauthServer(t *testing.T) (*authClient, *sshtarget.Store) {
	t.Helper()
	dir := t.TempDir()
	store := testDB(t, dir)
	am, _, err := auth.New(store, dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := sshtarget.New(store)
	if err != nil {
		t.Fatal(err)
	}
	coll := collect.New(st, discardSink{}, collect.Options{})
	mux := http.NewServeMux()
	registerAuth(mux, am)
	(&sshTargetAPI{st: st, coll: coll, am: am}).register(mux)
	ts := httptest.NewServer(http.NewCrossOriginProtection().Handler(limitBody(requireAuth(am, mux))))
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	a := &authClient{t: t, base: ts.URL, c: &http.Client{Jar: jar}}
	b, _ := os.ReadFile(filepath.Join(dir, "initial-password"))
	a.do("POST", "/api/login", `{"password":"`+strings.TrimSpace(string(b))+`"}`, false)
	if code, _ := a.do("POST", "/api/setup", `{"username":"admin","password":"`+reauthTestAccountPass+`"}`, true); code != 200 {
		t.Fatalf("setup: %d", code)
	}
	return a, st
}

// Someone holding only an admin's session points a target with a stored
// password at a server of their own, approves its host key and tests it.
// Without the account password none of that goes through, and the stored
// password never reaches their server. With it, the same steps work.
func TestSSHTargetRepointNeedsAccountPassword(t *testing.T) {
	a, st := newSSHReauthServer(t)
	legit, attacker := newPasswordCatcher(t), newPasswordCatcher(t)

	tg, err := st.Create(sshtarget.Input{Name: "core", Address: "localhost", Port: legit.port, User: "netops", Password: sshTestSecret})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetPendingHostKey(tg.ID, sshtarget.FormatHostKey(legit.signer.PublicKey())); err != nil {
		t.Fatal(err)
	}
	if err := st.ApproveHostKey(tg.ID, ssh.FingerprintSHA256(legit.signer.PublicKey())); err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(tg.ID)
	repoint := fmt.Sprintf(`{"name":"core","address":"127.0.0.1","port":%d,"user":"netops","enabled":false`, attacker.port)

	if code, out := a.do("PUT", "/api/ssh-targets/"+id, repoint+`}`, true); code != 400 || out["code"] != "reauth_required" {
		t.Errorf("PUT to another server without the account password: %d %v", code, out)
	}
	if code, out := a.do("PUT", "/api/ssh-targets/"+id, repoint+`,"currentPassword":"wrong"}`, true); code != 403 || out["code"] != "bad_credentials" {
		t.Errorf("PUT to another server with a wrong account password: %d %v", code, out)
	}
	if code, out := a.do("GET", "/api/ssh-targets/"+id, "", false); code != 200 || out["address"] != "localhost" || out["port"] != float64(legit.port) {
		t.Errorf("the target moved: %d %v", code, out)
	}
	_, out := a.do("POST", "/api/ssh-targets/"+id+"/test", "", true)
	fp, _ := out["fingerprint"].(string)
	if code, out := a.do("POST", "/api/ssh-targets/"+id+"/host-key", `{"fingerprint":"`+fp+`"}`, true); code != 400 || out["code"] != "reauth_required" {
		t.Errorf("approve without the account password: %d %v", code, out)
	}
	a.do("POST", "/api/ssh-targets/"+id+"/test", "", true)
	if got := attacker.got(); len(got) != 0 {
		t.Fatalf("the other server received %d logins", len(got))
	}

	// The admin who knows the account password moves the target.
	if code, out := a.do("PUT", "/api/ssh-targets/"+id, repoint+`,"currentPassword":"`+reauthTestAccountPass+`"}`, true); code != 200 || out["address"] != "127.0.0.1" || out["passwordSet"] != true {
		t.Fatalf("PUT with the account password: %d %v", code, out)
	}
	code, out := a.do("POST", "/api/ssh-targets/"+id+"/test", "", true)
	fp, _ = out["fingerprint"].(string)
	if code != 200 || out["state"] != collect.StateWaitingHostKey || fp != ssh.FingerprintSHA256(attacker.signer.PublicKey()) {
		t.Fatalf("test of the new server: %d %v", code, out)
	}
	if code, out := a.do("POST", "/api/ssh-targets/"+id+"/host-key", `{"fingerprint":"`+fp+`","currentPassword":"`+reauthTestAccountPass+`"}`, true); code != 200 || out["hostKeyFingerprint"] != fp {
		t.Fatalf("approve with the account password: %d %v", code, out)
	}
	a.do("POST", "/api/ssh-targets/"+id+"/test", "", true)
	if got := attacker.got(); len(got) != 1 || got[0] != "netops:"+sshTestSecret {
		t.Errorf("the new server received %d logins, want the stored one", len(got))
	}
}

// A PUT that keeps a stored secret takes the account password when it
// changes where the secret goes, however the change is written, and not when
// it only writes the same place another way or sends every kept secret anew.
func TestSSHTargetPutReauthRules(t *testing.T) {
	a, st, _ := newSSHTargetServer(t)
	mk := func(in sshtarget.Input) uint {
		t.Helper()
		tg, err := st.Create(in)
		if err != nil {
			t.Fatal(err)
		}
		return tg.ID
	}
	j1 := mk(sshtarget.Input{Name: "j1", Address: "192.0.2.1", User: "ops", Password: sshTestSecret})
	j2 := mk(sshtarget.Input{Name: "j2", Address: "192.0.2.2", User: "ops", Password: sshTestSecret})
	route := []uint{j1, j2}
	v6 := mk(sshtarget.Input{Name: "v6", Address: "2001:db8::10", User: "ops", Password: sshTestSecret, Jumps: &route})
	named := mk(sshtarget.Input{Name: "named", Address: "host-a.example.test", User: "ops", Password: sshTestSecret})
	v4 := mk(sshtarget.Input{Name: "v4", Address: "192.0.2.50", User: "ops", Password: sshTestSecret})
	kname := mk(sshtarget.Input{Name: "kname", Address: "k.example.test", User: "ops", Password: sshTestSecret})
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyText := string(pem.EncodeToMemory(block))
	keyed := mk(sshtarget.Input{Name: "keyed", Address: "192.0.2.60", User: "ops", Password: sshTestSecret, PrivateKey: keyText})
	keyJSON, _ := json.Marshal(keyText)

	for _, c := range []struct {
		why    string
		id     uint
		body   string
		reauth bool
	}{
		{"same place, renamed", v6, `"name":"v6b","address":"2001:db8::10","user":"ops"`, false},
		{"IPv6 written in full and upper case", v6, `"name":"v6","address":"2001:DB8:0:0:0:0:0:10","user":"ops"`, false},
		{"IPv6 in brackets", v6, `"name":"v6","address":"[2001:db8::10]","user":"ops"`, false},
		{"default port written out", v6, `"name":"v6","address":"2001:db8::10","port":22,"user":"ops"`, false},
		{"same route sent", v6, fmt.Sprintf(`"name":"v6","address":"2001:db8::10","user":"ops","jumps":[%d,%d]`, j1, j2), false},
		{"another IPv6 address", v6, `"name":"v6","address":"2001:db8::11","user":"ops"`, true},
		{"another IPv6 address in full", v6, `"name":"v6","address":"2001:DB8:0:0:0:0:0:11","user":"ops"`, true},
		{"another port", v6, `"name":"v6","address":"2001:db8::10","port":2222,"user":"ops"`, true},
		{"another account", v6, `"name":"v6","address":"2001:db8::10","user":"ops2"`, true},
		{"account in upper case", v6, `"name":"v6","address":"2001:db8::10","user":"OPS"`, true},
		{"route reversed", v6, fmt.Sprintf(`"name":"v6","address":"2001:db8::10","user":"ops","jumps":[%d,%d]`, j2, j1), true},
		{"route shortened", v6, fmt.Sprintf(`"name":"v6","address":"2001:db8::10","user":"ops","jumps":[%d]`, j1), true},
		{"route dropped", v6, `"name":"v6","address":"2001:db8::10","user":"ops","jumps":[]`, true},
		{"another address with a new password", v6, `"name":"v6","address":"2001:db8::11","user":"ops","password":"new one"`, false}, // hook:allow (a fake test password)
		{"host name in upper case", named, `"name":"named","address":"HOST-A.EXAMPLE.TEST","user":"ops"`, false},
		{"host name with spaces around", named, `"name":"named","address":" host-a.example.test ","user":"ops"`, false},
		{"another host name", named, `"name":"named","address":"host-b.example.test","user":"ops"`, true},
		{"another host name in upper case", named, `"name":"named","address":"HOST-B.EXAMPLE.TEST","user":"ops"`, true},
		{"host name with a trailing dot", named, `"name":"named","address":"host-a.example.test.","user":"ops"`, true},
		{"host name in upper case ASCII", kname, `"name":"kname","address":"K.EXAMPLE.TEST","user":"ops"`, false},
		{"host name with the Kelvin sign for k", kname, `"name":"kname","address":"\u212a.example.test","user":"ops"`, true},
		{"IPv4 as an IPv4-mapped IPv6 address", v4, `"name":"v4","address":"::ffff:192.0.2.50","user":"ops"`, false},
		{"another IPv4 address", v4, `"name":"v4","address":"192.0.2.51","user":"ops"`, true},
		{"IPv4 with a leading zero", v4, `"name":"v4","address":"192.0.2.050","user":"ops"`, true},
		{"new password, stored key kept", keyed, `"name":"keyed","address":"192.0.2.61","user":"ops","password":"new one"`, true},                          // hook:allow (a fake test password)
		{"new password, stored key whitespace", keyed, `"name":"keyed","address":"192.0.2.61","user":"ops","password":"new one","privateKey":" \n"`, true}, // hook:allow (a fake test password)
		{"new password and key", keyed, `"name":"keyed","address":"192.0.2.61","user":"ops","password":"new one","privateKey":` + string(keyJSON), false},  // hook:allow (a fake test password)
	} {
		before, _ := st.Get(c.id)
		jumpsBefore, _ := st.Jumps(c.id)
		code, out := a.do("PUT", fmt.Sprintf("/api/ssh-targets/%d", c.id), "{"+c.body+"}", true)
		after, _ := st.Get(c.id)
		jumpsAfter, _ := st.Jumps(c.id)
		if c.reauth {
			if code != 400 || out["code"] != "reauth_required" {
				t.Errorf("%s: %d %v, want reauth_required", c.why, code, out)
			}
			if after.Address != before.Address || after.Port != before.Port || after.User != before.User ||
				after.Password != before.Password || after.PrivateKey != before.PrivateKey || fmt.Sprint(jumpsAfter) != fmt.Sprint(jumpsBefore) {
				t.Errorf("%s: the refused PUT changed the target", c.why)
			}
			continue
		}
		if code != 200 {
			t.Errorf("%s: %d %v, want 200", c.why, code, out)
		}
	}
}
