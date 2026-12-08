package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"net-finder/internal/auth"
	"net-finder/internal/logx"
	"net-finder/internal/sshtarget"
)

const sshTestSecret = "very secret ssh password" // hook:allow (a fake test password)

func newSSHTargetServer(t *testing.T) (*authClient, *sshtarget.Store, string) {
	t.Helper()
	dir := t.TempDir()
	store := testDB(t, dir)
	am, _, err := auth.New(store, dir)
	if err != nil {
		t.Fatal(err)
	}
	targets, err := sshtarget.New(store)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAuth(mux, am)
	(&sshTargetAPI{st: targets}).register(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	ts := httptest.NewServer(http.NewCrossOriginProtection().Handler(limitBody(requireAuth(am, mux))))
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	a := &authClient{t: t, base: ts.URL, c: &http.Client{Jar: jar}}
	b, _ := os.ReadFile(filepath.Join(dir, "initial-password"))
	a.do("POST", "/api/login", `{"password":"`+strings.TrimSpace(string(b))+`"}`, false)
	if code, _ := a.do("POST", "/api/setup", `{"username":"admin","password":"correct horse"}`, true); code != 200 { // hook:allow (a fake test password)
		t.Fatalf("setup: %d", code)
	}
	return a, targets, ts.URL
}

// raw sends a request and returns the status and the body as it came.
func (a *authClient) raw(method, path, body string) (int, string) {
	a.t.Helper()
	req, _ := http.NewRequest(method, a.base+path, strings.NewReader(body))
	req.Header.Set("X-CSRF-Token", a.csrf)
	resp, err := a.c.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestSSHTargetsCRUD(t *testing.T) {
	a, targets, _ := newSSHTargetServer(t)

	code, out := a.do("POST", "/api/ssh-targets", `{"name":"jump","address":"192.0.2.1","user":"ops","password":"`+sshTestSecret+`"}`, true)
	if code != 200 || out["passwordSet"] != true || out["keySet"] != false || out["enabled"] != true || out["port"] != float64(22) || out["kind"] != "auto" {
		t.Fatalf("create: %d %v", code, out)
	}
	jumpID := uint(out["id"].(float64))
	if _, has := out["status"]; !has {
		t.Errorf("no status in %v", out)
	}
	code, out = a.do("POST", "/api/ssh-targets", fmt.Sprintf(`{"name":"inner","address":"198.51.100.7","port":2222,"user":"root","password":"%s","kind":"linux","enabled":false,"jumps":[%d]}`, sshTestSecret, jumpID), true)
	if code != 200 || out["enabled"] != false || fmt.Sprint(out["jumps"]) != fmt.Sprintf("[%d]", jumpID) {
		t.Fatalf("create with a jump: %d %v", code, out)
	}
	innerID := uint(out["id"].(float64))

	if code, out := a.do("POST", "/api/ssh-targets", `{"name":"jump","address":"192.0.2.1","user":"ops","password":"x"}`, true); code != 400 || out["field"] != "name" {
		t.Errorf("duplicate name: %d %v", code, out)
	}
	if code, out := a.do("POST", "/api/ssh-targets", `{"name":"x","address":"192.0.2.1","user":"ops"}`, true); code != 400 || out["field"] != "password" {
		t.Errorf("no secret: %d %v", code, out)
	}
	if code, _ := a.do("POST", "/api/ssh-targets", `{"name":"x","bogus":1}`, true); code != 400 {
		t.Errorf("unknown field: %d", code)
	}
	if code, out := a.do("PUT", fmt.Sprintf("/api/ssh-targets/%d", innerID), fmt.Sprintf(`{"name":"inner","address":"198.51.100.7","user":"root","jumps":[%d]}`, innerID), true); code != 400 || out["field"] != "jumps" {
		t.Errorf("own jump: %d %v", code, out)
	}

	// A PUT without secrets keeps them, and without enabled keeps it off.
	code, out = a.do("PUT", fmt.Sprintf("/api/ssh-targets/%d", innerID), `{"name":"inner2","address":"198.51.100.8","user":"root","kind":"netdev","description":"core"}`, true)
	if code != 200 || out["name"] != "inner2" || out["passwordSet"] != true || out["enabled"] != false || out["kind"] != "netdev" || fmt.Sprint(out["jumps"]) != fmt.Sprintf("[%d]", jumpID) {
		t.Fatalf("update: %d %v", code, out)
	}
	if code, out := a.do("GET", fmt.Sprintf("/api/ssh-targets/%d", innerID), "", false); code != 200 || out["address"] != "198.51.100.8" {
		t.Errorf("get: %d %v", code, out)
	}
	if code, _ := a.do("GET", "/api/ssh-targets/999", "", false); code != 404 {
		t.Errorf("get missing: %d", code)
	}
	if code, _ := a.do("GET", "/api/ssh-targets/abc", "", false); code != 404 {
		t.Errorf("get with a bad id: %d", code)
	}

	code, body := a.raw("GET", "/api/ssh-targets", "")
	var list []map[string]any
	if err := json.Unmarshal([]byte(body), &list); code != 200 || err != nil || len(list) != 2 || list[0]["name"] != "inner2" {
		t.Fatalf("list: %d %s", code, body)
	}

	if code, out := a.do("DELETE", fmt.Sprintf("/api/ssh-targets/%d", jumpID), "", true); code != 409 || !strings.Contains(out["error"].(string), "inner2") {
		t.Errorf("delete of a jump target: %d %v", code, out)
	}
	if code, _ := a.do("DELETE", fmt.Sprintf("/api/ssh-targets/%d", innerID), "", true); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if code, _ := a.do("DELETE", fmt.Sprintf("/api/ssh-targets/%d", jumpID), "", true); code != 200 {
		t.Errorf("delete of the former jump target: %d", code)
	}
	if list, _ := targets.List(); len(list) != 0 {
		t.Errorf("left after deletes: %+v", list)
	}
	var logged strings.Builder
	for _, e := range logx.Lines(200) {
		logged.WriteString(e.Line())
	}
	if strings.Contains(logged.String(), sshTestSecret) {
		t.Errorf("the log holds the password:\n%s", logged.String())
	}
	if !strings.Contains(logged.String(), `SSH target "inner2"`) {
		t.Errorf("the log does not tell the changes:\n%s", logged.String())
	}
}

// No answer carries a secret, sealed or not.
func TestSSHTargetSecretsNotAnswered(t *testing.T) {
	a, targets, _ := newSSHTargetServer(t)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("key phrase words"))
	if err != nil {
		t.Fatal(err)
	}
	pemText, _ := json.Marshal(string(pem.EncodeToMemory(block)))
	code, body := a.raw("POST", "/api/ssh-targets", `{"name":"k","address":"192.0.2.1","user":"u","password":"`+sshTestSecret+`","privateKey":`+string(pemText)+`,"keyPassphrase":"key phrase words"}`)
	if code != 200 {
		t.Fatalf("create: %d %s", code, body)
	}
	stored, _ := targets.List()
	_, list := a.raw("GET", "/api/ssh-targets", "")
	_, one := a.raw("GET", fmt.Sprintf("/api/ssh-targets/%d", stored[0].ID), "")
	for _, b := range []string{body, list, one} {
		for _, secret := range []string{sshTestSecret, "key phrase words", "PRIVATE KEY", stored[0].Password, stored[0].PrivateKey, stored[0].KeyPassphrase} {
			if strings.Contains(b, secret) {
				t.Errorf("an answer holds a secret: %s", b)
			}
		}
		if !strings.Contains(b, `"passwordSet":true`) || !strings.Contains(b, `"keySet":true`) || !strings.Contains(b, `"passphraseSet":true`) {
			t.Errorf("an answer does not say the secrets are set: %s", b)
		}
	}

	// Clearing the passphrase of a protected key is refused; clearing the
	// password keeps the key.
	id := stored[0].ID
	if code, out := a.do("PUT", fmt.Sprintf("/api/ssh-targets/%d", id), `{"name":"k","address":"192.0.2.1","user":"u","clearKeyPassphrase":true}`, true); code != 400 || out["field"] != "keyPassphrase" {
		t.Errorf("clearing the passphrase: %d %v", code, out)
	}
	if code, out := a.do("PUT", fmt.Sprintf("/api/ssh-targets/%d", id), `{"name":"k","address":"192.0.2.1","user":"u","clearPassword":true}`, true); code != 200 || out["passwordSet"] != false || out["keySet"] != true {
		t.Errorf("clearing the password: %d %v", code, out)
	}
}

func TestSSHTargetHostKeyOverHTTP(t *testing.T) {
	a, targets, _ := newSSHTargetServer(t)
	_, out := a.do("POST", "/api/ssh-targets", `{"name":"h","address":"192.0.2.1","user":"u","password":"p"}`, true)
	id := uint(out["id"].(float64))
	path := fmt.Sprintf("/api/ssh-targets/%d/host-key", id)
	if code, _ := a.do("POST", path, `{"fingerprint":"SHA256:x"}`, true); code != 409 {
		t.Errorf("approve with nothing waiting: %d", code)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, _ := ssh.NewPublicKey(pub)
	if err := targets.SetPendingHostKey(id, sshtarget.FormatHostKey(pk)); err != nil {
		t.Fatal(err)
	}
	fp := ssh.FingerprintSHA256(pk)
	if _, out := a.do("GET", fmt.Sprintf("/api/ssh-targets/%d", id), "", false); out["pendingHostKeyFingerprint"] != fp || out["hostKeyFingerprint"] != "" {
		t.Fatalf("waiting key: %v", out)
	}
	if code, _ := a.do("POST", path, `{"fingerprint":"SHA256:AAAA"}`, true); code != 409 {
		t.Errorf("approve with a wrong fingerprint: %d", code)
	}
	if code, out := a.do("POST", path, `{"fingerprint":"`+fp+`"}`, true); code != 200 || out["hostKeyFingerprint"] != fp || out["pendingHostKeyFingerprint"] != "" {
		t.Errorf("approve: %d %v", code, out)
	}
	if code, out := a.do("DELETE", path, "", true); code != 200 || out["hostKeyFingerprint"] != "" {
		t.Errorf("clear: %d %v", code, out)
	}
	if code, _ := a.do("POST", "/api/ssh-targets/999/host-key", `{"fingerprint":"x"}`, true); code != 404 {
		t.Errorf("approve on a missing target: %d", code)
	}
}

// Only an admin reaches the SSH targets.
func TestSSHTargetsAdminOnly(t *testing.T) {
	a, _, base := newSSHTargetServer(t)
	_, out := a.do("POST", "/api/ssh-targets", `{"name":"h","address":"192.0.2.1","user":"u","password":"p"}`, true)
	id := int(out["id"].(float64))
	for _, role := range []string{auth.RoleOperator, auth.RoleViewer} {
		if code, out := a.do("POST", "/api/users", `{"current":"correct horse","username":"`+role+`","password":"`+role+` password","role":"`+role+`"}`, true); code != 200 {
			t.Fatalf("add %s: %d %v", role, code, out)
		}
		jar, _ := cookiejar.New(nil)
		u := &authClient{t: t, base: base, c: &http.Client{Jar: jar}}
		if code, _ := u.do("POST", "/api/login", `{"username":"`+role+`","password":"`+role+` password"}`, false); code != 200 {
			t.Fatalf("%s login: %d", role, code)
		}
		for _, r := range []struct{ method, path, body string }{
			{"GET", "/api/ssh-targets", ""},
			{"POST", "/api/ssh-targets", `{"name":"x"}`},
			{"GET", fmt.Sprintf("/api/ssh-targets/%d", id), ""},
			{"PUT", fmt.Sprintf("/api/ssh-targets/%d", id), `{"name":"x"}`},
			{"DELETE", fmt.Sprintf("/api/ssh-targets/%d", id), ""},
			{"POST", fmt.Sprintf("/api/ssh-targets/%d/host-key", id), `{"fingerprint":"x"}`},
			{"DELETE", fmt.Sprintf("/api/ssh-targets/%d/host-key", id), ""},
		} {
			if code, _ := u.raw(r.method, r.path, r.body); code != 403 {
				t.Errorf("%s %s %s: %d, want 403", role, r.method, r.path, code)
			}
		}
	}
	if _, out := a.do("GET", fmt.Sprintf("/api/ssh-targets/%d", id), "", false); out["name"] != "h" {
		t.Errorf("the target changed under refused requests: %v", out)
	}
}
