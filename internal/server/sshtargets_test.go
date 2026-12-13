package server

import (
	"context"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"net-finder/internal/alert"
	"net-finder/internal/auth"
	"net-finder/internal/collect"
	"net-finder/internal/logx"
	"net-finder/internal/settings"
	"net-finder/internal/sshtarget"
)

const sshTestSecret = "very secret ssh password" // hook:allow (a fake test password)

func newSSHTargetServer(t *testing.T) (*authClient, *sshtarget.Store, string) {
	t.Helper()
	return newSSHTargetServerWith(t, nil)
}

// newSSHTargetServerWith is newSSHTargetServer with coll as the collection.
func newSSHTargetServerWith(t *testing.T, coll sshCollector) (*authClient, *sshtarget.Store, string) {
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
	(&sshTargetAPI{st: targets, coll: coll, am: am}).register(mux)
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
	if code, out := a.do("PUT", fmt.Sprintf("/api/ssh-targets/%d", innerID), fmt.Sprintf(`{"name":"inner","address":"198.51.100.7","user":"root","jumps":[%d],"currentPassword":"correct horse"}`, innerID), true); code != 400 || out["field"] != "jumps" { // hook:allow (a fake test password)
		t.Errorf("own jump: %d %v", code, out)
	}

	// A PUT without secrets keeps them, and without enabled keeps it off.
	// Keeping them for another address takes the account password.
	code, out = a.do("PUT", fmt.Sprintf("/api/ssh-targets/%d", innerID), `{"name":"inner2","address":"198.51.100.8","user":"root","kind":"netdev","description":"core","currentPassword":"correct horse"}`, true) // hook:allow (a fake test password)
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
	const cur = `,"currentPassword":"correct horse"` // hook:allow (a fake test password)
	if code, _ := a.do("POST", path, `{"fingerprint":"SHA256:x"`+cur+`}`, true); code != 409 {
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
	if code, _ := a.do("POST", path, `{"fingerprint":"SHA256:AAAA"`+cur+`}`, true); code != 409 {
		t.Errorf("approve with a wrong fingerprint: %d", code)
	}
	// Approving and forgetting take the account password.
	if code, out := a.do("POST", path, `{"fingerprint":"`+fp+`"}`, true); code != 400 || out["code"] != "reauth_required" {
		t.Errorf("approve without the account password: %d %v", code, out)
	}
	if code, out := a.do("POST", path, `{"fingerprint":"`+fp+`","currentPassword":"wrong"}`, true); code != 403 || out["code"] != "bad_credentials" {
		t.Errorf("approve with a wrong account password: %d %v", code, out)
	}
	if _, out := a.do("GET", fmt.Sprintf("/api/ssh-targets/%d", id), "", false); out["pendingHostKeyFingerprint"] != fp || out["hostKeyFingerprint"] != "" {
		t.Fatalf("a refused approval changed the key: %v", out)
	}
	if code, out := a.do("POST", path, `{"fingerprint":"`+fp+`"`+cur+`}`, true); code != 200 || out["hostKeyFingerprint"] != fp || out["pendingHostKeyFingerprint"] != "" {
		t.Errorf("approve: %d %v", code, out)
	}
	for _, body := range []string{"", `{}`, `{"currentPassword":"wrong"}`} {
		if code, _ := a.do("DELETE", path, body, true); code != 400 && code != 403 {
			t.Errorf("clear with %q: %d, want 400 or 403", body, code)
		}
	}
	if _, out := a.do("GET", fmt.Sprintf("/api/ssh-targets/%d", id), "", false); out["hostKeyFingerprint"] != fp {
		t.Fatalf("a refused clear forgot the key: %v", out)
	}
	if code, out := a.do("DELETE", path, `{"currentPassword":"correct horse"}`, true); code != 200 || out["hostKeyFingerprint"] != "" { // hook:allow (a fake test password)
		t.Errorf("clear: %d %v", code, out)
	}
	if code, _ := a.do("POST", "/api/ssh-targets/999/host-key", `{"fingerprint":"x"`+cur+`}`, true); code != 404 {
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
			{"POST", fmt.Sprintf("/api/ssh-targets/%d/test", id), ""},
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

// fakeCollector stands in for collect.Manager.
type fakeCollector struct {
	mu      sync.Mutex
	reloads int
	tested  []uint
	result  collect.TestResult
}

func (c *fakeCollector) Status(id uint) (collect.Status, bool) {
	return collect.Status{State: collect.StateCollecting, Message: fmt.Sprintf("target %d", id), Kind: "linux", Vendor: "Linux",
		Root: true, Arch: "arm64", Hosts: 12, LastSeen: time.Date(2026, 12, 9, 1, 2, 3, 0, time.UTC)}, true
}

func (c *fakeCollector) Test(_ context.Context, id uint) (collect.TestResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tested = append(c.tested, id)
	return c.result, nil
}

func (c *fakeCollector) Reload() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reloads++
}

func (c *fakeCollector) reloadCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reloads
}

// Every change to the targets reaches the collection, a refused one does
// not, and every answer carries the status of the target.
func TestSSHTargetsReloadAndStatus(t *testing.T) {
	coll := &fakeCollector{}
	a, targets, _ := newSSHTargetServerWith(t, coll)

	code, out := a.do("POST", "/api/ssh-targets", `{"name":"h","address":"192.0.2.1","user":"u","password":"`+sshTestSecret+`"}`, true)
	if code != 200 || coll.reloadCount() != 1 {
		t.Fatalf("create: %d, %d reloads", code, coll.reloadCount())
	}
	id := uint(out["id"].(float64))
	st, _ := out["status"].(map[string]any)
	if st["state"] != "collecting" || st["kind"] != "linux" || st["root"] != true || st["arch"] != "arm64" || st["hosts"] != float64(12) ||
		st["lastSeen"] != "2026-12-09T01:02:03Z" || st["message"] != fmt.Sprintf("target %d", id) {
		t.Errorf("status: %v", out["status"])
	}
	if _, has := st["since"]; has {
		t.Errorf("a zero since is in the answer: %v", st)
	}
	if code, _ := a.do("POST", "/api/ssh-targets", `{"name":"h","address":"192.0.2.1","user":"u","password":"x"}`, true); code != 400 || coll.reloadCount() != 1 {
		t.Errorf("refused create: %d, %d reloads", code, coll.reloadCount())
	}
	code, body := a.raw("GET", "/api/ssh-targets", "")
	if code != 200 || !strings.Contains(body, `"state":"collecting"`) || !strings.Contains(body, `"hosts":12`) {
		t.Errorf("list: %d %s", code, body)
	}

	if code, _ := a.do("PUT", fmt.Sprintf("/api/ssh-targets/%d", id), `{"name":"h2","address":"192.0.2.1","user":"u"}`, true); code != 200 || coll.reloadCount() != 2 {
		t.Errorf("update: %d, %d reloads", code, coll.reloadCount())
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, _ := ssh.NewPublicKey(pub)
	if err := targets.SetPendingHostKey(id, sshtarget.FormatHostKey(pk)); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/ssh-targets/%d/host-key", id)
	const cur = `,"currentPassword":"correct horse"` // hook:allow (a fake test password)
	if code, _ := a.do("POST", path, `{"fingerprint":"`+ssh.FingerprintSHA256(pk)+`"}`, true); code != 400 || coll.reloadCount() != 2 {
		t.Errorf("approve without the account password: %d, %d reloads", code, coll.reloadCount())
	}
	if code, _ := a.do("POST", path, `{"fingerprint":"`+ssh.FingerprintSHA256(pk)+`"`+cur+`}`, true); code != 200 || coll.reloadCount() != 3 {
		t.Errorf("approve: %d, %d reloads", code, coll.reloadCount())
	}
	if code, _ := a.do("POST", path, `{"fingerprint":"SHA256:x"`+cur+`}`, true); code != 409 || coll.reloadCount() != 3 {
		t.Errorf("refused approve: %d, %d reloads", code, coll.reloadCount())
	}
	if code, _ := a.do("DELETE", path, `{`+cur[1:]+`}`, true); code != 200 || coll.reloadCount() != 4 {
		t.Errorf("clear: %d, %d reloads", code, coll.reloadCount())
	}
	if code, _ := a.do("DELETE", fmt.Sprintf("/api/ssh-targets/%d", id), "", true); code != 200 || coll.reloadCount() != 5 {
		t.Errorf("delete: %d, %d reloads", code, coll.reloadCount())
	}
	if code, _ := a.do("DELETE", fmt.Sprintf("/api/ssh-targets/%d", id), "", true); code != 404 || coll.reloadCount() != 5 {
		t.Errorf("delete again: %d, %d reloads", code, coll.reloadCount())
	}
}

// Without a collection the status says stopped.
func TestSSHTargetStatusWithoutCollection(t *testing.T) {
	a, _, _ := newSSHTargetServer(t)
	code, out := a.do("POST", "/api/ssh-targets", `{"name":"h","address":"192.0.2.1","user":"u","password":"p"}`, true)
	st, _ := out["status"].(map[string]any)
	if code != 200 || st["state"] != "stopped" {
		t.Errorf("create: %d %v", code, out)
	}
	id := int(out["id"].(float64))
	if code, _ := a.do("POST", fmt.Sprintf("/api/ssh-targets/%d/test", id), "", true); code != 503 {
		t.Errorf("test without a collection: %d", code)
	}
}

func TestSSHTargetTest(t *testing.T) {
	coll := &fakeCollector{result: collect.TestResult{State: collect.TestOK, Kind: "linux", OS: "Linux 6.1.0", Vendor: "Linux", Sudo: true, Arch: "x86_64", Collector: true}}
	a, _, _ := newSSHTargetServerWith(t, coll)
	_, out := a.do("POST", "/api/ssh-targets", `{"name":"h","address":"192.0.2.1","user":"u","password":"p"}`, true)
	id := uint(out["id"].(float64))
	path := fmt.Sprintf("/api/ssh-targets/%d/test", id)

	code, out := a.do("POST", path, "", true)
	if code != 200 || out["state"] != "ok" || out["kind"] != "linux" || out["os"] != "Linux 6.1.0" || out["sudo"] != true ||
		out["root"] != false || out["arch"] != "x86_64" || out["collector"] != true {
		t.Errorf("test: %d %v", code, out)
	}
	if fmt.Sprint(coll.tested) != fmt.Sprintf("[%d]", id) {
		t.Errorf("tested %v", coll.tested)
	}
	if code, _ := a.do("GET", path, "", false); code != 405 {
		t.Errorf("GET: %d", code)
	}
	if code, _ := a.do("POST", "/api/ssh-targets/999/test", "", true); code != 404 {
		t.Errorf("missing target: %d", code)
	}
	if len(coll.tested) != 1 {
		t.Errorf("tested %v", coll.tested)
	}
}

// An import that brings SSH targets tells the collection; one that leaves
// them alone does not.
func TestImportReloadsTheSSHTargets(t *testing.T) {
	dir := t.TempDir()
	store := testDB(t, dir)
	am, _, err := auth.New(store, dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := settings.Load(store, dir)
	if err != nil {
		t.Fatal(err)
	}
	alerts, err := alert.NewAlertManager(store, dir)
	if err != nil {
		t.Fatal(err)
	}
	targets, err := sshtarget.New(store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := targets.Create(sshtarget.Input{Name: "h", Address: "192.0.2.1", User: "u", Password: sshTestSecret}); err != nil {
		t.Fatal(err)
	}
	var reloads atomic.Int32
	mux := http.NewServeMux()
	registerAuth(mux, am)
	(&transferAPI{am: am, st: st, alerts: alerts, targets: targets, reloadTargets: func() { reloads.Add(1) },
		version: "test", running: st.Get(), ifaceExists: func(string) bool { return true }, setLevel: func(logx.Level) {}}).register(mux)
	ts := httptest.NewServer(http.NewCrossOriginProtection().Handler(limitBody(requireAuth(am, mux))))
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	a := &authClient{t: t, base: ts.URL, c: &http.Client{Jar: jar}}
	b, _ := os.ReadFile(filepath.Join(dir, "initial-password"))
	a.do("POST", "/api/login", `{"password":"`+strings.TrimSpace(string(b))+`"}`, false)
	if code, _ := a.do("POST", "/api/setup", `{"username":"admin","password":"correct horse"}`, true); code != 200 { // hook:allow (a fake test password)
		t.Fatalf("setup: %d", code)
	}
	code, out := a.do("POST", "/api/export/settings", `{"password":"file pass","accountPassword":"correct horse"}`, true)
	if code != 200 {
		t.Fatalf("export: %d %v", code, out)
	}
	file := out["file"].(string)
	if code, out := a.do("POST", "/api/import/settings", `{"password":"file pass","file":"`+file+`","accountPassword":"correct horse"}`, true); code != 200 || out["sshTargets"] != float64(1) || reloads.Load() != 1 {
		t.Errorf("import: %d %v, %d reloads", code, out, reloads.Load())
	}
	if code, _ := a.do("POST", "/api/import/settings", `{"password":"wrong pass","file":"`+file+`","accountPassword":"correct horse"}`, true); code != 400 || reloads.Load() != 1 {
		t.Errorf("refused import: %d, %d reloads", code, reloads.Load())
	}
}

// A PUT on a target that keeps changing while it is saved is a 409 that
// says to open it again, not a 500 that points to the log.
func TestSSHTargetUpdateConflictOverHTTP(t *testing.T) {
	a, targets, _ := newSSHTargetServer(t)
	const phrase = "slow key phrase" // hook:allow (a fake test password)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(phrase))
	if err != nil {
		t.Fatal(err)
	}
	k, err := targets.Create(sshtarget.Input{Name: "k", Address: "192.0.2.1", User: "u",
		PrivateKey: string(pem.EncodeToMemory(block)), KeyPassphrase: phrase, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			pk, _ := ssh.NewPublicKey(pub)
			if err := targets.SetPendingHostKey(k.ID, sshtarget.FormatHostKey(pk)); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	code, out := a.do("PUT", fmt.Sprintf("/api/ssh-targets/%d", k.ID), `{"name":"k","address":"192.0.2.1","user":"u","keyPassphrase":"`+phrase+`"}`, true)
	close(stop)
	<-done
	msg, _ := out["error"].(string)
	if code != http.StatusConflict || !strings.Contains(msg, "open it again") {
		t.Fatalf("PUT of a target that keeps changing: %d %v, want 409 saying to open it again", code, out)
	}
}
