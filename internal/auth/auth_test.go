package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func init() { hashIter = 1000 }

func newTest(t *testing.T) (*Manager, string, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	m, p, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p != filepath.Join(dir, initialPassFile) {
		t.Fatalf("initial password path %q", p)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	return m, dir, &now
}

func initialPass(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, initialPassFile))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestInitialPasswordFile(t *testing.T) {
	m, dir, _ := newTest(t)
	st, err := os.Stat(filepath.Join(dir, initialPassFile))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}
	p := initialPass(t, dir)
	if len(p) != initPassLen || strings.Trim(p, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
		t.Errorf("initial password %q is not %d upper-case letters and digits", p, initPassLen)
	}
	if !m.SetupPending() {
		t.Error("setup should be pending")
	}
	// A restart keeps the same password.
	m2, _, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m2.initPass != p {
		t.Error("restart replaced the initial password")
	}
}

func TestSetupFlow(t *testing.T) {
	m, dir, _ := newTest(t)
	p := initialPass(t, dir)

	if _, err := m.Login("", "wrong-password", "192.0.2.1"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("wrong initial password: %v", err)
	}
	s, err := m.Login("", p, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Setup {
		t.Fatal("initial password should open a setup session")
	}
	other, _ := m.Login("anything", p, "192.0.2.2")

	if _, err := m.Setup(s.Token, "admin", "short"); !errors.Is(err, ErrBadInput) {
		t.Fatalf("short password accepted: %v", err)
	}
	ns, err := m.Setup(s.Token, " admin ", "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if ns.Setup || ns.Username != "admin" || ns.Token == s.Token {
		t.Fatalf("after setup: %+v", ns)
	}
	if m.Session(s.Token) != nil || m.Session(other.Token) != nil {
		t.Error("sessions from before the setup survived it")
	}
	if m.Session(ns.Token) == nil {
		t.Error("new session is not valid")
	}
	if _, err := os.Stat(filepath.Join(dir, initialPassFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("initial password file still there: %v", err)
	}
	st, err := os.Stat(filepath.Join(dir, accountFile))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("account file: %v %v", st, err)
	}
	if _, err := m.Login("", p, "192.0.2.3"); err == nil {
		t.Error("initial password still works after setup")
	}
	if _, err := m.Setup(ns.Token, "x", "another password"); !errors.Is(err, ErrNotSetup) {
		t.Errorf("second setup: %v", err)
	}

	// The account survives a restart.
	m2, pending, err := New(dir)
	if err != nil || pending != "" {
		t.Fatalf("reload: %q %v", pending, err)
	}
	if _, err := m2.Login("admin", "correct horse", "192.0.2.1"); err != nil {
		t.Fatalf("login after reload: %v", err)
	}
	if _, err := m2.Login("Admin", "correct horse", "192.0.2.4"); err == nil {
		t.Error("username compare is not exact")
	}
}

func setUp(t *testing.T) (*Manager, *Session, *time.Time, string) {
	t.Helper()
	m, dir, now := newTest(t)
	s, err := m.Login("", initialPass(t, dir), "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	ns, err := m.Setup(s.Token, "admin", "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	return m, ns, now, dir
}

func TestSessionExpiry(t *testing.T) {
	m, s, now, _ := setUp(t)
	*now = now.Add(11 * time.Hour)
	if m.Session(s.Token) == nil {
		t.Fatal("expired before the idle limit")
	}
	*now = now.Add(11 * time.Hour) // 11h since last use
	if m.Session(s.Token) == nil {
		t.Fatal("use did not extend the idle limit")
	}
	*now = now.Add(12*time.Hour + time.Second)
	if m.Session(s.Token) != nil {
		t.Fatal("idle session did not expire")
	}

	s2, err := m.Login("admin", "correct horse", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7*24/10; i++ {
		*now = now.Add(10 * time.Hour)
		if m.Session(s2.Token) == nil {
			t.Fatalf("expired after %d hours of use", (i+1)*10)
		}
	}
	*now = now.Add(10 * time.Hour)
	if m.Session(s2.Token) != nil {
		t.Fatal("session outlived the 7 day limit")
	}
}

func TestChangeAccount(t *testing.T) {
	m, s, _, _ := setUp(t)
	other, _ := m.Login("admin", "correct horse", "192.0.2.9")
	if _, err := m.ChangeAccount(s.Token, "wrong", "root", "new password", "192.0.2.1"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("wrong current password: %v", err)
	}
	ns, err := m.ChangeAccount(s.Token, "correct horse", "root", "new password", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if m.Session(other.Token) != nil || m.Session(s.Token) != nil {
		t.Error("old sessions survived the change")
	}
	if m.Session(ns.Token) == nil || ns.Username != "root" {
		t.Error("caller's new session is not valid")
	}
	if _, err := m.Login("admin", "correct horse", "192.0.2.1"); err == nil {
		t.Error("old credentials still work")
	}
	if _, err := m.Login("root", "new password", "192.0.2.1"); err != nil {
		t.Errorf("new credentials: %v", err)
	}
}

func TestVerifyPassword(t *testing.T) {
	m, s, _, _ := setUp(t)
	ip := "192.0.2.60"
	if err := m.VerifyPassword(s.Token, "correct horse", ip); err != nil {
		t.Fatalf("right password: %v", err)
	}
	if err := m.VerifyPassword("no such token", "correct horse", ip); !errors.Is(err, ErrNotSetup) {
		t.Fatalf("unknown session: %v", err)
	}
	for i := 0; i < ipFreeFails; i++ {
		if err := m.VerifyPassword(s.Token, "wrong", ip); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("try %d: %v", i+1, err)
		}
	}
	// The failures lock the address out, for this and for login.
	if err := m.VerifyPassword(s.Token, "correct horse", ip); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("after %d failures: %v", ipFreeFails, err)
	}
	if _, err := m.Login("admin", "correct horse", ip); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("login after %d failures: %v", ipFreeFails, err)
	}
	if m.Session(s.Token) == nil {
		t.Fatal("a wrong password ended the session")
	}
}

func TestLogout(t *testing.T) {
	m, s, _, _ := setUp(t)
	m.Logout(s.Token)
	if m.Session(s.Token) != nil {
		t.Error("session valid after logout")
	}
}

func TestRateLimitPerIP(t *testing.T) {
	m, _, now, _ := setUp(t)
	ip := "192.0.2.50"
	for i := 0; i < ipFreeFails; i++ {
		if _, err := m.Login("admin", "bad", ip); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("try %d: %v", i+1, err)
		}
	}
	// Locked now, even with the right password.
	if _, err := m.Login("admin", "correct horse", ip); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("after %d failures: %v", ipFreeFails, err)
	}
	if d := m.RetryAfter(ip); d != time.Minute {
		t.Errorf("retry after %v, want 1m", d)
	}
	// Another address is not affected.
	if _, err := m.Login("admin", "correct horse", "192.0.2.51"); err != nil {
		t.Fatalf("other address: %v", err)
	}
	// Each further failure doubles the lock, up to 15 minutes.
	want := []time.Duration{2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for _, w := range want {
		*now = now.Add(m.RetryAfter(ip))
		if _, err := m.Login("admin", "bad", ip); !errors.Is(err, ErrBadCredentials) {
			t.Fatal(err)
		}
		if d := m.RetryAfter(ip); d != w {
			t.Errorf("lock %v, want %v", d, w)
		}
	}
	// A success clears the address.
	*now = now.Add(m.RetryAfter(ip))
	if _, err := m.Login("admin", "correct horse", ip); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login("admin", "bad", ip); !errors.Is(err, ErrBadCredentials) {
		t.Fatal(err)
	}
	if d := m.RetryAfter(ip); d != 0 {
		t.Errorf("one failure after a success locked for %v", d)
	}
}

func TestRateLimitGlobal(t *testing.T) {
	m, _, now, _ := setUp(t)
	for i := 0; i < globalFails; i++ {
		ip := "192.0.2." + string(rune('A'+i)) // a different address each time
		if _, err := m.Login("admin", "bad", ip); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("try %d: %v", i+1, err)
		}
		*now = now.Add(time.Second)
	}
	if _, err := m.Login("admin", "correct horse", "198.51.100.1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("after %d failures from many addresses: %v", globalFails, err)
	}
	*now = now.Add(globalWindow)
	if _, err := m.Login("admin", "correct horse", "198.51.100.1"); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

func TestResetPassword(t *testing.T) {
	m, _, _, dir := setUp(t)
	_ = m
	p, err := ResetPassword(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, accountFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("account file left after reset")
	}
	m2, pending, err := New(dir)
	if err != nil || pending != p || !m2.SetupPending() {
		t.Fatalf("after reset: %q %v", pending, err)
	}
	if _, err := m2.Login("", initialPass(t, dir), "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
}

func TestDamagedAccountFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, accountFile), []byte("{"), 0600)
	if _, _, err := New(dir); err == nil || !strings.Contains(err.Error(), "-reset-password") {
		t.Fatalf("damaged account file: %v", err)
	}
}
