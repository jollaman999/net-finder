package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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
	if ns.Setup || ns.Username != "admin" || ns.Role != RoleAdmin || ns.Token == s.Token {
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
	st, err := os.Stat(filepath.Join(dir, usersFile))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("users file: %v %v", st, err)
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

	// A right password after ipFreeFails-1 wrong ones does not lock the
	// address, nor does it clear the failures before it.
	ip = "192.0.2.61"
	for i := 0; i < ipFreeFails-1; i++ {
		if err := m.VerifyPassword(s.Token, "wrong", ip); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("try %d: %v", i+1, err)
		}
	}
	if err := m.VerifyPassword(s.Token, "correct horse", ip); err != nil {
		t.Fatalf("right password after %d failures: %v", ipFreeFails-1, err)
	}
	if d := m.RetryAfter(ip); d != 0 {
		t.Fatalf("right password locked the address for %v", d)
	}
	if err := m.VerifyPassword(s.Token, "wrong", ip); !errors.Is(err, ErrBadCredentials) {
		t.Fatal(err)
	}
	if d := m.RetryAfter(ip); d != ipBaseLock {
		t.Errorf("retry after %v, want %v", d, ipBaseLock)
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

// Wrong passwords sent at once from one address get no more checks than
// ones sent one after another. The test holds every hash slot so all the
// attempts are in flight together before any of them can fail.
func TestRateLimitConcurrent(t *testing.T) {
	const tries = 40
	cases := []struct {
		name string
		try  func(m *Manager, s *Session, ip string) error
	}{
		{"login", func(m *Manager, _ *Session, ip string) error {
			_, err := m.Login("admin", "bad", ip)
			return err
		}},
		{"verify", func(m *Manager, s *Session, ip string) error {
			return m.VerifyPassword(s.Token, "bad password", ip)
		}},
		{"change", func(m *Manager, s *Session, ip string) error {
			_, err := m.ChangeAccount(s.Token, "bad password", "root", "new password", ip)
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, s, _, _ := setUp(t)
			ip := "192.0.2.70"
			for range cap(m.hashSlots) {
				m.hashSlots <- struct{}{}
			}
			var limited, bad, other atomic.Int32
			var wg sync.WaitGroup
			for range tries {
				wg.Go(func() {
					switch err := c.try(m, s, ip); {
					case errors.Is(err, ErrRateLimited):
						limited.Add(1)
					case errors.Is(err, ErrBadCredentials):
						bad.Add(1)
					default:
						other.Add(1)
					}
				})
			}
			for i := 0; i < 200 && limited.Load() < tries-ipFreeFails; i++ {
				time.Sleep(10 * time.Millisecond)
			}
			for range cap(m.hashSlots) {
				<-m.hashSlots
			}
			wg.Wait()
			if bad.Load() != ipFreeFails || limited.Load() != tries-ipFreeFails || other.Load() != 0 {
				t.Fatalf("%d wrong, %d refused, %d other; want %d wrong and %d refused",
					bad.Load(), limited.Load(), other.Load(), ipFreeFails, tries-ipFreeFails)
			}
			if d := m.RetryAfter(ip); d != ipBaseLock {
				t.Errorf("retry after %v, want %v", d, ipBaseLock)
			}
		})
	}
}

// Past globalFails failures from many addresses every attempt waits
// globalDelay, but none is refused for that: the admin still gets in.
func TestRateLimitGlobal(t *testing.T) {
	m, _, now, _ := setUp(t)
	var slept []time.Duration
	m.sleep = func(d time.Duration) {
		slept = append(slept, d)
		*now = now.Add(d)
	}
	bad := func(ip string) {
		t.Helper()
		if _, err := m.Login("admin", "bad", ip); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("wrong password from %s: %v", ip, err)
		}
	}
	good := func(ip string) {
		t.Helper()
		if _, err := m.Login("admin", "correct horse", ip); err != nil {
			t.Fatalf("right password from %s: %v", ip, err)
		}
	}
	for i := 0; i < globalFails-1; i++ {
		bad(fmt.Sprintf("198.51.100.%d", i+1)) // a different address each time
		*now = now.Add(time.Second)
	}
	// A right password takes back its own count.
	good("192.0.2.80")
	bad("198.51.100.100")
	if len(slept) != 0 {
		t.Fatalf("slowed down before %d failures: %v", globalFails, slept)
	}

	// Past the threshold a right password from a fresh address gets in,
	// after the delay.
	good("192.0.2.81")
	if !slices.Equal(slept, []time.Duration{globalDelay}) {
		t.Fatalf("delays %v, want one of %v", slept, globalDelay)
	}
	if d := m.RetryAfter("192.0.2.81"); d != 0 {
		t.Errorf("retry after %v for an address with no failures", d)
	}

	// The per-address limit still holds while slowed down, and its lock runs
	// from when the password turned out wrong, after the delay.
	ip := "192.0.2.82"
	for range ipFreeFails {
		bad(ip)
	}
	if _, err := m.Login("admin", "correct horse", ip); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("after %d failures: %v", ipFreeFails, err)
	}
	if d := m.RetryAfter(ip); d != ipBaseLock {
		t.Errorf("retry after %v, want %v", d, ipBaseLock)
	}
	if len(slept) != 1+ipFreeFails {
		t.Errorf("%d delays, want %d", len(slept), 1+ipFreeFails)
	}

	// Once the failures leave the window there is no delay.
	slept = nil
	*now = now.Add(globalWindow)
	good("192.0.2.83")
	if len(slept) != 0 {
		t.Errorf("slowed down after the window: %v", slept)
	}
}

// -reset-password keeps the users and lets the initial password set up an
// administrator: a new one, or a new password for an existing name.
func TestResetPassword(t *testing.T) {
	m, s, _, dir := setUp(t)
	if _, err := m.AddUser(s.Token, "correct horse", "bob", "bob password", RoleViewer, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	p, err := ResetPassword(dir)
	if err != nil {
		t.Fatal(err)
	}
	m2, pending, err := New(dir)
	if err != nil || pending != p || !m2.SetupPending() {
		t.Fatalf("after reset: %q %v", pending, err)
	}
	if _, err := m2.Login("bob", "bob password", "192.0.2.2"); err != nil {
		t.Fatalf("other user lost by the reset: %v", err)
	}
	if _, err := m2.Login("admin", initialPass(t, dir), "192.0.2.3"); err == nil {
		t.Fatal("initial password worked with a username")
	}
	ss, err := m2.Login("", initialPass(t, dir), "192.0.2.4")
	if err != nil || !ss.Setup {
		t.Fatalf("initial password after reset: %+v %v", ss, err)
	}
	ns, err := m2.Setup(ss.Token, "admin", "brand new password")
	if err != nil || ns.Role != RoleAdmin {
		t.Fatalf("setup after reset: %+v %v", ns, err)
	}
	if _, err := m2.Login("admin", "brand new password", "192.0.2.5"); err != nil {
		t.Fatalf("new admin password: %v", err)
	}
	if got := m2.Users(); len(got) != 2 {
		t.Fatalf("users after reset = %v, want admin and bob", got)
	}
	if m2.SetupPending() {
		t.Error("initial password still works after the setup")
	}
}

// A 4.x account.json becomes the administrator of users.json.
func TestAccountFileMovedToUsers(t *testing.T) {
	m, _, _, dir := setUp(t)
	_ = m
	b, _ := os.ReadFile(filepath.Join(dir, usersFile))
	var d usersDoc
	json.Unmarshal(b, &d)
	// account.json as 4.x wrote it: no role.
	old, _ := json.Marshal(struct {
		Username string `json:"username"`
		Salt     string `json:"salt"`
		Hash     string `json:"hash"`
		Iter     int    `json:"iter"`
	}{d.Users[0].Username, d.Users[0].Salt, d.Users[0].Hash, d.Users[0].Iter})
	os.Remove(filepath.Join(dir, usersFile))
	os.WriteFile(filepath.Join(dir, accountFile), old, 0600)

	m2, pending, err := New(dir)
	if err != nil || pending != "" {
		t.Fatalf("New with account.json: %q %v", pending, err)
	}
	s, err := m2.Login("admin", "correct horse", "192.0.2.1")
	if err != nil || s.Role != RoleAdmin {
		t.Fatalf("moved account: %+v %v", s, err)
	}
	if _, err := os.Stat(filepath.Join(dir, usersFile)); err != nil {
		t.Errorf("users.json not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, accountFile)); err != nil {
		t.Errorf("account.json removed: %v", err)
	}
}

func TestUserManagement(t *testing.T) {
	m, admin, _, _ := setUp(t)
	const ip, cur = "192.0.2.1", "correct horse"

	if _, err := m.AddUser(admin.Token, "wrong", "op", "op password", RoleOperator, ip); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("add with a wrong current password: %v", err)
	}
	if _, err := m.AddUser(admin.Token, cur, "op", "op password", "root", ip); !errors.Is(err, ErrBadInput) {
		t.Fatalf("unknown role: %v", err)
	}
	if _, err := m.AddUser(admin.Token, cur, "op", "op password", RoleOperator, ip); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddUser(admin.Token, cur, "op", "op password", RoleViewer, ip); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicate user: %v", err)
	}
	op, err := m.Login("op", "op password", ip)
	if err != nil || op.Role != RoleOperator {
		t.Fatalf("operator login: %+v %v", op, err)
	}
	if _, err := m.AddUser(op.Token, "op password", "x", "x password", RoleAdmin, ip); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator added a user: %v", err)
	}

	// Changing a user ends their sessions.
	u, err := m.UpdateUser(admin.Token, cur, "op", RoleViewer, "", ip)
	if err != nil || u.Role != RoleViewer {
		t.Fatalf("role change: %+v %v", u, err)
	}
	if m.Session(op.Token) != nil {
		t.Error("operator's session survived the role change")
	}
	if m.Session(admin.Token) == nil {
		t.Error("admin's own session ended by a change to another user")
	}
	if _, err := m.UpdateUser(admin.Token, cur, "op", "", "reset password", ip); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Login("op", "op password", ip); err == nil {
		t.Error("old password works after the reset")
	}
	v, err := m.Login("op", "reset password", ip)
	if err != nil || v.Role != RoleViewer {
		t.Fatalf("login after reset: %+v %v", v, err)
	}

	// The last administrator stays.
	if _, err := m.UpdateUser(admin.Token, cur, "admin", RoleOperator, "", ip); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("demoted the last admin: %v", err)
	}
	if err := m.DeleteUser(admin.Token, cur, "admin", ip); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("deleted the last admin: %v", err)
	}
	if err := m.DeleteUser(admin.Token, cur, "nobody", ip); !errors.Is(err, ErrNoUser) {
		t.Fatalf("deleted a missing user: %v", err)
	}
	if err := m.DeleteUser(admin.Token, cur, "op", ip); err != nil {
		t.Fatal(err)
	}
	if m.Session(v.Token) != nil {
		t.Error("deleted user's session survived")
	}
	if _, err := m.Login("op", "reset password", ip); err == nil {
		t.Error("deleted user can log in")
	}

	// A wrong username and a wrong password look the same.
	if _, err := m.Login("nobody", cur, ip); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("unknown user: %v", err)
	}
}

func TestDamagedUsersFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, usersFile), []byte(`{"users":[{"username":"a","role":"root","hash":"x","iter":1}]}`), 0600)
	if _, _, err := New(dir); err == nil || !strings.Contains(err.Error(), "-reset-password") {
		t.Fatalf("damaged users file: %v", err)
	}
}

func TestDamagedAccountFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, accountFile), []byte("{"), 0600)
	if _, _, err := New(dir); err == nil || !strings.Contains(err.Error(), "-reset-password") {
		t.Fatalf("damaged account file: %v", err)
	}
}
