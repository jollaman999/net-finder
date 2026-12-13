package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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

	"golang.org/x/crypto/bcrypt"

	"net-finder/internal/db"
)

func init() { hashCost = bcrypt.MinCost }

// open starts a Manager on dir with a database of its own, as a fresh start
// of the server does.
func open(t *testing.T, dir string) (*Manager, string, error) {
	t.Helper()
	s, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return New(s, dir)
}

// storedHash is the password hash the users table holds for username.
func storedHash(t *testing.T, m *Manager, username string) string {
	t.Helper()
	var a account
	if err := m.db.Where("username = ?", username).First(&a).Error; err != nil {
		t.Fatalf("user %q in the table: %v", username, err)
	}
	return a.PasswordHash
}

// legacyUser is a user as users.json and account.json held them: a
// PBKDF2-SHA256 hash of password.
func legacyUser(username, role, password string) legacyAccount {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, password, salt, 1000, 32)
	if err != nil {
		panic(err)
	}
	return legacyAccount{
		Username: username,
		Role:     role,
		Salt:     base64.StdEncoding.EncodeToString(salt),
		Hash:     base64.StdEncoding.EncodeToString(key),
		Iter:     1000,
	}
}

func writeJSON(t *testing.T, path string, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	return b
}

func newTest(t *testing.T) (*Manager, string, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	m, p, err := open(t, dir)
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
	m2, _, err := open(t, dir)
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
	if h := storedHash(t, m, "admin"); !strings.HasPrefix(h, "$2") {
		t.Errorf("stored hash %q is not bcrypt", h)
	}
	if _, err := os.Stat(filepath.Join(dir, usersFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("users file written: %v", err)
	}
	if _, err := m.Login("", p, "192.0.2.3"); err == nil {
		t.Error("initial password still works after setup")
	}
	if _, err := m.Setup(ns.Token, "x", "another password"); !errors.Is(err, ErrNotSetup) {
		t.Errorf("second setup: %v", err)
	}

	// The account survives a restart.
	m2, pending, err := open(t, dir)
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
	m, s, now, _ := setUp(t)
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
	*now = now.Add(globalTriesPer)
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
	m2, pending, err := open(t, dir)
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

// A 4.x account.json becomes the administrator in the users table, once;
// the file is left as it was.
func TestAccountFileMoved(t *testing.T) {
	dir := t.TempDir()
	a := legacyUser("admin", "", "correct horse")
	// account.json as 4.x wrote it: no role.
	old := writeJSON(t, filepath.Join(dir, accountFile), struct {
		Username string `json:"username"`
		Salt     string `json:"salt"`
		Hash     string `json:"hash"`
		Iter     int    `json:"iter"`
	}{a.Username, a.Salt, a.Hash, a.Iter})

	m, pending, err := open(t, dir)
	if err != nil || pending != "" {
		t.Fatalf("New with account.json: %q %v", pending, err)
	}
	if got := m.Users(); !slices.Equal(got, []User{{"admin", RoleAdmin}}) {
		t.Fatalf("users = %v, want admin as an administrator", got)
	}
	if h := storedHash(t, m, "admin"); !strings.HasPrefix(h, pbkdf2Prefix) {
		t.Fatalf("moved hash %q", h)
	}
	s, err := m.Login("admin", "correct horse", "192.0.2.1")
	if err != nil || s.Role != RoleAdmin {
		t.Fatalf("moved account: %+v %v", s, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, accountFile)); err != nil || string(b) != string(old) {
		t.Errorf("account.json changed: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dir, usersFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("users.json written: %v", err)
	}

	// Renamed in the database, the account is not moved again at the next
	// start.
	if _, err := m.ChangeAccount(s.Token, "correct horse", "root", "new password", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	m2, _, err := open(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := m2.Users(); !slices.Equal(got, []User{{"root", RoleAdmin}}) {
		t.Fatalf("users after restart = %v, want root only", got)
	}
}

// The users of users.json move into the table with their roles, once. A
// login replaces the moved PBKDF2 hash with a bcrypt one.
func TestUsersFileMoved(t *testing.T) {
	dir := t.TempDir()
	long := strings.Repeat("p", 100)
	old := writeJSON(t, filepath.Join(dir, usersFile), usersDoc{Users: []*legacyAccount{
		new(legacyUser("admin", RoleAdmin, "correct horse")),
		new(legacyUser("op", RoleOperator, "op password")),
		new(legacyUser("long", RoleViewer, long)),
	}})
	// Even with account.json beside it, users.json is the one moved.
	writeJSON(t, filepath.Join(dir, accountFile), legacyUser("old", "", "old password"))

	m, pending, err := open(t, dir)
	if err != nil || pending != "" {
		t.Fatalf("New with users.json: %q %v", pending, err)
	}
	want := []User{{"admin", RoleAdmin}, {"op", RoleOperator}, {"long", RoleViewer}}
	if got := m.Users(); !slices.Equal(got, want) {
		t.Fatalf("users = %v, want %v", got, want)
	}
	if _, err := m.Login("op", "wrong password", "192.0.2.1"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("wrong password for a moved user: %v", err)
	}
	if h := storedHash(t, m, "op"); !strings.HasPrefix(h, pbkdf2Prefix) {
		t.Fatalf("a failed login replaced the hash: %q", h)
	}

	// Logins at once: each gets in, though one of them moves the hash
	// while the others check the old one.
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Go(func() {
			s, err := m.Login("op", "op password", fmt.Sprintf("192.0.2.%d", 10+i))
			if err == nil && s.Role != RoleOperator {
				err = fmt.Errorf("role %q", s.Role)
			}
			errs[i] = err
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("login %d of a moved user: %v", i, err)
		}
	}
	h := storedHash(t, m, "op")
	if !strings.HasPrefix(h, "$2") || bcrypt.CompareHashAndPassword([]byte(h), []byte("op password")) != nil {
		t.Fatalf("hash after login is not bcrypt of the password: %q", h)
	}
	if h := storedHash(t, m, "admin"); !strings.HasPrefix(h, pbkdf2Prefix) {
		t.Errorf("a user who did not log in got a new hash: %q", h)
	}

	// A password longer than bcrypt takes keeps working with PBKDF2.
	if _, err := m.Login("long", long, "192.0.2.20"); err != nil {
		t.Fatalf("long password: %v", err)
	}
	if h := storedHash(t, m, "long"); !strings.HasPrefix(h, pbkdf2Prefix) {
		t.Errorf("long password got hash %q", h)
	}

	if b, err := os.ReadFile(filepath.Join(dir, usersFile)); err != nil || string(b) != string(old) {
		t.Errorf("users.json changed: %q %v", b, err)
	}

	// The next start takes the users from the table and does not move the
	// file again, even after a user is deleted.
	admin, err := m.Login("admin", "correct horse", "192.0.2.21")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteUser(admin.Token, "correct horse", "long", "192.0.2.21"); err != nil {
		t.Fatal(err)
	}
	m2, _, err := open(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := m2.Users(); !slices.Equal(got, want[:2]) {
		t.Fatalf("users after restart = %v, want %v", got, want[:2])
	}
	if _, err := m2.Login("op", "op password", "192.0.2.22"); err != nil {
		t.Fatalf("login with the bcrypt hash after restart: %v", err)
	}
}

// A login that checked the PBKDF2 hash still gets in when another login
// moved that hash to bcrypt meanwhile; a password reset meanwhile keeps it
// out.
func TestLoginDuringHashUpgrade(t *testing.T) {
	dir := t.TempDir()
	writeJSON(t, filepath.Join(dir, usersFile), usersDoc{Users: []*legacyAccount{
		new(legacyUser("admin", RoleAdmin, "correct horse")),
		new(legacyUser("op", RoleOperator, "op password")),
	}})
	m, _, err := open(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	// Past the global threshold every login waits in m.sleep, after it has
	// looked up the user and before it checks the password.
	for i := range globalFails {
		now = now.Add(globalTriesPer)
		m.Login("nobody", "bad password", fmt.Sprintf("198.51.100.%d", i+1))
	}
	var meanwhile func()
	m.sleep = func(time.Duration) {
		if f := meanwhile; f != nil {
			meanwhile = nil
			f()
		}
	}

	meanwhile = func() {
		if _, err := m.Login("op", "op password", "192.0.2.31"); err != nil {
			t.Errorf("inner login: %v", err)
		}
		if h := storedHash(t, m, "op"); !strings.HasPrefix(h, "$2") {
			t.Errorf("inner login left hash %q", h)
		}
	}
	if _, err := m.Login("op", "op password", "192.0.2.30"); err != nil {
		t.Fatalf("login across the hash upgrade: %v", err)
	}

	admin, err := m.Login("admin", "correct horse", "192.0.2.32")
	if err != nil {
		t.Fatal(err)
	}
	meanwhile = func() {
		if _, err := m.UpdateUser(admin.Token, "correct horse", "op", "", "another password", "192.0.2.32"); err != nil {
			t.Errorf("reset: %v", err)
		}
	}
	if _, err := m.Login("op", "op password", "192.0.2.33"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("login across a password reset: %v", err)
	}
}

// bcrypt takes at most 72 bytes: a longer new password is refused, not cut
// short.
func TestPasswordTooLong(t *testing.T) {
	m, s, _, _ := setUp(t)
	const ip = "192.0.2.1"
	if _, err := m.AddUser(s.Token, "correct horse", "max", strings.Repeat("a", 72), RoleViewer, ip); err != nil {
		t.Fatalf("72-byte password: %v", err)
	}
	if _, err := m.AddUser(s.Token, "correct horse", "over", strings.Repeat("a", 73), RoleViewer, ip); err == nil {
		t.Fatal("73-byte password accepted")
	}
	want := []User{{"admin", RoleAdmin}, {"max", RoleViewer}}
	if got := m.Users(); !slices.Equal(got, want) {
		t.Fatalf("users = %v, want %v", got, want)
	}
}

func TestUserManagement(t *testing.T) {
	m, admin, now, _ := setUp(t)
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
	*now = now.Add(globalTriesPer)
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
	for _, doc := range []string{
		`{"users":[{"username":"a","role":"root","hash":"x","iter":1}]}`,
		`{"users":[{"username":"a","role":"admin","hash":"x","iter":1},{"username":"a","role":"viewer","hash":"y","iter":1}]}`,
		`{"users":`,
	} {
		os.WriteFile(filepath.Join(dir, usersFile), []byte(doc), 0600)
		if _, _, err := open(t, dir); err == nil || !strings.Contains(err.Error(), "-reset-password") {
			t.Fatalf("damaged users file %s: %v", doc, err)
		}
	}
	// Refused, the start did not fill the table: once the file is mended
	// its users are moved.
	writeJSON(t, filepath.Join(dir, usersFile), usersDoc{Users: []*legacyAccount{new(legacyUser("a", RoleAdmin, "a password"))}})
	m, _, err := open(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Users(); !slices.Equal(got, []User{{"a", RoleAdmin}}) {
		t.Fatalf("users after the repair = %v", got)
	}
}

func TestDamagedAccountFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, accountFile), []byte("{"), 0600)
	if _, _, err := open(t, dir); err == nil || !strings.Contains(err.Error(), "-reset-password") {
		t.Fatalf("damaged account file: %v", err)
	}
}

// The advice a damaged file gives works: with the file moved away, a reset
// password sets up an administrator.
func TestDamagedFileMovedAwayAndReset(t *testing.T) {
	dir := t.TempDir()
	up := filepath.Join(dir, "users.json")
	os.WriteFile(up, []byte(`{"users":`), 0600)
	store, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, _, err := New(store, dir); err == nil || !strings.Contains(err.Error(), "move it away") {
		t.Fatalf("damaged file: %v", err)
	}
	os.Rename(up, up+".damaged")
	if _, err := ResetPassword(dir); err != nil {
		t.Fatal(err)
	}
	m, pending, err := New(store, dir)
	if err != nil || pending == "" || !m.SetupPending() {
		t.Fatalf("after moving the file away and resetting: %q %v", pending, err)
	}
}

// A user's own login from an address clears only that user's failures: the
// guesses at another user's password from there keep counting.
func TestRateLimitOtherUserLogin(t *testing.T) {
	m, admin, _, _ := setUp(t)
	const ip = "192.0.2.90"
	m.sleep = func(time.Duration) {}
	if _, err := m.AddUser(admin.Token, "correct horse", "viewer", "viewer password", RoleViewer, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	guesses := 0
	for round := 0; round < 10; round++ {
		for range ipFreeFails - 1 {
			_, err := m.Login("admin", "guess", ip)
			if errors.Is(err, ErrRateLimited) {
				if guesses != ipFreeFails {
					t.Fatalf("locked after %d guesses, want %d", guesses, ipFreeFails)
				}
				if d := m.RetryAfter(ip); d != ipBaseLock {
					t.Errorf("retry after %v, want %v", d, ipBaseLock)
				}
				return
			}
			if !errors.Is(err, ErrBadCredentials) {
				t.Fatalf("guess %d: %v", guesses+1, err)
			}
			guesses++
		}
		if _, err := m.Login("viewer", "viewer password", ip); err != nil && !errors.Is(err, ErrRateLimited) {
			t.Fatalf("viewer login: %v", err)
		}
	}
	t.Fatalf("%d guesses at the admin password from one address and no lock", guesses)
}

// A request that passed the administrator check is refused, and writes
// nothing, when its actor is demoted or deleted while its password is being
// checked.
func TestUserChangeByActorChangedMeanwhile(t *testing.T) {
	const cur, ip = "correct horse", "192.0.2.1"
	cases := []struct {
		name      string
		meanwhile func(m *Manager, admin *Session) error
		do        func(m *Manager, bob *Session) error
		want      []User
	}{
		{"demoted, promotes self",
			func(m *Manager, admin *Session) error {
				_, err := m.UpdateUser(admin.Token, cur, "bob", RoleViewer, "", ip)
				return err
			},
			func(m *Manager, bob *Session) error {
				_, err := m.UpdateUser(bob.Token, "bob password", "bob", RoleAdmin, "", "192.0.2.2")
				return err
			},
			[]User{{"admin", RoleAdmin}, {"bob", RoleViewer}, {"carol", RoleViewer}}},
		{"deleted, adds an admin",
			func(m *Manager, admin *Session) error {
				return m.DeleteUser(admin.Token, cur, "bob", ip)
			},
			func(m *Manager, bob *Session) error {
				_, err := m.AddUser(bob.Token, "bob password", "eve", "eve password", RoleAdmin, "192.0.2.2")
				return err
			},
			[]User{{"admin", RoleAdmin}, {"carol", RoleViewer}}},
		{"demoted, deletes a user",
			func(m *Manager, admin *Session) error {
				_, err := m.UpdateUser(admin.Token, cur, "bob", RoleViewer, "", ip)
				return err
			},
			func(m *Manager, bob *Session) error {
				return m.DeleteUser(bob.Token, "bob password", "carol", "192.0.2.2")
			},
			[]User{{"admin", RoleAdmin}, {"bob", RoleViewer}, {"carol", RoleViewer}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, admin, now, _ := setUp(t)
			if _, err := m.AddUser(admin.Token, cur, "bob", "bob password", RoleAdmin, ip); err != nil {
				t.Fatal(err)
			}
			if _, err := m.AddUser(admin.Token, cur, "carol", "carol password", RoleViewer, ip); err != nil {
				t.Fatal(err)
			}
			bob, err := m.Login("bob", "bob password", "192.0.2.2")
			if err != nil {
				t.Fatal(err)
			}
			// Past the global threshold every check waits in m.sleep, after
			// the administrator check and before the password is checked.
			for i := range globalFails {
				*now = now.Add(globalTriesPer)
				m.Login("nobody", "bad password", fmt.Sprintf("198.51.100.%d", i+1))
			}
			var meanwhile func()
			m.sleep = func(time.Duration) {
				if f := meanwhile; f != nil {
					meanwhile = nil
					f()
				}
			}
			meanwhile = func() {
				if err := c.meanwhile(m, admin); err != nil {
					t.Errorf("meanwhile: %v", err)
				}
			}
			if err := c.do(m, bob); !errors.Is(err, ErrForbidden) && !errors.Is(err, ErrNotSetup) {
				t.Errorf("request of a changed actor: %v", err)
			}
			if got := m.Users(); !slices.Equal(got, c.want) {
				t.Errorf("users = %v, want %v", got, c.want)
			}
			var n int64
			if err := m.db.Model(&account{}).Count(&n).Error; err != nil || int(n) != len(c.want) {
				t.Errorf("%d users in the table (%v), want %d", n, err, len(c.want))
			}
		})
	}
}

// Sessions left without a logout go when a new one is opened.
func TestAbandonedSessionsPruned(t *testing.T) {
	m, s, now, _ := setUp(t)
	idle, err := m.Login("admin", "correct horse", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(sessionIdle - time.Hour)
	if m.Session(s.Token) == nil {
		t.Fatal("session expired early")
	}
	*now = now.Add(2 * time.Hour) // idle past sessionIdle, s used an hour ago
	fresh, err := m.Login("admin", "correct horse", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	_, idleKept := m.sessions[idle.Token]
	_, sKept := m.sessions[s.Token]
	_, freshKept := m.sessions[fresh.Token]
	m.mu.Unlock()
	if idleKept || !sKept || !freshKept {
		t.Errorf("after a new login: idle kept %v, used kept %v, new kept %v; want false, true, true", idleKept, sKept, freshKept)
	}
}

// Attempts from many addresses together reach the password check at most
// globalTries times per globalTriesPer. The rest are refused unchecked, with
// a wait that ends when the window has room again, and count against no
// address.
func TestRateLimitAllAddresses(t *testing.T) {
	m, _, now, _ := setUp(t)
	m.sleep = func(time.Duration) {}
	*now = now.Add(globalTriesPer)
	var checked, refused int
	addr := func(i int) string {
		if i%2 == 0 {
			return fmt.Sprintf("198.51.100.%d", i/2+1)
		}
		return fmt.Sprintf("2001:db8:%x::1", i)
	}
	for i := range 100 {
		switch _, err := m.Login("admin", "bad", addr(i)); {
		case errors.Is(err, ErrBadCredentials):
			checked++
		case errors.Is(err, ErrRateLimited):
			refused++
			if d := m.RetryAfter(addr(i)); d != globalTriesPer {
				t.Fatalf("attempt %d: retry after %v, want %v", i+1, d, globalTriesPer)
			}
		default:
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	if checked != globalTries || refused != 100-globalTries {
		t.Fatalf("%d checked, %d refused in one instant; want %d checked", checked, refused, globalTries)
	}

	// A right password is refused unchecked too while the window is full.
	if _, err := m.Login("admin", "correct horse", "192.0.2.80"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("right password with the window full: %v", err)
	}
	*now = now.Add(globalTriesPer / 2)
	if d := m.RetryAfter("192.0.2.80"); d != globalTriesPer/2 {
		t.Errorf("retry after %v half way, want %v", d, globalTriesPer/2)
	}

	// The window has room again once the oldest attempts leave it, and a
	// refused address has no failure to its name.
	*now = now.Add(globalTriesPer / 2)
	if d := m.RetryAfter("192.0.2.80"); d != 0 {
		t.Errorf("retry after %v past the window", d)
	}
	for i := globalTries; i < 100; i++ {
		if s := m.limit.ips[limitKey(addr(i))]; s != nil {
			t.Fatalf("refused address %s counted %d failures", addr(i), s.fails)
		}
	}
	if _, err := m.Login("admin", "correct horse", "192.0.2.80"); err != nil {
		t.Fatalf("right password after the window: %v", err)
	}

	// Spread out to the allowed rate, nothing is refused.
	for i := range 3 * globalTries {
		*now = now.Add(globalTriesPer / globalTries)
		if _, err := m.Login("admin", "bad", fmt.Sprintf("203.0.113.%d", i+1)); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("attempt %d at the allowed rate: %v", i+1, err)
		}
	}
}

// IPv6 addresses count and lock by /64, so changing the low bits does not
// get more guesses. IPv4 addresses still count one by one, and other
// spellings of an address count as that address.
func TestRateLimitIPv6Prefix(t *testing.T) {
	m, _, now, _ := setUp(t)
	m.sleep = func(time.Duration) {}
	for i := range ipFreeFails {
		*now = now.Add(time.Second)
		ip := fmt.Sprintf("2001:db8:1:2::%x", i+1)
		if _, err := m.Login("admin", "bad", ip); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("try %d from %s: %v", i+1, ip, err)
		}
	}
	for _, ip := range []string{"2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:DB8:1:2:0::77", "2001:db8:1:2::1%eth0"} {
		if _, err := m.Login("admin", "correct horse", ip); !errors.Is(err, ErrRateLimited) {
			t.Errorf("%s in the locked /64: %v", ip, err)
		}
		if d := m.RetryAfter(ip); d != ipBaseLock {
			t.Errorf("%s: retry after %v, want %v", ip, d, ipBaseLock)
		}
	}
	if _, err := m.Login("admin", "correct horse", "2001:db8:1:3::1"); err != nil {
		t.Fatalf("next /64: %v", err)
	}

	// A right password from the /64 once the lock is over clears it.
	*now = now.Add(ipBaseLock)
	if _, err := m.Login("admin", "correct horse", "2001:db8:1:2::abcd"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.limit.ips[limitKey("2001:db8:1:2::1")]; ok {
		t.Error("the /64 is still remembered after a success")
	}

	for i := range ipFreeFails {
		*now = now.Add(time.Second)
		if _, err := m.Login("admin", "bad", "192.0.2.50"); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("try %d: %v", i+1, err)
		}
	}
	for _, ip := range []string{"192.0.2.50", "::ffff:192.0.2.50"} {
		if _, err := m.Login("admin", "correct horse", ip); !errors.Is(err, ErrRateLimited) {
			t.Errorf("%s: %v", ip, err)
		}
	}
	if _, err := m.Login("admin", "correct horse", "192.0.2.51"); err != nil {
		t.Fatalf("the next IPv4 address: %v", err)
	}
}

func TestLimitKey(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"192.0.2.7", "192.0.2.7"},
		{"::ffff:192.0.2.7", "192.0.2.7"},
		{"2001:db8:a:b:c:d:e:f", "2001:db8:a:b::/64"},
		{"2001:DB8:A:B::1", "2001:db8:a:b::/64"},
		{"fe80::1%eth0", "fe80::/64"},
		{"not an address", "not an address"},
		{"", ""},
	} {
		if got := limitKey(c.in); got != c.want {
			t.Errorf("limitKey(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
