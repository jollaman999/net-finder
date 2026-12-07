// Package auth keeps the web UI's single account, its sessions and the
// login rate limit.
//
// Until an account exists the server holds a random initial password in a
// file only root can read. Logging in with it opens a setup session that can
// do nothing but choose the real username and password; saving them deletes
// the file and ends every other session.
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	accountFile     = "account.json"
	initialPassFile = "initial-password"

	hashKeyLen  = 32
	saltLen     = 16
	initPassLen = 32

	sessionIdle = 12 * time.Hour
	sessionMax  = 7 * 24 * time.Hour

	minPassLen = 8
	maxPassLen = 128
	maxUserLen = 64
)

// hashIter is the PBKDF2-SHA256 iteration count for new hashes (OWASP's
// figure for SHA-256). A variable so tests can make it cheap.
var hashIter = 600_000

var (
	ErrBadCredentials = errors.New("invalid username or password")
	ErrRateLimited    = errors.New("too many failed logins, try again later")
	ErrNotSetup       = errors.New("this session can only finish the account setup")
	ErrBadInput       = errors.New("invalid input")
)

// account is account.json.
type account struct {
	Username string `json:"username"`
	Salt     string `json:"salt"`
	Hash     string `json:"hash"`
	Iter     int    `json:"iter"`
}

// Session is what a valid session cookie stands for.
type Session struct {
	Token    string
	CSRF     string
	Username string
	// Setup marks a session opened with the initial password: it may only
	// finish the setup.
	Setup    bool
	created  time.Time
	lastSeen time.Time
}

// Manager holds the account and the sessions. All methods are safe for
// concurrent use.
type Manager struct {
	dir string

	mu       sync.Mutex
	acct     *account
	initPass string
	sessions map[string]*Session
	limit    *limiter

	// hashSlots bounds how many password hashes run at once: each takes a
	// good fraction of a second of CPU, and login is open to anyone.
	hashSlots chan struct{}
	now       func() time.Time
	sleep     func(time.Duration)
}

// New loads the account from dir, or creates the initial password file when
// there is none yet. The returned string is the initial password file's path
// when setup is pending, so the caller can tell the operator where it is.
func New(dir string) (*Manager, string, error) {
	m := &Manager{
		dir:       dir,
		sessions:  make(map[string]*Session),
		limit:     newLimiter(),
		hashSlots: make(chan struct{}, 2),
		now:       time.Now,
		sleep:     time.Sleep,
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, "", err
	}
	b, err := os.ReadFile(filepath.Join(dir, accountFile))
	switch {
	case err == nil:
		var a account
		if err := json.Unmarshal(b, &a); err != nil || a.Username == "" || a.Hash == "" || a.Iter <= 0 {
			return nil, "", fmt.Errorf("%s is damaged; run with -reset-password to start over", filepath.Join(dir, accountFile))
		}
		m.acct = &a
		return m, "", nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, "", err
	}
	// No account: keep the initial password across restarts, so the one in
	// the file is always the one that works.
	p := filepath.Join(dir, initialPassFile)
	if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) >= minPassLen {
		m.initPass = strings.TrimSpace(string(b))
		return m, p, nil
	}
	pass, err := writeInitialPassword(dir)
	if err != nil {
		return nil, "", err
	}
	m.initPass = pass
	return m, p, nil
}

// ResetPassword removes the account and writes a fresh initial password
// file, returning its path. The running server keeps its own state; this is
// for the -reset-password command line, run while the server is stopped.
func ResetPassword(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if err := os.Remove(filepath.Join(dir, accountFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if _, err := writeInitialPassword(dir); err != nil {
		return "", err
	}
	return filepath.Join(dir, initialPassFile), nil
}

func writeInitialPassword(dir string) (string, error) {
	// rand.Text gives 26 base32 characters (A-Z, 2-7), 5 random bits each.
	pass := (rand.Text() + rand.Text())[:initPassLen]
	if err := writeFileAtomic(filepath.Join(dir, initialPassFile), []byte(pass+"\n")); err != nil {
		return "", err
	}
	return pass, nil
}

// writeFileAtomic writes data to path with mode 0600 through a temporary
// file and a rename, so a crash leaves either the old file or the new one.
func writeFileAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// SetupPending reports whether no account has been set up yet.
func (m *Manager) SetupPending() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.acct == nil
}

// Login checks the credentials from ip and opens a session. While setup is
// pending the username is ignored and the password must be the initial one.
func (m *Manager) Login(username, password, ip string) (*Session, error) {
	now := m.now()
	m.mu.Lock()
	try, allowed := m.limit.reserve(ip, now)
	if !allowed {
		m.mu.Unlock()
		return nil, ErrRateLimited
	}
	acct, initPass := m.acct, m.initPass
	m.mu.Unlock()
	m.slowDown(try)

	var ok, setup bool
	if acct == nil {
		ok = initPass != "" && subtle.ConstantTimeCompare([]byte(password), []byte(initPass)) == 1
		setup = true
	} else {
		// Hash even when the username is wrong, so the time taken does not
		// tell which part was wrong.
		ok = m.verify(acct, password)
		ok = subtle.ConstantTimeCompare([]byte(username), []byte(acct.Username)) == 1 && ok
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !ok {
		m.limit.failed(try, m.now())
		return nil, ErrBadCredentials
	}
	m.limit.passed(try)
	m.limit.succeed(ip)
	// The account may have changed while the hash ran.
	if m.acct != acct {
		return nil, ErrBadCredentials
	}
	s := m.newSessionLocked(now)
	s.Setup = setup
	if acct != nil {
		s.Username = acct.Username
	}
	return s, nil
}

// slowDown makes an attempt past the global threshold wait, without holding
// the lock.
func (m *Manager) slowDown(try *attempt) {
	if try.slow {
		m.sleep(globalDelay)
	}
}

// settle records how an attempt reserved without the lock held came out.
func (m *Manager) settle(try *attempt, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ok {
		m.limit.passed(try)
	} else {
		m.limit.failed(try, m.now())
	}
}

func (m *Manager) verify(a *account, password string) bool {
	salt, err1 := base64.StdEncoding.DecodeString(a.Salt)
	want, err2 := base64.StdEncoding.DecodeString(a.Hash)
	if err1 != nil || err2 != nil {
		return false
	}
	m.hashSlots <- struct{}{}
	got, err := pbkdf2.Key(sha256.New, password, salt, a.Iter, len(want))
	<-m.hashSlots
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func (m *Manager) hash(username, password string) (*account, error) {
	salt := make([]byte, saltLen)
	rand.Read(salt)
	m.hashSlots <- struct{}{}
	key, err := pbkdf2.Key(sha256.New, password, salt, hashIter, hashKeyLen)
	<-m.hashSlots
	if err != nil {
		return nil, err
	}
	return &account{
		Username: username,
		Salt:     base64.StdEncoding.EncodeToString(salt),
		Hash:     base64.StdEncoding.EncodeToString(key),
		Iter:     hashIter,
	}, nil
}

func (m *Manager) newSessionLocked(now time.Time) *Session {
	s := &Session{Token: rand.Text() + rand.Text(), CSRF: rand.Text() + rand.Text(), created: now, lastSeen: now}
	m.sessions[s.Token] = s
	return s
}

// Session returns the live session for token and marks it used, or nil.
func (m *Manager) Session(token string) *Session {
	if token == "" {
		return nil
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[token]
	if s == nil {
		return nil
	}
	if now.Sub(s.lastSeen) > sessionIdle || now.Sub(s.created) > sessionMax {
		delete(m.sessions, token)
		return nil
	}
	s.lastSeen = now
	c := *s
	return &c
}

// Logout ends the session.
func (m *Manager) Logout(token string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, token)
}

// Setup saves the first account from a setup session. Every other session
// ends; the caller's turns into an ordinary one.
func (m *Manager) Setup(token, username, password string) (*Session, error) {
	username = strings.TrimSpace(username)
	if err := checkCredentials(username, password); err != nil {
		return nil, err
	}
	m.mu.Lock()
	s := m.sessions[token]
	if s == nil || !s.Setup || m.acct != nil {
		m.mu.Unlock()
		return nil, ErrNotSetup
	}
	m.mu.Unlock()

	a, err := m.hash(username, password)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.acct != nil || m.sessions[token] == nil {
		return nil, ErrNotSetup
	}
	if err := m.saveLocked(a); err != nil {
		return nil, err
	}
	if err := os.Remove(filepath.Join(m.dir, initialPassFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	m.initPass = ""
	return m.restartSessionsLocked(username), nil
}

// ChangeAccount changes the username and password after checking the
// current password. Every other session ends.
func (m *Manager) ChangeAccount(token, current, username, password, ip string) (*Session, error) {
	username = strings.TrimSpace(username)
	if err := checkCredentials(username, password); err != nil {
		return nil, err
	}
	now := m.now()
	m.mu.Lock()
	s := m.sessions[token]
	acct := m.acct
	if s == nil || s.Setup || acct == nil {
		m.mu.Unlock()
		return nil, ErrNotSetup
	}
	// A stolen session must not be able to guess the password here either.
	try, allowed := m.limit.reserve(ip, now)
	if !allowed {
		m.mu.Unlock()
		return nil, ErrRateLimited
	}
	m.mu.Unlock()
	m.slowDown(try)

	ok := m.verify(acct, current)
	m.settle(try, ok)
	if !ok {
		return nil, ErrBadCredentials
	}
	a, err := m.hash(username, password)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.acct != acct || m.sessions[token] == nil {
		return nil, ErrBadCredentials
	}
	if err := m.saveLocked(a); err != nil {
		return nil, err
	}
	return m.restartSessionsLocked(username), nil
}

// VerifyPassword checks the account's current password for the session
// behind token, before a change that needs it again. Failures count
// against ip's login rate limit.
func (m *Manager) VerifyPassword(token, password, ip string) error {
	now := m.now()
	m.mu.Lock()
	s := m.sessions[token]
	acct := m.acct
	if s == nil || s.Setup || acct == nil {
		m.mu.Unlock()
		return ErrNotSetup
	}
	try, allowed := m.limit.reserve(ip, now)
	if !allowed {
		m.mu.Unlock()
		return ErrRateLimited
	}
	m.mu.Unlock()
	m.slowDown(try)

	ok := m.verify(acct, password)
	m.settle(try, ok)
	if !ok {
		return ErrBadCredentials
	}
	return nil
}

func (m *Manager) saveLocked(a *account) error {
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(m.dir, accountFile), b); err != nil {
		return err
	}
	m.acct = a
	return nil
}

// restartSessionsLocked drops every session and opens a fresh one for the
// caller, so a token seen before the change is worthless after it.
func (m *Manager) restartSessionsLocked(username string) *Session {
	clear(m.sessions)
	s := m.newSessionLocked(m.now())
	s.Username = username
	c := *s
	return &c
}

func checkCredentials(username, password string) error {
	if username == "" || len(username) > maxUserLen || !utf8.ValidString(username) {
		return fmt.Errorf("%w: username must be 1-%d characters", ErrBadInput, maxUserLen)
	}
	for _, r := range username {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%w: username has a control character", ErrBadInput)
		}
	}
	if n := utf8.RuneCountInString(password); n < minPassLen || len(password) > maxPassLen {
		return fmt.Errorf("%w: password must be %d-%d characters", ErrBadInput, minPassLen, maxPassLen)
	}
	return nil
}
