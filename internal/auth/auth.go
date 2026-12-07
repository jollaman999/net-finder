// Package auth keeps the web UI's users, their roles, the sessions and the
// login rate limit.
//
// Until a user exists the server holds a random initial password in a file
// only root can read. Logging in with it (the username left empty) opens a
// setup session that can do nothing but choose an administrator's username
// and password; saving them deletes the file. -reset-password writes a new
// initial password the same way while keeping the other users, so a lost
// administrator password can be replaced.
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
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	usersFile       = "users.json"
	accountFile     = "account.json" // the single account of 4.x, moved into usersFile
	initialPassFile = "initial-password"

	hashKeyLen  = 32
	saltLen     = 16
	initPassLen = 32

	sessionIdle = 12 * time.Hour
	sessionMax  = 7 * 24 * time.Hour

	minPassLen = 8
	maxPassLen = 128
	maxUserLen = 64
	maxUsers   = 100
)

// Roles. An admin may do everything; an operator may also run scans, switch
// the IP mode and manage the alert rules; a viewer may only look.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
)

// ValidRole reports whether r is one of the roles.
func ValidRole(r string) bool {
	return r == RoleAdmin || r == RoleOperator || r == RoleViewer
}

// hashIter is the PBKDF2-SHA256 iteration count for new hashes (OWASP's
// figure for SHA-256). A variable so tests can make it cheap.
var hashIter = 600_000

var (
	ErrBadCredentials = errors.New("invalid username or password")
	ErrRateLimited    = errors.New("too many failed logins, try again later")
	ErrNotSetup       = errors.New("this session can only finish the account setup")
	ErrBadInput       = errors.New("invalid input")
	ErrForbidden      = errors.New("forbidden")
	ErrNoUser         = errors.New("no such user")
	ErrUserExists     = errors.New("a user with that name already exists")
	ErrLastAdmin      = errors.New("there must be at least one administrator left")
)

// account is one user in users.json.
type account struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	Salt     string `json:"salt"`
	Hash     string `json:"hash"`
	Iter     int    `json:"iter"`
}

// usersDoc is users.json.
type usersDoc struct {
	Users []*account `json:"users"`
}

// User is a user as the API hands it out.
type User struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

// Session is what a valid session cookie stands for.
type Session struct {
	Token    string
	CSRF     string
	Username string
	Role     string
	// Setup marks a session opened with the initial password: it may only
	// finish the setup.
	Setup    bool
	created  time.Time
	lastSeen time.Time
}

// Manager holds the users and the sessions. All methods are safe for
// concurrent use.
type Manager struct {
	dir string

	mu       sync.Mutex
	users    []*account
	initPass string
	sessions map[string]*Session
	limit    *limiter
	// dummy is hashed against when a login names no user, so the time taken
	// does not tell whether the username exists.
	dummy *account

	// hashSlots bounds how many password hashes run at once: each takes a
	// good fraction of a second of CPU, and login is open to anyone.
	hashSlots chan struct{}
	now       func() time.Time
	sleep     func(time.Duration)
}

// New loads the users from dir. A 4.x account.json is moved into users.json
// as an administrator (account.json is left in place). With no user yet, or
// after -reset-password, the initial password file is read or created and
// its path returned, so the caller can tell the operator where it is.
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
	users, err := loadUsers(dir)
	if err != nil {
		return nil, "", err
	}
	m.users = users
	salt := make([]byte, saltLen)
	rand.Read(salt)
	m.dummy = &account{Salt: base64.StdEncoding.EncodeToString(salt), Hash: base64.StdEncoding.EncodeToString(make([]byte, hashKeyLen)), Iter: hashIter}

	// Keep the initial password across restarts, so the one in the file is
	// always the one that works.
	p := filepath.Join(dir, initialPassFile)
	if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) >= minPassLen {
		m.initPass = strings.TrimSpace(string(b))
		return m, p, nil
	}
	if len(users) > 0 {
		return m, "", nil
	}
	pass, err := writeInitialPassword(dir)
	if err != nil {
		return nil, "", err
	}
	m.initPass = pass
	return m, p, nil
}

// loadUsers reads users.json, or moves a 4.x account.json into it.
func loadUsers(dir string) ([]*account, error) {
	up := filepath.Join(dir, usersFile)
	b, err := os.ReadFile(up)
	switch {
	case err == nil:
		var d usersDoc
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, fmt.Errorf("%s is damaged: %v", up, err)
		}
		for _, a := range d.Users {
			if a == nil || a.Username == "" || a.Hash == "" || a.Iter <= 0 || !ValidRole(a.Role) {
				return nil, fmt.Errorf("%s is damaged; run with -reset-password to set up an administrator", up)
			}
		}
		return d.Users, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	ap := filepath.Join(dir, accountFile)
	b, err = os.ReadFile(ap)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var a account
	if err := json.Unmarshal(b, &a); err != nil || a.Username == "" || a.Hash == "" || a.Iter <= 0 {
		return nil, fmt.Errorf("%s is damaged; run with -reset-password to start over", ap)
	}
	a.Role = RoleAdmin
	users := []*account{&a}
	if err := saveUsers(dir, users); err != nil {
		return nil, err
	}
	return users, nil
}

func saveUsers(dir string, users []*account) error {
	b, err := json.MarshalIndent(usersDoc{Users: users}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, usersFile), b)
}

// ResetPassword writes a fresh initial password file and returns its path.
// The users are kept: logging in with the new password lets one choose an
// administrator's username and password. The running server keeps its own
// state; this is for the -reset-password command line, run while the
// server is stopped.
func ResetPassword(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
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

// SetupPending reports whether the initial password works: no user has
// been set up yet, or -reset-password was run.
func (m *Manager) SetupPending() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.initPass != ""
}

// Login checks the credentials from ip and opens a session. With no user
// yet the username is ignored and the password must be the initial one;
// after -reset-password the initial password works with the username left
// empty.
func (m *Manager) Login(username, password, ip string) (*Session, error) {
	now := m.now()
	m.mu.Lock()
	try, allowed := m.limit.reserve(ip, now)
	if !allowed {
		m.mu.Unlock()
		return nil, ErrRateLimited
	}
	initPass := m.initPass
	setup := initPass != "" && (len(m.users) == 0 || username == "")
	acct := m.userLocked(username)
	m.mu.Unlock()
	m.slowDown(try)

	var ok bool
	if setup {
		ok = subtle.ConstantTimeCompare([]byte(password), []byte(initPass)) == 1
	} else {
		// Hash even when the username is wrong, so the time taken does not
		// tell which part was wrong.
		target := acct
		if target == nil {
			target = m.dummy
		}
		ok = m.verify(target, password) && acct != nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !ok {
		m.limit.failed(try, m.now())
		return nil, ErrBadCredentials
	}
	m.limit.passed(try)
	m.limit.succeed(ip)
	// The user may have changed while the hash ran.
	if !setup && m.userLocked(username) != acct {
		return nil, ErrBadCredentials
	}
	if setup && m.initPass != initPass {
		return nil, ErrBadCredentials
	}
	s := m.newSessionLocked(now)
	s.Setup = setup
	if !setup {
		s.Username, s.Role = acct.Username, acct.Role
	}
	return s, nil
}

func (m *Manager) userLocked(username string) *account {
	for _, a := range m.users {
		if a.Username == username {
			return a
		}
	}
	return nil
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

// Setup saves an administrator from a setup session: a new user, or a new
// password and the admin role for a user of that name. The initial password
// file is deleted and every other session ends; the caller's turns into an
// ordinary one.
func (m *Manager) Setup(token, username, password string) (*Session, error) {
	username = strings.TrimSpace(username)
	if err := checkCredentials(username, password); err != nil {
		return nil, err
	}
	m.mu.Lock()
	s := m.sessions[token]
	if s == nil || !s.Setup || m.initPass == "" {
		m.mu.Unlock()
		return nil, ErrNotSetup
	}
	m.mu.Unlock()

	a, err := m.hash(username, password)
	if err != nil {
		return nil, err
	}
	a.Role = RoleAdmin

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.initPass == "" || m.sessions[token] == nil {
		return nil, ErrNotSetup
	}
	users := slices.Clone(m.users)
	if i := slices.IndexFunc(users, func(u *account) bool { return u.Username == username }); i >= 0 {
		users[i] = a
	} else {
		users = append(users, a)
	}
	if err := m.saveLocked(users); err != nil {
		return nil, err
	}
	if err := os.Remove(filepath.Join(m.dir, initialPassFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	m.initPass = ""
	clear(m.sessions)
	return m.openSessionLocked(a), nil
}

// ChangeAccount changes the session user's own username and password after
// checking the current password. The user's other sessions end.
func (m *Manager) ChangeAccount(token, current, username, password, ip string) (*Session, error) {
	username = strings.TrimSpace(username)
	if err := checkCredentials(username, password); err != nil {
		return nil, err
	}
	acct, err := m.checkCurrent(token, current, ip, false)
	if err != nil {
		return nil, err
	}
	a, err := m.hash(username, password)
	if err != nil {
		return nil, err
	}
	a.Role = acct.Role

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.userLocked(acct.Username) != acct || m.sessions[token] == nil {
		return nil, ErrBadCredentials
	}
	if username != acct.Username && m.userLocked(username) != nil {
		return nil, ErrUserExists
	}
	users := slices.Clone(m.users)
	users[slices.Index(users, acct)] = a
	if err := m.saveLocked(users); err != nil {
		return nil, err
	}
	m.endSessionsLocked(acct.Username)
	return m.openSessionLocked(a), nil
}

// VerifyPassword checks the session user's current password, before a
// change that needs it again. Failures count against ip's login rate limit.
func (m *Manager) VerifyPassword(token, password, ip string) error {
	_, err := m.checkCurrent(token, password, ip, false)
	return err
}

// checkCurrent checks password against the user behind token, who must be
// an administrator when admin is set, and returns that user.
func (m *Manager) checkCurrent(token, password, ip string, admin bool) (*account, error) {
	now := m.now()
	m.mu.Lock()
	s := m.sessions[token]
	if s == nil || s.Setup {
		m.mu.Unlock()
		return nil, ErrNotSetup
	}
	acct := m.userLocked(s.Username)
	if acct == nil {
		m.mu.Unlock()
		return nil, ErrNotSetup
	}
	if admin && acct.Role != RoleAdmin {
		m.mu.Unlock()
		return nil, ErrForbidden
	}
	// A stolen session must not be able to guess the password here either.
	try, allowed := m.limit.reserve(ip, now)
	if !allowed {
		m.mu.Unlock()
		return nil, ErrRateLimited
	}
	m.mu.Unlock()
	m.slowDown(try)

	ok := m.verify(acct, password)
	m.settle(try, ok)
	if !ok {
		return nil, ErrBadCredentials
	}
	return acct, nil
}

// Users lists the users.
func (m *Manager) Users() []User {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]User, len(m.users))
	for i, a := range m.users {
		out[i] = User{Username: a.Username, Role: a.Role}
	}
	return out
}

// AddUser adds a user, for an administrator who gives their current
// password.
func (m *Manager) AddUser(token, current, username, password, role, ip string) (User, error) {
	username = strings.TrimSpace(username)
	if err := checkCredentials(username, password); err != nil {
		return User{}, err
	}
	if !ValidRole(role) {
		return User{}, fmt.Errorf("%w: unknown role %q", ErrBadInput, role)
	}
	if _, err := m.checkCurrent(token, current, ip, true); err != nil {
		return User{}, err
	}
	a, err := m.hash(username, password)
	if err != nil {
		return User{}, err
	}
	a.Role = role

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.userLocked(username) != nil {
		return User{}, ErrUserExists
	}
	if len(m.users) >= maxUsers {
		return User{}, fmt.Errorf("%w: at most %d users", ErrBadInput, maxUsers)
	}
	if err := m.saveLocked(append(slices.Clone(m.users), a)); err != nil {
		return User{}, err
	}
	return User{Username: a.Username, Role: a.Role}, nil
}

// UpdateUser changes a user's role and/or sets a new password, for an
// administrator who gives their current password. An empty role or
// password leaves it as it is. The user's sessions end.
func (m *Manager) UpdateUser(token, current, username, role, password, ip string) (User, error) {
	if role != "" && !ValidRole(role) {
		return User{}, fmt.Errorf("%w: unknown role %q", ErrBadInput, role)
	}
	if password != "" {
		if err := checkCredentials(username, password); err != nil {
			return User{}, err
		}
	}
	if role == "" && password == "" {
		return User{}, fmt.Errorf("%w: nothing to change", ErrBadInput)
	}
	if _, err := m.checkCurrent(token, current, ip, true); err != nil {
		return User{}, err
	}
	var fresh *account
	if password != "" {
		var err error
		if fresh, err = m.hash(username, password); err != nil {
			return User{}, err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.userLocked(username)
	if old == nil {
		return User{}, ErrNoUser
	}
	a := *old
	if fresh != nil {
		a.Salt, a.Hash, a.Iter = fresh.Salt, fresh.Hash, fresh.Iter
	}
	if role != "" {
		a.Role = role
	}
	users := slices.Clone(m.users)
	users[slices.Index(users, old)] = &a
	if !hasAdmin(users) {
		return User{}, ErrLastAdmin
	}
	if err := m.saveLocked(users); err != nil {
		return User{}, err
	}
	m.endSessionsLocked(username)
	return User{Username: a.Username, Role: a.Role}, nil
}

// DeleteUser removes a user, for an administrator who gives their current
// password. The user's sessions end.
func (m *Manager) DeleteUser(token, current, username, ip string) error {
	if _, err := m.checkCurrent(token, current, ip, true); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.userLocked(username)
	if old == nil {
		return ErrNoUser
	}
	users := slices.DeleteFunc(slices.Clone(m.users), func(a *account) bool { return a == old })
	if !hasAdmin(users) {
		return ErrLastAdmin
	}
	if err := m.saveLocked(users); err != nil {
		return err
	}
	m.endSessionsLocked(username)
	return nil
}

func hasAdmin(users []*account) bool {
	return slices.ContainsFunc(users, func(a *account) bool { return a.Role == RoleAdmin })
}

func (m *Manager) saveLocked(users []*account) error {
	if err := saveUsers(m.dir, users); err != nil {
		return err
	}
	m.users = users
	return nil
}

// endSessionsLocked ends every session of username, so a token seen before
// a change to that user is worthless after it.
func (m *Manager) endSessionsLocked(username string) {
	for t, s := range m.sessions {
		if !s.Setup && s.Username == username {
			delete(m.sessions, t)
		}
	}
}

// openSessionLocked opens a session for a and returns a copy of it.
func (m *Manager) openSessionLocked(a *account) *Session {
	s := m.newSessionLocked(m.now())
	s.Username, s.Role = a.Username, a.Role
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
