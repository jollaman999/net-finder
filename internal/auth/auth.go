// Package auth keeps the web UI's users, their roles, the sessions and the
// login rate limit. The users live in the SQLite database; the sessions are
// kept in memory only.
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
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"net-finder/internal/db"
	"net-finder/internal/logx"
)

const (
	usersFile       = "users.json"   // the users before the database, moved into it
	accountFile     = "account.json" // the single account of 4.x, moved into it
	initialPassFile = "initial-password"

	initPassLen = 32

	sessionIdle = 12 * time.Hour
	sessionMax  = 7 * 24 * time.Hour

	minPassLen = 8
	maxPassLen = 72 // bytes: bcrypt reads no further
	maxUserLen = 64
	maxUsers   = 100

	// pbkdf2Prefix starts a hash moved from users.json or account.json:
	// pbkdf2-sha256$<iterations>$<salt base64>$<hash base64>. Such a hash is
	// replaced with a bcrypt one at the user's next login.
	pbkdf2Prefix = "pbkdf2-sha256$"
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

// hashCost is the bcrypt cost for new hashes. A variable so tests can make
// it cheap.
var hashCost = bcrypt.DefaultCost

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

// account is one row of the users table.
type account struct {
	ID           uint   `gorm:"primaryKey"`
	Username     string `gorm:"uniqueIndex;not null"`
	Role         string `gorm:"not null"`
	PasswordHash string `gorm:"not null"`
	CreatedAt    time.Time
	UpdatedAt    time.Time

	// prev is the account this one replaced when a login only moved its
	// hash to bcrypt: the user and the password are the same.
	prev *account
}

func (account) TableName() string { return "users" }

// legacyAccount is one user in users.json, or the account in account.json
// (which has no role).
type legacyAccount struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	Salt     string `json:"salt"`
	Hash     string `json:"hash"`
	Iter     int    `json:"iter"`
}

// usersDoc is users.json.
type usersDoc struct {
	Users []*legacyAccount `json:"users"`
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
	db  *gorm.DB

	mu sync.Mutex
	// users mirrors the users table, oldest first. An entry is never
	// changed in place: a change puts a new one in its place.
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

// New loads the users from the database. When the users table is empty the
// users of users.json, or else the account of a 4.x account.json (as an
// administrator), are moved into it; the files are left in place. With no
// user yet, or after -reset-password, the initial password file in dir is
// read or created and its path returned, so the caller can tell the
// operator where it is.
func New(store *db.Store, dir string) (*Manager, string, error) {
	m := &Manager{
		dir:       dir,
		db:        store.DB,
		sessions:  make(map[string]*Session),
		limit:     newLimiter(),
		hashSlots: make(chan struct{}, 2),
		now:       time.Now,
		sleep:     time.Sleep,
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, "", err
	}
	if err := m.db.AutoMigrate(&account{}); err != nil {
		return nil, "", fmt.Errorf("failed to prepare the users table: %w", err)
	}
	if err := importLegacy(m.db, dir); err != nil {
		return nil, "", err
	}
	if err := m.db.Order("id").Find(&m.users).Error; err != nil {
		return nil, "", fmt.Errorf("failed to read the users: %w", err)
	}
	dummy, err := bcrypt.GenerateFromPassword([]byte(rand.Text()), hashCost)
	if err != nil {
		return nil, "", err
	}
	m.dummy = &account{PasswordHash: string(dummy)}

	// Keep the initial password across restarts, so the one in the file is
	// always the one that works.
	p := filepath.Join(dir, initialPassFile)
	if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) >= minPassLen {
		m.initPass = strings.TrimSpace(string(b))
		return m, p, nil
	}
	if len(m.users) > 0 {
		return m, "", nil
	}
	pass, err := writeInitialPassword(dir)
	if err != nil {
		return nil, "", err
	}
	m.initPass = pass
	return m, p, nil
}

// importLegacy moves the users of users.json, or the 4.x account.json, into
// an empty users table. A damaged file stops the start: going on would let
// the next setup fill the table, and the users in the file would never be
// moved.
func importLegacy(g *gorm.DB, dir string) error {
	var n int64
	if err := g.Model(&account{}).Count(&n).Error; err != nil {
		return fmt.Errorf("failed to count the users: %w", err)
	}
	if n > 0 {
		return nil
	}
	users, from, err := readLegacy(dir)
	if err != nil || len(users) == 0 {
		return err
	}
	if err := g.Create(&users).Error; err != nil {
		return fmt.Errorf("failed to move the users of %s into the database: %w", from, err)
	}
	logx.Infof("Moved %d user(s) from %s into the database; the file is left in place", len(users), from)
	return nil
}

// readLegacy reads users.json, or else account.json, and returns the users
// in it and the file they came from.
func readLegacy(dir string) ([]*account, string, error) {
	up := filepath.Join(dir, usersFile)
	b, err := os.ReadFile(up)
	switch {
	case err == nil:
		var d usersDoc
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, up, fmt.Errorf("%s is damaged (%v); fix it, or move it away and run with -reset-password to set up an administrator (its users are then lost)", up, err)
		}
		seen := make(map[string]bool)
		users := make([]*account, 0, len(d.Users))
		for _, a := range d.Users {
			if a == nil || a.Username == "" || a.Hash == "" || a.Iter <= 0 || !ValidRole(a.Role) || seen[a.Username] {
				return nil, up, fmt.Errorf("%s is damaged; fix it, or move it away and run with -reset-password to set up an administrator (its users are then lost)", up)
			}
			seen[a.Username] = true
			users = append(users, a.toAccount(a.Role))
		}
		return users, up, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, up, err
	}
	ap := filepath.Join(dir, accountFile)
	b, err = os.ReadFile(ap)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ap, nil
	}
	if err != nil {
		return nil, ap, err
	}
	var a legacyAccount
	if err := json.Unmarshal(b, &a); err != nil || a.Username == "" || a.Hash == "" || a.Iter <= 0 {
		return nil, ap, fmt.Errorf("%s is damaged; fix it, or move it away and run with -reset-password to start over", ap)
	}
	return []*account{a.toAccount(RoleAdmin)}, ap, nil
}

func (a *legacyAccount) toAccount(role string) *account {
	return &account{
		Username:     a.Username,
		Role:         role,
		PasswordHash: fmt.Sprintf("%s%d$%s$%s", pbkdf2Prefix, a.Iter, a.Salt, a.Hash),
	}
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
// empty. A user whose hash was moved from the old files gets a bcrypt hash
// on a successful login.
func (m *Manager) Login(username, password, ip string) (*Session, error) {
	now := m.now()
	m.mu.Lock()
	initPass := m.initPass
	setup := initPass != "" && (len(m.users) == 0 || username == "")
	// Failures count per username, so a login clears only the guesses at its
	// own password. Guesses at the initial password count as one, whatever
	// username came with them.
	key := username
	if setup {
		key = ""
	}
	try, allowed := m.limit.reserve(ip, key, now)
	if !allowed {
		m.mu.Unlock()
		return nil, ErrRateLimited
	}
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
	if !ok {
		m.limit.failed(try, m.now())
		m.mu.Unlock()
		return nil, ErrBadCredentials
	}
	m.limit.passed(try)
	m.limit.succeed(ip, key)
	// The user may have changed while the hash ran.
	if !setup && !sameUser(m.userLocked(username), acct) {
		m.mu.Unlock()
		return nil, ErrBadCredentials
	}
	if setup && m.initPass != initPass {
		m.mu.Unlock()
		return nil, ErrBadCredentials
	}
	s := m.newSessionLocked(now)
	s.Setup = setup
	if !setup {
		s.Username, s.Role = acct.Username, acct.Role
	}
	c := *s
	m.mu.Unlock()

	if !setup && strings.HasPrefix(acct.PasswordHash, pbkdf2Prefix) {
		m.upgradeHash(acct, password)
	}
	return &c, nil
}

// upgradeHash replaces acct's PBKDF2 hash with a bcrypt one of password,
// which was just found to be right, unless acct changed in the meantime. A
// password longer than bcrypt takes keeps its PBKDF2 hash. A failure is
// logged: the login itself has succeeded.
func (m *Manager) upgradeHash(acct *account, password string) {
	h, err := m.hash(password)
	if errors.Is(err, bcrypt.ErrPasswordTooLong) {
		return
	}
	if err != nil {
		logx.Warnf("Moving the password of user %q to bcrypt failed: %v", acct.Username, err)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.userLocked(acct.Username) != acct {
		return
	}
	res := m.db.Model(&account{}).Where("id = ? AND password_hash = ?", acct.ID, acct.PasswordHash).Update("password_hash", h)
	if res.Error != nil {
		logx.Warnf("Moving the password of user %q to bcrypt failed: %v", acct.Username, res.Error)
		return
	}
	if res.RowsAffected != 1 {
		return
	}
	a := *acct
	a.PasswordHash, a.prev = h, acct
	m.replaceLocked(acct, &a)
}

func (m *Manager) userLocked(username string) *account {
	for _, a := range m.users {
		if a.Username == username {
			return a
		}
	}
	return nil
}

// sameUser reports whether cur is still acct: the same entry, or one that
// only moved acct's hash to bcrypt.
func sameUser(cur, acct *account) bool {
	return cur != nil && (cur == acct || cur.prev == acct)
}

func (m *Manager) replaceLocked(old, a *account) {
	users := slices.Clone(m.users)
	users[slices.Index(users, old)] = a
	m.users = users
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
	m.hashSlots <- struct{}{}
	defer func() { <-m.hashSlots }()
	if rest, ok := strings.CutPrefix(a.PasswordHash, pbkdf2Prefix); ok {
		return verifyPBKDF2(rest, password)
	}
	return bcrypt.CompareHashAndPassword([]byte(a.PasswordHash), []byte(password)) == nil
}

// verifyPBKDF2 checks password against "<iterations>$<salt>$<hash>".
func verifyPBKDF2(h, password string) bool {
	parts := strings.Split(h, "$")
	if len(parts) != 3 {
		return false
	}
	iter, err := strconv.Atoi(parts[0])
	if err != nil || iter <= 0 {
		return false
	}
	salt, err1 := base64.StdEncoding.DecodeString(parts[1])
	want, err2 := base64.StdEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func (m *Manager) hash(password string) (string, error) {
	m.hashSlots <- struct{}{}
	h, err := bcrypt.GenerateFromPassword([]byte(password), hashCost)
	<-m.hashSlots
	if err != nil {
		return "", err
	}
	return string(h), nil
}

// newSessionLocked opens a session, first dropping the ones that expired
// without a logout.
func (m *Manager) newSessionLocked(now time.Time) *Session {
	for t, old := range m.sessions {
		if old.expired(now) {
			delete(m.sessions, t)
		}
	}
	s := &Session{Token: rand.Text() + rand.Text(), CSRF: rand.Text() + rand.Text(), created: now, lastSeen: now}
	m.sessions[s.Token] = s
	return s
}

func (s *Session) expired(now time.Time) bool {
	return now.Sub(s.lastSeen) > sessionIdle || now.Sub(s.created) > sessionMax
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
	if s.expired(now) {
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

	h, err := m.hash(password)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.initPass == "" || m.sessions[token] == nil {
		return nil, ErrNotSetup
	}
	old := m.userLocked(username)
	a := &account{Username: username, Role: RoleAdmin, PasswordHash: h}
	if old != nil {
		c := *old
		c.Role, c.PasswordHash, c.prev = RoleAdmin, h, nil
		a = &c
	}
	if err := m.db.Save(a).Error; err != nil {
		return nil, err
	}
	if old != nil {
		m.replaceLocked(old, a)
	} else {
		m.users = append(slices.Clone(m.users), a)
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
	h, err := m.hash(password)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.userLocked(acct.Username)
	if !sameUser(cur, acct) || m.sessions[token] == nil {
		return nil, ErrBadCredentials
	}
	if username != cur.Username && m.userLocked(username) != nil {
		return nil, ErrUserExists
	}
	a := *cur
	a.Username, a.PasswordHash, a.prev = username, h, nil
	if err := m.db.Save(&a).Error; err != nil {
		return nil, err
	}
	m.replaceLocked(cur, &a)
	m.endSessionsLocked(cur.Username)
	return m.openSessionLocked(&a), nil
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
	try, allowed := m.limit.reserve(ip, acct.Username, now)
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

// stillAdminLocked checks again, right before a write, that token is still
// actor's session and actor still an administrator: a change made while the
// password was being checked may have taken that away.
func (m *Manager) stillAdminLocked(token string, actor *account) error {
	s := m.sessions[token]
	if s == nil || s.Setup {
		return ErrNotSetup
	}
	cur := m.userLocked(s.Username)
	if cur == nil {
		return ErrNotSetup
	}
	if !sameUser(cur, actor) || cur.Role != RoleAdmin {
		return ErrForbidden
	}
	return nil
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
	actor, err := m.checkCurrent(token, current, ip, true)
	if err != nil {
		return User{}, err
	}
	h, err := m.hash(password)
	if err != nil {
		return User{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.stillAdminLocked(token, actor); err != nil {
		return User{}, err
	}
	if m.userLocked(username) != nil {
		return User{}, ErrUserExists
	}
	if len(m.users) >= maxUsers {
		return User{}, fmt.Errorf("%w: at most %d users", ErrBadInput, maxUsers)
	}
	a := &account{Username: username, Role: role, PasswordHash: h}
	if err := m.db.Create(a).Error; err != nil {
		return User{}, err
	}
	m.users = append(slices.Clone(m.users), a)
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
	actor, err := m.checkCurrent(token, current, ip, true)
	if err != nil {
		return User{}, err
	}
	var fresh string
	if password != "" {
		if fresh, err = m.hash(password); err != nil {
			return User{}, err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.stillAdminLocked(token, actor); err != nil {
		return User{}, err
	}
	old := m.userLocked(username)
	if old == nil {
		return User{}, ErrNoUser
	}
	a := *old
	a.prev = nil
	if fresh != "" {
		a.PasswordHash = fresh
	}
	if role != "" {
		a.Role = role
	}
	users := slices.Clone(m.users)
	users[slices.Index(users, old)] = &a
	if !hasAdmin(users) {
		return User{}, ErrLastAdmin
	}
	if err := m.db.Save(&a).Error; err != nil {
		return User{}, err
	}
	m.users = users
	m.endSessionsLocked(username)
	return User{Username: a.Username, Role: a.Role}, nil
}

// DeleteUser removes a user, for an administrator who gives their current
// password. The user's sessions end.
func (m *Manager) DeleteUser(token, current, username, ip string) error {
	actor, err := m.checkCurrent(token, current, ip, true)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.stillAdminLocked(token, actor); err != nil {
		return err
	}
	old := m.userLocked(username)
	if old == nil {
		return ErrNoUser
	}
	users := slices.DeleteFunc(slices.Clone(m.users), func(a *account) bool { return a == old })
	if !hasAdmin(users) {
		return ErrLastAdmin
	}
	if err := m.db.Delete(&account{}, old.ID).Error; err != nil {
		return err
	}
	m.users = users
	m.endSessionsLocked(username)
	return nil
}

func hasAdmin(users []*account) bool {
	return slices.ContainsFunc(users, func(a *account) bool { return a.Role == RoleAdmin })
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
		return fmt.Errorf("%w: password must be at least %d characters and at most %d bytes", ErrBadInput, minPassLen, maxPassLen)
	}
	return nil
}
