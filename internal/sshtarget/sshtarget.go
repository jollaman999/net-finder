// Package sshtarget keeps the SSH targets Net Finder logs in to and collects
// from: where each one is, the account and the secrets it logs in with, the
// host key it is trusted on and the other targets it is reached through. The
// secrets (password, private key, key passphrase) are sealed with the cipher
// of the database and are never put into JSON.
package sshtarget

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"

	"net-finder/internal/crypto"
	"net-finder/internal/db"
)

// The kinds of target. Auto finds out on connecting whether it is a Linux
// machine or a network device.
const (
	KindAuto   = "auto"
	KindLinux  = "linux"
	KindNetdev = "netdev"
)

const (
	// DefaultPort is the port of a target saved without one.
	DefaultPort = 22
	// MaxJumps is the longest jump route a target may have.
	MaxJumps = 8

	maxNameRunes        = 64
	maxAddressBytes     = 253
	maxUserRunes        = 64
	maxDescriptionRunes = 500
)

// Target is one SSH target as stored. Password, PrivateKey and KeyPassphrase
// hold the values sealed with the database cipher, or nothing.
//
// HostKey is the key the server is trusted on and PendingHostKey the one it
// presented on a connection refused because it was not that key. Both are
// written as "<algorithm> <base64>", an authorized_keys line without the
// comment. A target with no HostKey is not connected to until a person
// approves the pending one (ApproveHostKey).
type Target struct {
	ID             uint      `gorm:"primaryKey;autoIncrement" json:"id"`
	Name           string    `gorm:"uniqueIndex;not null" json:"name"`
	Address        string    `gorm:"not null" json:"address"`
	Port           int       `gorm:"not null" json:"port"`
	User           string    `gorm:"not null" json:"user"`
	Password       string    `json:"-"`
	PrivateKey     string    `json:"-"`
	KeyPassphrase  string    `json:"-"`
	Kind           string    `gorm:"not null" json:"kind"`
	Enabled        bool      `gorm:"not null" json:"enabled"`
	Description    string    `json:"description"`
	HostKey        string    `json:"hostKey"`
	PendingHostKey string    `json:"pendingHostKey"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

func (Target) TableName() string { return "ssh_targets" }

// PasswordSet, KeySet and PassphraseSet say whether the secret is stored.
func (t Target) PasswordSet() bool   { return t.Password != "" }
func (t Target) KeySet() bool        { return t.PrivateKey != "" }
func (t Target) PassphraseSet() bool { return t.KeyPassphrase != "" }

// Jump is one step of the jump route of a target: the route of TargetID goes
// through JumpID at position Seq (from 0). The route of a target is its whole
// path; the routes of the targets on it are not followed.
type Jump struct {
	TargetID uint `gorm:"primaryKey;autoIncrement:false"`
	Seq      uint `gorm:"primaryKey;autoIncrement:false"`
	JumpID   uint `gorm:"not null;index"`
}

func (Jump) TableName() string { return "ssh_target_jumps" }

var (
	ErrNotFound            = errors.New("no such SSH target")
	ErrNameTaken           = errors.New("another SSH target has this name")
	ErrInUse               = errors.New("the SSH target is on the jump route of another target")
	ErrJumpSelf            = errors.New("a target cannot be on its own jump route")
	ErrJumpRepeated        = errors.New("a target appears twice on the jump route")
	ErrJumpMissing         = errors.New("a target on the jump route does not exist")
	ErrTooManyJumps        = fmt.Errorf("the jump route is longer than %d targets", MaxJumps)
	ErrNoPendingKey        = errors.New("no host key is waiting for approval")
	ErrFingerprintMismatch = errors.New("the fingerprint is not the one of the host key waiting for approval")
	// ErrChanged is what Update returns when the target kept changing
	// while it was being saved.
	ErrChanged = errors.New("the SSH target was changed elsewhere while this was being saved; open it again and save your changes")
)

// FieldError is a value of a target that cannot be saved; Field names it as
// the API does.
type FieldError struct {
	Field string
	Err   error
}

func (e *FieldError) Error() string { return e.Err.Error() }
func (e *FieldError) Unwrap() error { return e.Err }

func fieldErr(field, msg string) error { return &FieldError{Field: field, Err: errors.New(msg)} }

// Input is a target to create, or what to set on one. The secrets are in the
// clear. On an update an empty secret keeps the stored one and its Clear flag
// removes it. Jumps nil leaves the jump route as it is (none on a create).
type Input struct {
	Name          string
	Address       string
	Port          int
	User          string
	Password      string
	PrivateKey    string
	KeyPassphrase string

	ClearPassword      bool
	ClearPrivateKey    bool
	ClearKeyPassphrase bool

	Kind        string
	Enabled     bool
	Description string
	Jumps       *[]uint
}

// Store keeps the targets in the database.
type Store struct {
	db     *gorm.DB
	cipher *crypto.Cipher
}

// New prepares the tables of the targets in store.
func New(store *db.Store) (*Store, error) {
	if store.Cipher == nil {
		return nil, errors.New("the SSH targets need the encryption key of the database")
	}
	if err := store.DB.AutoMigrate(&Target{}, &Jump{}); err != nil {
		return nil, fmt.Errorf("failed to prepare the SSH target tables: %w", err)
	}
	return &Store{db: store.DB, cipher: store.Cipher}, nil
}

// List returns every target, by name.
func (s *Store) List() ([]Target, error) {
	var out []Target
	if err := s.db.Order("name COLLATE NOCASE, id").Find(&out).Error; err != nil {
		return nil, fmt.Errorf("failed to read the SSH targets: %w", err)
	}
	return out, nil
}

// Get returns the target id.
func (s *Store) Get(id uint) (Target, error) {
	return get(s.db, id)
}

func get(tx *gorm.DB, id uint) (Target, error) {
	var t Target
	err := tx.Where("id = ?", id).Take(&t).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Target{}, ErrNotFound
	}
	if err != nil {
		return Target{}, fmt.Errorf("failed to read SSH target %d: %w", id, err)
	}
	return t, nil
}

// Jumps returns the jump route of the target id, in order.
func (s *Store) Jumps(id uint) ([]uint, error) {
	return jumpsOf(s.db, id)
}

func jumpsOf(tx *gorm.DB, id uint) ([]uint, error) {
	var rows []Jump
	if err := tx.Where("target_id = ?", id).Order("seq").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("failed to read the jump route of SSH target %d: %w", id, err)
	}
	out := make([]uint, len(rows))
	for i, r := range rows {
		out[i] = r.JumpID
	}
	return out, nil
}

// AllJumps returns the jump route of every target that has one.
func (s *Store) AllJumps() (map[uint][]uint, error) {
	var rows []Jump
	if err := s.db.Order("target_id, seq").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("failed to read the jump routes: %w", err)
	}
	out := map[uint][]uint{}
	for _, r := range rows {
		out[r.TargetID] = append(out[r.TargetID], r.JumpID)
	}
	return out, nil
}

// Create stores a new target. The row is built, and its private key
// checked, before the transaction: opening a key with a passphrase is slow
// and the database has one connection for everyone.
func (s *Store) Create(in Input) (Target, error) {
	t, err := s.build(nil, in, true)
	if err != nil {
		return Target{}, err
	}
	err = s.db.Transaction(func(tx *gorm.DB) error {
		if err := nameFree(tx, t.Name, 0); err != nil {
			return err
		}
		var jumps []uint
		if in.Jumps != nil {
			jumps = *in.Jumps
			if err := checkJumps(tx, 0, jumps); err != nil {
				return err
			}
		}
		if err := tx.Create(&t).Error; err != nil {
			return fmt.Errorf("failed to store the SSH target: %w", err)
		}
		return writeJumps(tx, t.ID, jumps)
	})
	if err != nil {
		return Target{}, err
	}
	return t, nil
}

// updateAttempts is how many times Update builds the row when the stored one
// keeps changing while it is built.
const updateAttempts = 3

// Update sets in on the target id. As in Create the row is built outside the
// transaction; the transaction stores it only if the target is still as it
// was read, and the row is built again from the new one otherwise.
func (s *Store) Update(id uint, in Input) (Target, error) {
	for attempt := 1; ; attempt++ {
		cur, err := s.Get(id)
		if err != nil {
			return Target{}, err
		}
		t, err := s.build(&cur, in, true)
		if err != nil {
			return Target{}, err
		}
		err = s.db.Transaction(func(tx *gorm.DB) error {
			now, err := get(tx, id)
			if err != nil {
				return err
			}
			if !sameRow(now, cur) {
				return ErrChanged
			}
			if err := nameFree(tx, t.Name, id); err != nil {
				return err
			}
			if in.Jumps != nil {
				if err := checkJumps(tx, id, *in.Jumps); err != nil {
					return err
				}
			}
			if err := tx.Save(&t).Error; err != nil {
				return fmt.Errorf("failed to store SSH target %d: %w", id, err)
			}
			if in.Jumps != nil {
				return writeJumps(tx, id, *in.Jumps)
			}
			return nil
		})
		if errors.Is(err, ErrChanged) && attempt < updateAttempts {
			continue
		}
		if err != nil {
			return Target{}, err
		}
		return t, nil
	}
}

// sameRow says whether a and b hold the same values.
func sameRow(a, b Target) bool {
	if !a.CreatedAt.Equal(b.CreatedAt) || !a.UpdatedAt.Equal(b.UpdatedAt) {
		return false
	}
	a.CreatedAt, a.UpdatedAt, b.CreatedAt, b.UpdatedAt = time.Time{}, time.Time{}, time.Time{}, time.Time{}
	return a == b
}

// Delete removes the target id. A target on the jump route of another one is
// refused (ErrInUse, naming those).
func (s *Store) Delete(id uint) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		if _, err := get(tx, id); err != nil {
			return err
		}
		var users []Target
		if err := tx.Where("id IN (?)", tx.Model(&Jump{}).Select("target_id").Where("jump_id = ?", id)).
			Order("name").Find(&users).Error; err != nil {
			return fmt.Errorf("failed to read the jump routes: %w", err)
		}
		if len(users) > 0 {
			names := make([]string, len(users))
			for i, u := range users {
				names[i] = u.Name
			}
			return fmt.Errorf("%w: %s", ErrInUse, strings.Join(names, ", "))
		}
		if err := tx.Where("target_id = ?", id).Delete(&Jump{}).Error; err != nil {
			return fmt.Errorf("failed to delete the jump route of SSH target %d: %w", id, err)
		}
		if err := tx.Delete(&Target{}, id).Error; err != nil {
			return fmt.Errorf("failed to delete SSH target %d: %w", id, err)
		}
		return nil
	})
}

// SetJumps puts jumps in place of the jump route of the target id. The
// target itself, a target twice and one that does not exist are refused.
func (s *Store) SetJumps(id uint, jumps []uint) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		if _, err := get(tx, id); err != nil {
			return err
		}
		if err := checkJumps(tx, id, jumps); err != nil {
			return err
		}
		return writeJumps(tx, id, jumps)
	})
}

func checkJumps(tx *gorm.DB, id uint, jumps []uint) error {
	if len(jumps) > MaxJumps {
		return &FieldError{Field: "jumps", Err: ErrTooManyJumps}
	}
	seen := map[uint]bool{}
	for _, j := range jumps {
		if id != 0 && j == id {
			return &FieldError{Field: "jumps", Err: ErrJumpSelf}
		}
		if seen[j] {
			return &FieldError{Field: "jumps", Err: ErrJumpRepeated}
		}
		seen[j] = true
		var n int64
		if err := tx.Model(&Target{}).Where("id = ?", j).Count(&n).Error; err != nil {
			return fmt.Errorf("failed to read the SSH targets: %w", err)
		}
		if n == 0 {
			return &FieldError{Field: "jumps", Err: ErrJumpMissing}
		}
	}
	return nil
}

func writeJumps(tx *gorm.DB, id uint, jumps []uint) error {
	if err := tx.Where("target_id = ?", id).Delete(&Jump{}).Error; err != nil {
		return fmt.Errorf("failed to replace the jump route of SSH target %d: %w", id, err)
	}
	for i, j := range jumps {
		if err := tx.Create(&Jump{TargetID: id, Seq: uint(i), JumpID: j}).Error; err != nil {
			return fmt.Errorf("failed to store the jump route of SSH target %d: %w", id, err)
		}
	}
	return nil
}

func nameFree(tx *gorm.DB, name string, id uint) error {
	var n int64
	if err := tx.Model(&Target{}).Where("name = ? AND id <> ?", name, id).Count(&n).Error; err != nil {
		return fmt.Errorf("failed to read the SSH targets: %w", err)
	}
	if n > 0 {
		return &FieldError{Field: "name", Err: ErrNameTaken}
	}
	return nil
}

// build checks in and returns the row it makes, on top of cur when there is
// one. needAuth asks for a password or a private key.
func (s *Store) build(cur *Target, in Input, needAuth bool) (Target, error) {
	var t Target
	if cur != nil {
		t = *cur
	}
	var err error
	if t.Name, err = checkName(in.Name); err != nil {
		return Target{}, err
	}
	if t.Address, err = checkAddress(in.Address); err != nil {
		return Target{}, err
	}
	if t.Port, err = checkPort(in.Port); err != nil {
		return Target{}, err
	}
	if t.User, err = checkUser(in.User); err != nil {
		return Target{}, err
	}
	if t.Kind, err = checkKind(in.Kind); err != nil {
		return Target{}, err
	}
	if utf8.RuneCountInString(in.Description) > maxDescriptionRunes {
		return Target{}, fieldErr("description", fmt.Sprintf("the description is longer than %d characters", maxDescriptionRunes))
	}
	t.Description = in.Description
	t.Enabled = in.Enabled

	keyChanged := in.PrivateKey != "" || in.KeyPassphrase != "" || in.ClearPrivateKey || in.ClearKeyPassphrase
	if t.Password, err = s.merge(t.Password, in.Password, in.ClearPassword, "password"); err != nil {
		return Target{}, err
	}
	key := strings.TrimSpace(in.PrivateKey)
	if key != "" {
		key += "\n"
	}
	if t.PrivateKey, err = s.merge(t.PrivateKey, key, in.ClearPrivateKey, "privateKey"); err != nil {
		return Target{}, err
	}
	if t.KeyPassphrase, err = s.merge(t.KeyPassphrase, in.KeyPassphrase, in.ClearKeyPassphrase, "keyPassphrase"); err != nil {
		return Target{}, err
	}
	if keyChanged && t.PrivateKey != "" {
		if err := s.checkKey(t, needAuth); err != nil {
			return Target{}, err
		}
	}
	if needAuth && t.Password == "" && t.PrivateKey == "" {
		return Target{}, fieldErr("password", "enter a password or a private key")
	}
	return t, nil
}

// merge returns the sealed value a secret is stored as: the new one sealed,
// nothing when cleared, else the stored one.
func (s *Store) merge(stored, plain string, clear bool, field string) (string, error) {
	switch {
	case plain != "":
		sealed, err := s.cipher.Encrypt(plain)
		if err != nil {
			return "", fmt.Errorf("failed to seal the %s: %w", field, err)
		}
		return sealed, nil
	case clear:
		return "", nil
	}
	return stored, nil
}

// checkKey checks that the private key of t is one SSH reads and that the
// passphrase opens it. strict off lets a protected key without its
// passphrase through, as an import brings one whose passphrase was lost.
func (s *Store) checkKey(t Target, strict bool) error {
	key, err := s.cipher.Decrypt(t.PrivateKey)
	if err != nil {
		return fieldErr("privateKey", "the stored private key does not open with the encryption key in use; enter it again")
	}
	pass := ""
	if t.KeyPassphrase != "" {
		if pass, err = s.cipher.Decrypt(t.KeyPassphrase); err != nil {
			return fieldErr("keyPassphrase", "the stored key passphrase does not open with the encryption key in use; enter it again")
		}
	}
	return keyCheck([]byte(key), pass, strict)
}

// keyCheck is checkKeyText; tests replace it to count the checks.
var keyCheck = checkKeyText

func checkKeyText(key []byte, pass string, strict bool) error {
	_, err := ssh.ParseRawPrivateKey(key)
	var missing *ssh.PassphraseMissingError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &missing):
		if pass == "" {
			if !strict {
				return nil
			}
			return fieldErr("keyPassphrase", "the private key is protected by a passphrase; enter it")
		}
		if _, err := ssh.ParseRawPrivateKeyWithPassphrase(key, []byte(pass)); err != nil {
			return fieldErr("keyPassphrase", "the passphrase does not open the private key")
		}
		return nil
	}
	return fieldErr("privateKey", "this is not a private key SSH reads (PEM or OpenSSH format)")
}

func checkName(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fieldErr("name", "enter a name")
	}
	if utf8.RuneCountInString(v) > maxNameRunes {
		return "", fieldErr("name", fmt.Sprintf("the name is longer than %d characters", maxNameRunes))
	}
	if strings.IndexFunc(v, unicode.IsControl) >= 0 {
		return "", fieldErr("name", "the name has a control character")
	}
	return v, nil
}

func checkAddress(v string) (string, error) {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		v = v[1 : len(v)-1]
	}
	if v == "" {
		return "", fieldErr("address", "enter an address")
	}
	// A leading dash would be read as an option by the commands the name is
	// handed to (getent on a jump host, say).
	if len(v) > maxAddressBytes || strings.HasPrefix(v, "-") || strings.IndexFunc(v, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("/@[]", r)
	}) >= 0 {
		return "", fieldErr("address", "enter a host name or an IP address")
	}
	if strings.Contains(v, ":") && net.ParseIP(v) == nil {
		return "", fieldErr("address", "enter the address without a port; the port has its own field")
	}
	return v, nil
}

func checkPort(p int) (int, error) {
	if p == 0 {
		return DefaultPort, nil
	}
	if p < 1 || p > 65535 {
		return 0, fieldErr("port", "the port is 1 to 65535")
	}
	return p, nil
}

func checkUser(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fieldErr("user", "enter the account to log in with")
	}
	if utf8.RuneCountInString(v) > maxUserRunes || strings.IndexFunc(v, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return "", fieldErr("user", "the account name has a space or a control character, or is too long")
	}
	return v, nil
}

func checkKind(v string) (string, error) {
	switch v {
	case "":
		return KindAuto, nil
	case KindAuto, KindLinux, KindNetdev:
		return v, nil
	}
	return "", fieldErr("kind", "the kind is auto, linux or netdev")
}

// Addr is host:port of t.
func (t Target) Addr() string {
	return net.JoinHostPort(t.Address, strconv.Itoa(t.Port))
}
