// Package crypto encrypts and decrypts the secrets kept in the database: the
// SMTP passwords of the alert rules and the private key of the HTTPS
// certificate. It is tunnel-manager's scheme: AES-256-GCM under a random key
// kept in a file of its own (mode 0600) beside the database, so a copy of the
// database alone does not give away those secrets. The other rows (users and
// their password hashes, settings, alert rules) are not encrypted.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// KeySize is the key length of AES-256 in bytes.
const KeySize = 32

const (
	keyFileMode os.FileMode = 0600
	keyDirMode  os.FileMode = 0700
)

// encryptedPrefix marks a value Encrypt produced and names its format. ':'
// is not in the base64 alphabet, so no other value carries it by accident.
const encryptedPrefix = "nfenc:v1:"

// ErrWrongKey reports a value that does not open with the key in use. Such a
// value must never be overwritten: the plaintext exists nowhere else.
var ErrWrongKey = errors.New("the value does not decrypt with the encryption key in use")

// Cipher seals and opens values with one key.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher builds a cipher from a key of KeySize bytes.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("invalid key length: got %d bytes, want %d", len(key), KeySize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Cipher{aead: aead}, nil
}

// Encrypt seals plaintext under a fresh nonce and returns the marked base64
// form of the nonce followed by the sealed bytes.
func (c *Cipher) Encrypt(plaintext string) (string, error) {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("failed to generate a nonce: %w", err)
	}
	sealed := c.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return encryptedPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt reverses Encrypt. Every failure wraps ErrWrongKey.
func (c *Cipher) Decrypt(encoded string) (string, error) {
	body, ok := strings.CutPrefix(encoded, encryptedPrefix)
	if !ok {
		return "", fmt.Errorf("the value carries no encryption marker: %w", ErrWrongKey)
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return "", fmt.Errorf("the encrypted value is not base64: %w", ErrWrongKey)
	}
	n := c.aead.NonceSize()
	if len(raw) < n+c.aead.Overhead() {
		return "", fmt.Errorf("the encrypted value is too short: %w", ErrWrongKey)
	}
	plain, err := c.aead.Open(nil, raw[:n], raw[n:], nil)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt the value: %w", ErrWrongKey)
	}
	return string(plain), nil
}

// IsEncrypted reports whether value carries the marker Encrypt writes.
func IsEncrypted(value string) bool { return strings.HasPrefix(value, encryptedPrefix) }

// LoadOrCreateKey reads the key file at path, or makes one with a random key
// (mode 0600, its directory 0700) when there is none. A key file others can
// read is refused, so the key is not taken from a file that leaked.
func LoadOrCreateKey(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return createKey(path)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to check the key file %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("the key file %s is not a regular file", path)
	}
	if info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("the key file %s can be read by others (mode %v); make it 0600", path, info.Mode().Perm())
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read the key file %s: %w", path, err)
	}
	if len(key) != KeySize {
		return nil, fmt.Errorf("the key file %s holds %d bytes, want %d", path, len(key), KeySize)
	}
	return key, nil
}

func createKey(path string) ([]byte, error) {
	if err := os.MkdirAll(filepath.Dir(path), keyDirMode); err != nil {
		return nil, fmt.Errorf("failed to create the key directory: %w", err)
	}
	key := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("failed to generate a key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, keyFileMode)
	if err != nil {
		return nil, fmt.Errorf("failed to create the key file %s: %w", path, err)
	}
	if _, err := f.Write(key); err != nil {
		f.Close()
		return nil, err
	}
	// The mode given to OpenFile went through the umask; set it again.
	if err := f.Chmod(keyFileMode); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return key, f.Close()
}
