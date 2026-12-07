package crypto

import (
	"errors"
	"path/filepath"
	"testing"
)

func newTestCipher(t *testing.T) *Cipher {
	t.Helper()
	key, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "test.key"))
	if err != nil {
		t.Fatalf("failed to create a key: %v", err)
	}
	c, err := NewCipher(key)
	if err != nil {
		t.Fatalf("failed to create a cipher: %v", err)
	}
	return c
}

func TestEncryptRoundTrip(t *testing.T) {
	c := newTestCipher(t)
	sealed, err := c.Encrypt("secret")
	if err != nil || !IsEncrypted(sealed) {
		t.Fatalf("Encrypt: %q %v", sealed, err)
	}
	if got, err := c.Decrypt(sealed); err != nil || got != "secret" {
		t.Fatalf("Decrypt: %q %v", got, err)
	}
	if _, err := newTestCipher(t).Decrypt(sealed); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("another key: %v", err)
	}
	if _, err := c.Decrypt("plain"); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("unmarked value: %v", err)
	}
}
