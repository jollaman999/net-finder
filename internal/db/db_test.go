package db

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"net-finder/internal/crypto"
)

func TestOpenMakesPrivateFiles(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		ID   uint
		Name string
	}
	if err := s.DB.AutoMigrate(&row{}); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Create(&row{Name: "x"}).Error; err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, File), filepath.Join(dir, KeyFile)} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Errorf("%s: %v %v, want mode 0600", p, st, err)
		}
	}
	sealed, err := s.Cipher.Encrypt("smtp secret")
	if err != nil || !crypto.IsEncrypted(sealed) {
		t.Fatalf("encrypt: %q %v", sealed, err)
	}
	s.Close()

	// Reopened, the same key opens what was sealed.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if got, err := s2.Cipher.Decrypt(sealed); err != nil || got != "smtp secret" {
		t.Fatalf("decrypt after reopen: %q %v", got, err)
	}
	var n int64
	s2.DB.Model(&row{}).Count(&n)
	if n != 1 {
		t.Errorf("rows after reopen = %d, want 1", n)
	}

	// Another key does not open it.
	other, _ := crypto.NewCipher(make([]byte, crypto.KeySize))
	if _, err := other.Decrypt(sealed); !errors.Is(err, crypto.ErrWrongKey) {
		t.Errorf("wrong key: %v", err)
	}
}

func TestKeyFileReadableByOthersRefused(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	os.WriteFile(p, make([]byte, crypto.KeySize), 0644)
	if _, err := crypto.LoadOrCreateKey(p); err == nil {
		t.Fatal("a 0644 key file was accepted")
	}
}
