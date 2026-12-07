package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-finder/internal/install"
)

func writeKey(t *testing.T, dir string, key any) (string, []byte) {
	t.Helper()

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	path := filepath.Join(dir, "release.key")

	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}

	return path, encoded
}

const checksumLine = "1111111111111111111111111111111111111111111111111111111111111111  net-finder-linux-amd64\n"

func writeSums(t *testing.T, dir string, content string) (string, []byte) {
	t.Helper()

	path := filepath.Join(dir, "SHA256SUMS")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	return path, []byte(content)
}

var testKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))

func TestRunSignsWithTheReleaseKey(t *testing.T) {
	dir := t.TempDir()
	public := testKey.Public().(ed25519.PublicKey)
	keyPath, _ := writeKey(t, dir, testKey)
	sumsPath, sums := writeSums(t, dir, "# net-finder v5.0.0\n"+checksumLine)

	written, err := run(keyPath, sumsPath, "v5.0.0", public)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	if written != sumsPath+".sig" {
		t.Fatalf("wrote %s", written)
	}

	signature, err := os.ReadFile(written)
	if err != nil || !ed25519.Verify(public, sums, signature) {
		t.Fatalf("the signature does not check: %v", err)
	}

	if version, err := install.SignedVersion(sums, "v5.0.0"); err != nil || version != "v5.0.0" {
		t.Fatalf("an install reads %q %v", version, err)
	}
}

func TestRunRefusesAnotherKey(t *testing.T) {
	dir := t.TempDir()
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, ed25519.SeedSize))
	keyPath, keyPEM := writeKey(t, dir, other)
	sumsPath, _ := writeSums(t, dir, "# net-finder v5.0.0\n"+checksumLine)

	_, err := run(keyPath, sumsPath, "v5.0.0", testKey.Public().(ed25519.PublicKey))
	if err == nil || !strings.Contains(err.Error(), "not the release key") {
		t.Fatalf("err = %v", err)
	}

	if strings.Contains(err.Error(), string(keyPEM[30:60])) {
		t.Fatal("the message carries the key")
	}

	if _, err := os.Stat(sumsPath + ".sig"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a signature was written with another key")
	}
}

// The program's own key is not one a test holds the private half of, so a key
// that is not it is refused before anything is signed.
func TestRunHoldsTheKeyToTheOneTheProgramCarries(t *testing.T) {
	dir := t.TempDir()
	keyPath, _ := writeKey(t, dir, testKey)
	sumsPath, _ := writeSums(t, dir, "# net-finder v5.0.0\n"+checksumLine)

	if _, err := run(keyPath, sumsPath, "v5.0.0", install.ReleasePublicKey()); err == nil || !strings.Contains(err.Error(), "not the release key") {
		t.Fatalf("err = %v", err)
	}
}

func TestRunRefusesWhatAnInstallWouldNotTake(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name, sums, tag string
		key             any
		want            string
	}{
		{"no version line", checksumLine, "v5.0.0", testKey, "has no first line"},
		{"another version", "# net-finder v4.9.0\n" + checksumLine, "v5.0.0", testKey, "signed as v4.9.0"},
		{"another program", "# tunnel-manager v5.0.0\n" + checksumLine, "v5.0.0", testKey, "has no first line"},
		{"a tag that is not a version", "# net-finder v5.0.0\n" + checksumLine, "5.0.0", testKey, "is not v and three numbers"},
		{"not an ed25519 key", "# net-finder v5.0.0\n" + checksumLine, "v5.0.0", ecKey, "releases are signed with ed25519"},
	}

	for _, c := range cases {
		dir := t.TempDir()
		keyPath, _ := writeKey(t, dir, c.key)
		sumsPath, _ := writeSums(t, dir, c.sums)

		_, err := run(keyPath, sumsPath, c.tag, testKey.Public().(ed25519.PublicKey))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}

		if _, err := os.Stat(sumsPath + ".sig"); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a signature was written", c.name)
		}
	}
}
