package tlscert

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"net-finder/internal/logx"
)

// withMachineID points the machine ID key.enc is sealed with at a file
// holding id, for the rest of the test.
func withMachineID(t *testing.T, id string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "machine-id")
	if err := os.WriteFile(p, []byte(id+"\n"), 0444); err != nil {
		t.Fatal(err)
	}
	prev := machineIDPath
	machineIDPath = p
	t.Cleanup(func() { machineIDPath = prev })
}

const (
	thisMachine  = "0123456789abcdef0123456789abcdef"
	otherMachine = "fedcba9876543210fedcba9876543210"
)

// sealLegacyKey encrypts key into the key.enc format of the version before
// the database, with the machine ID in effect.
func sealLegacyKey(t *testing.T, key crypto.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := keyAEAD()
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	out := append(append([]byte{}, keyMagic...), nonce...)
	return aead.Seal(out, nonce, der, keyMagic)
}

func plainKeyPEM(t *testing.T, key crypto.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return keyPEM(der)
}

func writeLegacy(t *testing.T, cfg, name string, data []byte) {
	t.Helper()
	dir := filepath.Join(cfg, DirName)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
		t.Fatal(err)
	}
}

// legacyFiles is the name and content of every file in the old tls folder.
func legacyFiles(t *testing.T, cfg string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(cfg, DirName))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(cfg, DirName, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(b)
	}
	return out
}

func sameFiles(t *testing.T, want, got map[string]string) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("the tls folder changed: %d files, want %d", len(got), len(want))
	}
	for name, content := range want {
		if got[name] != content {
			t.Fatalf("%s in the tls folder changed or is gone", name)
		}
	}
}

func generate(t *testing.T) *tls.Certificate {
	t.Helper()
	c, err := Generate(testNow)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The pair an older version kept as cert.pem and key.enc is imported into
// the database on the first start and read from there afterwards; the files
// are left as they were.
func TestLegacyPairImportedOnce(t *testing.T) {
	withMachineID(t, thisMachine)
	cfg := t.TempDir()
	old := generate(t)
	writeLegacy(t, cfg, certFile, []byte(ChainPEM(old)))
	writeLegacy(t, cfg, keyFile, sealLegacyKey(t, old.PrivateKey))
	files := legacyFiles(t, cfg)

	st := openDB(t, cfg)
	s := New(st, cfg)
	if reason, err := s.LoadOrCreate(testNow); err != nil || reason != "" {
		t.Fatalf("first start: %q %v", reason, err)
	}
	if got := Fingerprint(s.Current().Leaf); got != Fingerprint(old.Leaf) {
		t.Fatal("imported another certificate than the stored one")
	}
	if n := s.Notice(); !strings.Contains(n, "imported") || strings.Contains(n, "unencrypted") {
		t.Errorf("notice %q", n)
	}
	row := storedRow(t, st)
	if row.CertPEM != ChainPEM(old) {
		t.Fatal("the imported chain differs")
	}
	keyText, err := st.Cipher.Decrypt(row.KeySealed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair([]byte(row.CertPEM), []byte(keyText)); err != nil {
		t.Fatalf("the imported key does not pair with the certificate: %v", err)
	}
	sameFiles(t, files, legacyFiles(t, cfg))
	st.Close()

	// Reopened, the database is read and the files are not imported again,
	// even when they now hold another pair.
	newer := generate(t)
	writeLegacy(t, cfg, certFile, []byte(ChainPEM(newer)))
	writeLegacy(t, cfg, keyFile, sealLegacyKey(t, newer.PrivateKey))
	st2 := openDB(t, cfg)
	s2 := New(st2, cfg)
	if p := s2.Load(testNow); p != "" || s2.Notice() != "" {
		t.Fatalf("second start: %q %q", p, s2.Notice())
	}
	if got := Fingerprint(s2.Current().Leaf); got != Fingerprint(old.Leaf) {
		t.Fatal("after a reopen the certificate is not the imported one")
	}
	if storedRow(t, st2).CertPEM != row.CertPEM {
		t.Fatal("the row was imported again")
	}
}

// The unencrypted key.pem of version 4.0.0 and older is imported as it is
// read today, and left in place.
func TestLegacyPlainKeyImported(t *testing.T) {
	withMachineID(t, thisMachine)
	older, newer := generate(t), generate(t)
	cases := []struct {
		name  string
		files map[string][]byte
		want  *tls.Certificate
	}{
		{"key.pem only", map[string][]byte{
			certFile: []byte(ChainPEM(older)), plainKeyFile: plainKeyPEM(t, older.PrivateKey),
		}, older},
		// An older version run in between wrote a new pair as cert.pem and
		// key.pem beside the key.enc of the old one.
		{"key.pem beside a stale key.enc", map[string][]byte{
			certFile: []byte(ChainPEM(newer)), keyFile: sealLegacyKey(t, older.PrivateKey), plainKeyFile: plainKeyPEM(t, newer.PrivateKey),
		}, newer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := t.TempDir()
			for name, data := range tc.files {
				writeLegacy(t, cfg, name, data)
			}
			files := legacyFiles(t, cfg)
			st := openDB(t, cfg)
			s := New(st, cfg)
			if p := s.Load(testNow); p != "" {
				t.Fatalf("does not load: %s", p)
			}
			if got := Fingerprint(s.Current().Leaf); got != Fingerprint(tc.want.Leaf) {
				t.Fatal("loaded the wrong certificate")
			}
			if n := s.Notice(); !strings.Contains(n, "imported") || !strings.Contains(n, plainKeyFile+" there holds the private key unencrypted") {
				t.Errorf("notice %q", n)
			}
			if storedRow(t, st).CertPEM != ChainPEM(tc.want) {
				t.Fatal("stored another chain")
			}
			sameFiles(t, files, legacyFiles(t, cfg))
		})
	}
}

// A key.enc sealed with another machine ID is not imported. The files stay,
// a warning is logged, and LoadOrCreate makes a new self-signed certificate
// as it did before the database.
func TestLegacyKeyFromAnotherMachine(t *testing.T) {
	cfg := t.TempDir()
	old := generate(t)
	withMachineID(t, otherMachine)
	writeLegacy(t, cfg, certFile, []byte(ChainPEM(old)))
	writeLegacy(t, cfg, keyFile, sealLegacyKey(t, old.PrivateKey))
	withMachineID(t, thisMachine)
	files := legacyFiles(t, cfg)

	st := openDB(t, cfg)
	s := New(st, cfg)
	if p := s.Load(testNow); !strings.Contains(p, "cannot be decrypted") || !strings.Contains(p, "may have changed") || s.Current() != nil {
		t.Fatalf("Load: %q", p)
	}
	if n := rowCount(t, st); n != 0 {
		t.Fatalf("Load stored %d rows", n)
	}
	warned := false
	for _, e := range logx.Lines(20) {
		if e.Level == "warn" && strings.Contains(e.Message, "not imported") && strings.Contains(e.Message, "may have changed") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("no warning logged: %v", logx.Lines(5))
	}

	reason, err := New(st, cfg).LoadOrCreate(testNow)
	if err != nil || !strings.Contains(reason, "may have changed") {
		t.Fatalf("LoadOrCreate: %q %v", reason, err)
	}
	s2 := New(st, cfg)
	if p := s2.Load(testNow); p != "" || Fingerprint(s2.Current().Leaf) == Fingerprint(old.Leaf) || !SelfSigned(s2.Current().Leaf) {
		t.Fatalf("the new self-signed pair does not load: %q", p)
	}
	sameFiles(t, files, legacyFiles(t, cfg))
}

func TestUnusablePlainKeyIsKept(t *testing.T) {
	withMachineID(t, thisMachine)
	cfg := t.TempDir()
	a, b := generate(t), generate(t)
	writeLegacy(t, cfg, certFile, []byte(ChainPEM(a)))
	writeLegacy(t, cfg, plainKeyFile, plainKeyPEM(t, b.PrivateKey))
	files := legacyFiles(t, cfg)

	st := openDB(t, cfg)
	if p := New(st, cfg).Load(testNow); !strings.Contains(p, "not a usable pair") {
		t.Fatalf("a mismatched plain pair: %q", p)
	}
	sameFiles(t, files, legacyFiles(t, cfg))

	// Beside a key.enc that does not decrypt, the problem named is the
	// key.enc one.
	withMachineID(t, otherMachine)
	writeLegacy(t, cfg, keyFile, sealLegacyKey(t, a.PrivateKey))
	withMachineID(t, thisMachine)
	files = legacyFiles(t, cfg)
	if p := New(st, cfg).Load(testNow); !strings.Contains(p, "may have changed") {
		t.Fatalf("an undecryptable key.enc and a mismatched key.pem: %q", p)
	}
	sameFiles(t, files, legacyFiles(t, cfg))
	if n := rowCount(t, st); n != 0 {
		t.Fatalf("stored %d rows", n)
	}

	// cert.pem with no key at all.
	cfg2 := t.TempDir()
	writeLegacy(t, cfg2, certFile, []byte(ChainPEM(a)))
	if p := New(openDB(t, cfg2), cfg2).Load(testNow); !strings.Contains(p, "has no key") {
		t.Fatalf("cert.pem alone: %q", p)
	}
}

// A replacement the old version stopped part way through is read as that
// version would have finished it: the new pair when both new files were
// complete, the old one otherwise. The files are not renamed.
func TestLegacyInterruptedPut(t *testing.T) {
	withMachineID(t, thisMachine)
	oldPair, newPair := generate(t), generate(t)
	oldCert, oldKey := []byte(ChainPEM(oldPair)), sealLegacyKey(t, oldPair.PrivateKey)
	newCert, newKey := []byte(ChainPEM(newPair)), sealLegacyKey(t, newPair.PrivateKey)
	stages := []struct {
		name  string
		files map[string][]byte
		want  *tls.Certificate
	}{
		{"new key only", map[string][]byte{
			certFile: oldCert, keyFile: oldKey, keyFile + newSuffix: newKey,
		}, oldPair},
		{"both new, none renamed", map[string][]byte{
			certFile: oldCert, keyFile: oldKey, keyFile + newSuffix: newKey, certFile + newSuffix: newCert,
		}, newPair},
		{"key renamed, certificate not", map[string][]byte{
			certFile: oldCert, keyFile: newKey, certFile + newSuffix: newCert,
		}, newPair},
	}
	for _, st := range stages {
		t.Run(st.name, func(t *testing.T) {
			cfg := t.TempDir()
			for name, data := range st.files {
				writeLegacy(t, cfg, name, data)
			}
			files := legacyFiles(t, cfg)
			s := New(openDB(t, cfg), cfg)
			if p := s.Load(testNow); p != "" {
				t.Fatalf("does not load: %s", p)
			}
			if got := Fingerprint(s.Current().Leaf); got != Fingerprint(st.want.Leaf) {
				t.Errorf("loaded the wrong pair (new wanted: %v)", st.want == newPair)
			}
			sameFiles(t, files, legacyFiles(t, cfg))
		})
	}
}

func TestSealKeyWithoutMachineID(t *testing.T) {
	prev := machineIDPath
	machineIDPath = filepath.Join(t.TempDir(), "missing")
	defer func() { machineIDPath = prev }()
	h, _ := os.Hostname()
	want := sha256.Sum256([]byte("net-finder-tls-key:" + h))
	if got := sealKey(); string(got) != string(want[:]) {
		t.Fatal("without a machine ID the key is not made from the host name")
	}
	withMachineID(t, "abc")
	if got := sealKey(); string(got) == string(want[:]) {
		t.Fatal("the machine ID is not used")
	}
}
