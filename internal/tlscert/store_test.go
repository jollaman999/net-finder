package tlscert

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	nfcrypto "net-finder/internal/crypto"
	"net-finder/internal/db"
)

// openDB opens the database in dir and closes it when the test ends.
func openDB(t *testing.T, dir string) *db.Store {
	t.Helper()
	st, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// newStore is a Store on a new database in a new config directory.
func newStore(t *testing.T) (*Store, *db.Store, string) {
	t.Helper()
	cfg := t.TempDir()
	st := openDB(t, cfg)
	return New(st, cfg), st, cfg
}

// storedRow is the certificate row, failing the test when there is none.
func storedRow(t *testing.T, st *db.Store) certificate {
	t.Helper()
	var row certificate
	if err := st.DB.Take(&row, certificateID).Error; err != nil {
		t.Fatalf("reading the certificate row: %v", err)
	}
	return row
}

func rowCount(t *testing.T, st *db.Store) int64 {
	t.Helper()
	var n int64
	if err := st.DB.Model(&certificate{}).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func setColumn(t *testing.T, st *db.Store, column, value string) {
	t.Helper()
	if err := st.DB.Model(&certificate{}).Where("id = ?", certificateID).Update(column, value).Error; err != nil {
		t.Fatal(err)
	}
}

func TestLoadOrCreate(t *testing.T) {
	s, st, cfg := newStore(t)
	reason, err := s.LoadOrCreate(testNow)
	if err != nil || !strings.Contains(reason, "no certificate") {
		t.Fatalf("first start: %q %v", reason, err)
	}
	first := Fingerprint(s.Current().Leaf)
	if n := rowCount(t, st); n != 1 {
		t.Fatalf("rows %d, want 1", n)
	}
	row := storedRow(t, st)
	keyText, err := st.Cipher.Decrypt(row.KeySealed)
	if err != nil {
		t.Fatalf("stored key does not decrypt: %v", err)
	}
	b, _ := pem.Decode([]byte(keyText))
	if b == nil || b.Type != "PRIVATE KEY" {
		t.Fatalf("stored key is not a PKCS#8 PEM block")
	}
	if _, err := x509.ParsePKCS8PrivateKey(b.Bytes); err != nil {
		t.Fatalf("stored key is not a PKCS#8 key: %v", err)
	}
	if row.CertPEM != ChainPEM(s.Current()) || row.UpdatedAt.IsZero() {
		t.Fatalf("stored certificate differs from the one in use, or no update time")
	}
	if _, err := os.Stat(filepath.Join(cfg, DirName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old tls folder was created: %v", err)
	}

	// A good pair is kept.
	s2 := New(st, cfg)
	if reason, err := s2.LoadOrCreate(testNow.Add(24 * time.Hour)); err != nil || reason != "" {
		t.Fatalf("second start: %q %v", reason, err)
	}
	if got := Fingerprint(s2.Current().Leaf); got != first {
		t.Fatalf("certificate replaced on a normal start: %s -> %s", first, got)
	}

	replaced := func(name, wantReason string) {
		t.Helper()
		before := ""
		var old certificate
		if st.DB.Take(&old, certificateID).Error == nil {
			before = old.CertPEM
		}
		s := New(st, cfg)
		reason, err := s.LoadOrCreate(testNow)
		if err != nil || !strings.Contains(reason, wantReason) {
			t.Fatalf("%s: reason %q err %v, want %q", name, reason, err, wantReason)
		}
		after := storedRow(t, st)
		if after.CertPEM == before || s.Current() == nil || Fingerprint(s.Current().Leaf) == first ||
			after.CertPEM != ChainPEM(s.Current()) {
			t.Fatalf("%s: certificate not replaced", name)
		}
		if n := rowCount(t, st); n != 1 {
			t.Fatalf("%s: rows %d, want 1", name, n)
		}
	}

	setColumn(t, st, "cert_pem", "not a certificate\n")
	replaced("damaged", "not a usable pair")

	other, _ := Generate(testNow)
	otherDER, _ := x509.MarshalPKCS8PrivateKey(other.PrivateKey)
	otherSealed, _ := st.Cipher.Encrypt(string(keyPEM(otherDER)))
	setColumn(t, st, "key_sealed", otherSealed)
	replaced("key of another certificate", "not a usable pair")

	if _, err := New(st, cfg).Renew(testNow.Add(-900 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	replaced("expired", "expired on")

	setColumn(t, st, "key_sealed", "-----BEGIN "+"PRIVATE KEY-----\n") // a header only, not a key
	replaced("key not sealed", "does not decrypt")

	if err := st.DB.Delete(&certificate{}, certificateID).Error; err != nil {
		t.Fatal(err)
	}
	replaced("missing row", "no certificate")
}

func TestLoadDoesNotCreate(t *testing.T) {
	s, st, cfg := newStore(t)
	if p := s.Load(testNow); !strings.Contains(p, "no certificate") || s.Current() != nil {
		t.Fatalf("Load on an empty database: %q %v", p, s.Current())
	}
	if n := rowCount(t, st); n != 0 {
		t.Fatalf("Load stored %d rows", n)
	}
	if _, err := os.Stat(filepath.Join(cfg, DirName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load created %s", DirName)
	}
}

func TestRenewAndGetCertificate(t *testing.T) {
	s, st, cfg := newStore(t)
	if _, err := s.LoadOrCreate(testNow); err != nil {
		t.Fatal(err)
	}
	old, _ := s.GetCertificate(nil)
	prev, err := s.Renew(testNow)
	if err != nil {
		t.Fatal(err)
	}
	now, _ := s.GetCertificate(nil)
	if prev != old || now == old || Fingerprint(now.Leaf) == Fingerprint(old.Leaf) {
		t.Fatal("Renew did not swap the certificate")
	}
	s2 := New(st, cfg)
	if p := s2.Load(testNow); p != "" || Fingerprint(s2.Current().Leaf) != Fingerprint(now.Leaf) {
		t.Fatalf("the renewed certificate does not load: %s", p)
	}
	if got, err := New(st, cfg).GetCertificate(nil); got != nil || err == nil {
		t.Fatalf("GetCertificate with nothing loaded: %v %v", got, err)
	}
}

func TestInstall(t *testing.T) {
	s, st, cfg := newStore(t)
	if _, err := s.LoadOrCreate(testNow); err != nil {
		t.Fatal(err)
	}
	old := s.Current()
	oldRow := storedRow(t, st)
	caPEM, leafPEM, keyPEM := caAndLeaf(t, &x509.Certificate{})
	if _, _, err := s.Install(caPEM+leafPEM, keyPEM, "", testNow); err == nil || s.Current() != old {
		t.Fatalf("a refused pair was installed: %v", err)
	}
	if storedRow(t, st).CertPEM != oldRow.CertPEM {
		t.Fatal("a refused pair was stored")
	}
	prev, _, err := s.Install(leafPEM+caPEM, keyPEM, "", testNow)
	if err != nil || prev != old || s.Current().Leaf.Subject.CommonName != "nf.example" {
		t.Fatalf("install: %v", err)
	}
	s2 := New(st, cfg)
	if p := s2.Load(testNow); p != "" || len(s2.Current().Certificate) != 2 {
		t.Fatalf("installed chain does not load back: %q", p)
	}
	if Fingerprint(s2.Current().Leaf) != Fingerprint(s.Current().Leaf) {
		t.Fatal("loaded another certificate than the installed one")
	}
}

func TestIssuedByCA(t *testing.T) {
	s, _, _ := newStore(t)
	if s.IssuedByCA() {
		t.Fatal("IssuedByCA with no certificate")
	}
	if _, err := s.LoadOrCreate(testNow); err != nil {
		t.Fatal(err)
	}
	if s.IssuedByCA() {
		t.Fatal("the self-signed certificate counts as CA-issued")
	}
	caPEM, leafPEM, keyPEM := caAndLeaf(t, &x509.Certificate{})
	if _, _, err := s.Install(leafPEM+caPEM, keyPEM, "", testNow); err != nil {
		t.Fatal(err)
	}
	if !s.IssuedByCA() {
		t.Fatal("a CA-issued certificate does not count as one")
	}
}

// A failed write (a full disk, a locked database) leaves the stored pair and
// the one in use as they were: an installed CA-issued certificate is not
// lost to a half-written replacement.
func TestPutFailureKeepsThePair(t *testing.T) {
	s, st, cfg := newStore(t)
	if _, err := s.LoadOrCreate(testNow); err != nil {
		t.Fatal(err)
	}
	old := Fingerprint(s.Current().Leaf)
	oldRow := storedRow(t, st)

	for _, q := range []string{
		"CREATE TRIGGER fail_update BEFORE UPDATE ON certificates BEGIN SELECT RAISE(ABORT, 'disk full'); END",
		"CREATE TRIGGER fail_insert BEFORE INSERT ON certificates BEGIN SELECT RAISE(ABORT, 'disk full'); END",
	} {
		if err := st.DB.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Renew(testNow); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("Renew: %v, want the write error", err)
	}
	if got := Fingerprint(s.Current().Leaf); got != old {
		t.Error("the certificate in use changed although it was not stored")
	}
	if row := storedRow(t, st); row.CertPEM != oldRow.CertPEM || row.KeySealed != oldRow.KeySealed {
		t.Error("the stored row changed")
	}
	s2 := New(st, cfg)
	if p := s2.Load(testNow); p != "" {
		t.Fatalf("the stored pair no longer loads: %s", p)
	}
	if got := Fingerprint(s2.Current().Leaf); got != old {
		t.Error("the stored certificate is not the old one")
	}
}

// The private key is in the database only as the cipher sealed it, so a
// copy of the database without the key file does not hold it.
func TestKeyIsSealedInTheDatabase(t *testing.T) {
	s, st, cfg := newStore(t)
	if _, err := s.LoadOrCreate(testNow); err != nil {
		t.Fatal(err)
	}
	fp := Fingerprint(s.Current().Leaf)
	row := storedRow(t, st)
	if strings.Contains(row.KeySealed, "PRIVATE KEY") || strings.Contains(row.KeySealed, "-----BEGIN") {
		t.Fatal("the stored key is PEM")
	}
	if !nfcrypto.IsEncrypted(row.KeySealed) {
		t.Fatalf("the stored key lacks the encryption marker: %.20q", row.KeySealed)
	}
	for _, suffix := range []string{"", "-wal"} {
		raw, err := os.ReadFile(st.Path + suffix)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "PRIVATE KEY") {
			t.Fatalf("%s holds a PEM private key", filepath.Base(st.Path+suffix))
		}
	}

	// Another key file cannot open it: Load reports that and changes
	// nothing, LoadOrCreate makes a new self-signed certificate.
	otherCipher, err := nfcrypto.NewCipher([]byte(strings.Repeat("k", nfcrypto.KeySize)))
	if err != nil {
		t.Fatal(err)
	}
	other := &db.Store{DB: st.DB, Cipher: otherCipher, Path: st.Path}
	s2 := New(other, cfg)
	if p := s2.Load(testNow); !strings.Contains(p, "does not decrypt") || s2.Current() != nil {
		t.Fatalf("Load with another key: %q", p)
	}
	if after := storedRow(t, st); after.KeySealed != row.KeySealed {
		t.Fatal("Load changed the key it could not decrypt")
	}
	s3 := New(st, cfg)
	if p := s3.Load(testNow); p != "" || Fingerprint(s3.Current().Leaf) != fp {
		t.Fatalf("Load with the same key: %q", p)
	}
	s4 := New(other, cfg)
	reason, err := s4.LoadOrCreate(testNow)
	if err != nil || !strings.Contains(reason, "does not decrypt") || Fingerprint(s4.Current().Leaf) == fp {
		t.Fatalf("LoadOrCreate with another key: %q %v", reason, err)
	}
	if p := New(other, cfg).Load(testNow); p != "" {
		t.Fatalf("the new pair does not load: %s", p)
	}
}
