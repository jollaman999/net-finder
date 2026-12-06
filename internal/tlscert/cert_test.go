package tlscert

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"hash"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func TestGenerate(t *testing.T) {
	c, err := Generate(testNow)
	if err != nil {
		t.Fatal(err)
	}
	leaf := c.Leaf
	key, ok := c.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		t.Fatalf("key %T, want ECDSA P-256", c.PrivateKey)
	}
	if !leaf.NotBefore.Equal(testNow.Add(-time.Hour)) || leaf.NotAfter.Sub(leaf.NotBefore) != 825*24*time.Hour {
		t.Fatalf("validity %v - %v", leaf.NotBefore, leaf.NotAfter)
	}
	if leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() < 64 {
		t.Fatalf("serial %v", leaf.SerialNumber)
	}
	if len(leaf.Subject.Organization) != 1 || leaf.Subject.Organization[0] != "net-finder" {
		t.Fatalf("subject %v", leaf.Subject)
	}
	if leaf.DNSNames[0] != "localhost" {
		t.Fatalf("DNS names %v", leaf.DNSNames)
	}
	if h, _ := os.Hostname(); len(hostnameForms(h)) > 0 && net.ParseIP(h) == nil && h != "localhost" {
		if leaf.Subject.CommonName != hostnameForms(h)[0] || leaf.DNSNames[1] != hostnameForms(h)[0] {
			t.Fatalf("CN %q DNS %v, want host name %q", leaf.Subject.CommonName, leaf.DNSNames, h)
		}
	}
	hosts := strings.Join(Hosts(leaf), " ")
	for _, want := range []string{"localhost", "127.0.0.1", "::1"} {
		if !strings.Contains(" "+hosts+" ", " "+want+" ") {
			t.Errorf("hosts %q lack %s", hosts, want)
		}
	}
	for _, ip := range leaf.IPAddresses {
		if ip.IsLinkLocalUnicast() {
			t.Errorf("link-local address %v in the certificate", ip)
		}
	}
	if !leaf.IsCA || !leaf.MaxPathLenZero || leaf.MaxPathLen != 0 ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("CA %v pathlen %d/%v usage %v eku %v", leaf.IsCA, leaf.MaxPathLen, leaf.MaxPathLenZero, leaf.KeyUsage, leaf.ExtKeyUsage)
	}
	if !leaf.PermittedDNSDomainsCritical || strings.Join(leaf.PermittedDNSDomains, ",") != strings.Join(leaf.DNSNames, ",") ||
		len(leaf.PermittedIPRanges) != len(leaf.IPAddresses) {
		t.Fatalf("constraints %v %v %v", leaf.PermittedDNSDomainsCritical, leaf.PermittedDNSDomains, leaf.PermittedIPRanges)
	}
	if !SelfSigned(leaf) {
		t.Fatal("not self-signed")
	}

	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	for _, name := range []string{"localhost", "127.0.0.1", "::1"} {
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: pool, CurrentTime: testNow}); err != nil {
			t.Errorf("verify %s: %v", name, err)
		}
	}
	// Trusted as a CA, it cannot vouch for another site.
	other, _, _, _ := issue(t, &x509.Certificate{DNSNames: []string{"bank.example"}}, leaf, key)
	if _, err := other.Verify(x509.VerifyOptions{DNSName: "bank.example", Roots: pool, CurrentTime: testNow}); err == nil {
		t.Fatal("a certificate for another name verified under the self-signed one")
	}
	own, _, _, _ := issue(t, &x509.Certificate{DNSNames: []string{"localhost"}}, leaf, key)
	if _, err := own.Verify(x509.VerifyOptions{DNSName: "localhost", Roots: pool, CurrentTime: testNow}); err != nil {
		t.Fatalf("a certificate for its own name: %v", err)
	}
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

func TestLoadOrCreate(t *testing.T) {
	cfg := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cfg, DirName), 0755); err != nil {
		t.Fatal(err)
	}
	s := New(cfg)
	reason, err := s.LoadOrCreate(testNow)
	if err != nil || !strings.Contains(reason, "no certificate") {
		t.Fatalf("first start: %q %v", reason, err)
	}
	first := Fingerprint(s.Current().Leaf)
	if m := mode(t, s.Dir()); m != 0700 {
		t.Errorf("dir mode %v", m)
	}
	for _, f := range []string{certFile, keyFile} {
		if m := mode(t, filepath.Join(s.Dir(), f)); m != 0600 {
			t.Errorf("%s mode %v", f, m)
		}
	}
	keyText, _ := os.ReadFile(filepath.Join(s.Dir(), keyFile))
	if der, err := openKey(keyText); err != nil {
		t.Fatalf("key file does not decrypt: %v", err)
	} else if _, err := x509.ParsePKCS8PrivateKey(der); err != nil {
		t.Fatalf("key file does not hold a PKCS#8 key: %v", err)
	}

	// A good pair is kept.
	s2 := New(cfg)
	if reason, err := s2.LoadOrCreate(testNow.Add(24 * time.Hour)); err != nil || reason != "" {
		t.Fatalf("second start: %q %v", reason, err)
	}
	if got := Fingerprint(s2.Current().Leaf); got != first {
		t.Fatalf("certificate replaced on a normal start: %s -> %s", first, got)
	}

	replaced := func(name, wantReason string) {
		t.Helper()
		s := New(cfg)
		before := ""
		if c, _ := os.ReadFile(filepath.Join(cfg, DirName, certFile)); len(c) > 0 {
			before = string(c)
		}
		reason, err := s.LoadOrCreate(testNow)
		if err != nil || !strings.Contains(reason, wantReason) {
			t.Fatalf("%s: reason %q err %v, want %q", name, reason, err, wantReason)
		}
		after, _ := os.ReadFile(filepath.Join(cfg, DirName, certFile))
		if string(after) == before || s.Current() == nil || Fingerprint(s.Current().Leaf) == first {
			t.Fatalf("%s: certificate not replaced", name)
		}
	}

	os.WriteFile(filepath.Join(cfg, DirName, certFile), []byte("not a certificate\n"), 0600)
	replaced("damaged", "not a usable pair")

	other, _ := Generate(testNow)
	otherKey, _ := sealPrivateKey(other.PrivateKey)
	os.WriteFile(filepath.Join(cfg, DirName, keyFile), otherKey, 0600)
	replaced("key of another certificate", "not a usable pair")

	if _, err := New(cfg).Renew(testNow.Add(-900 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	replaced("expired", "expired on")

	os.Remove(filepath.Join(cfg, DirName, keyFile))
	replaced("missing key", "no certificate")
}

func TestLoadDoesNotCreate(t *testing.T) {
	s := New(t.TempDir())
	if p := s.Load(testNow); !strings.Contains(p, "no certificate") || s.Current() != nil {
		t.Fatalf("Load on an empty folder: %q %v", p, s.Current())
	}
	if _, err := os.Stat(s.Dir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load created %s", s.Dir())
	}
}

func TestRenewAndGetCertificate(t *testing.T) {
	s := New(t.TempDir())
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
	if p := New(filepath.Dir(s.Dir())).Load(testNow); p != "" {
		t.Fatalf("renewed files do not load: %s", p)
	}
}

// issue makes a certificate from tmpl, signed by parent (self-signed when
// parent is nil), and returns it with its ECDSA key and both as PEM.
func issue(t *testing.T, tmpl *x509.Certificate, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, *ecdsa.PrivateKey, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	}
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = testNow.Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = testNow.Add(90 * 24 * time.Hour)
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(key)
	return c, key,
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
}

func caAndLeaf(t *testing.T, leafTmpl *x509.Certificate) (caPEM, leafPEM, leafKeyPEM string) {
	t.Helper()
	ca, caKey, caPEM, _ := issue(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotAfter: testNow.Add(3650 * 24 * time.Hour),
	}, nil, nil)
	leafTmpl.Subject = pkix.Name{CommonName: "nf.example"}
	if leafTmpl.DNSNames == nil {
		leafTmpl.DNSNames = []string{"nf.example"}
	}
	_, _, leafPEM, leafKeyPEM = issue(t, leafTmpl, ca, caKey)
	return caPEM, leafPEM, leafKeyPEM
}

func wantInputErr(t *testing.T, name string, err error, contains string) {
	t.Helper()
	var ie *InputError
	if !errors.As(err, &ie) || !strings.Contains(err.Error(), contains) {
		t.Errorf("%s: %v, want an InputError containing %q", name, err, contains)
	}
}

func TestCheck(t *testing.T) {
	caPEM, leafPEM, keyPEM := caAndLeaf(t, &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	_, _, otherKey := caAndLeaf(t, &x509.Certificate{})

	c, warning, err := Check(leafPEM+caPEM, keyPEM, "", testNow)
	if err != nil || warning != "" {
		t.Fatalf("good chain: %v %q", err, warning)
	}
	if len(c.Certificate) != 2 || c.Leaf.Subject.CommonName != "nf.example" || SelfSigned(c.Leaf) {
		t.Fatalf("chain %d leaf %v", len(c.Certificate), c.Leaf.Subject)
	}

	_, _, err = Check("", keyPEM, "", testNow)
	wantInputErr(t, "empty certificate", err, "no PEM block")
	_, _, err = Check(leafPEM, "", "", testNow)
	wantInputErr(t, "empty key", err, "no PEM block")
	_, _, err = Check(keyPEM, leafPEM, "", testNow)
	wantInputErr(t, "swapped", err, "may be swapped")
	_, _, err = Check(leafPEM, leafPEM, "", testNow)
	wantInputErr(t, "certificate in the key field", err, "may be swapped")
	_, _, err = Check(leafPEM+keyPEM, keyPEM, "", testNow)
	wantInputErr(t, "key in the certificate field", err, "only certificates")
	_, _, err = Check(leafPEM, otherKey, "", testNow)
	wantInputErr(t, "key of another certificate", err, "do not belong together")
	_, _, err = Check(caPEM+leafPEM, keyPEM, "", testNow)
	wantInputErr(t, "chain in the wrong order", err, "server's own certificate first")

	// openssl ecparam -genkey writes the curve before the key.
	keyWithParams := "-----" + "BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n" + keyPEM
	if _, _, err := Check(leafPEM, keyWithParams, "", testNow); err != nil {
		t.Errorf("key after EC PARAMETERS: %v", err)
	}

	_, _, err = Check(leafPEM, keyPEM, "", testNow.Add(100*24*time.Hour))
	wantInputErr(t, "expired", err, "expired on")

	_, clientPEM, clientKey := caAndLeaf(t, &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	_, _, err = Check(clientPEM, clientKey, "", testNow)
	wantInputErr(t, "client-only EKU", err, "serverAuth")

	_, noEKU, noEKUKey := caAndLeaf(t, &x509.Certificate{})
	if _, _, err := Check(noEKU, noEKUKey, "", testNow); err != nil {
		t.Errorf("no EKU: %v", err)
	}

	_, future, futureKey := caAndLeaf(t, &x509.Certificate{NotBefore: testNow.Add(2 * time.Hour)})
	if _, warning, err := Check(future, futureKey, "", testNow); err != nil || !strings.Contains(warning, "not valid until") {
		t.Errorf("not valid yet: %v %q", err, warning)
	}
}

func TestInstall(t *testing.T) {
	s := New(t.TempDir())
	if _, err := s.LoadOrCreate(testNow); err != nil {
		t.Fatal(err)
	}
	old := s.Current()
	caPEM, leafPEM, keyPEM := caAndLeaf(t, &x509.Certificate{})
	if _, _, err := s.Install(caPEM+leafPEM, keyPEM, "", testNow); err == nil || s.Current() != old {
		t.Fatalf("a refused pair was installed: %v", err)
	}
	prev, _, err := s.Install(leafPEM+caPEM, keyPEM, "", testNow)
	if err != nil || prev != old || s.Current().Leaf.Subject.CommonName != "nf.example" {
		t.Fatalf("install: %v", err)
	}
	s2 := New(filepath.Dir(s.Dir()))
	if p := s2.Load(testNow); p != "" || len(s2.Current().Certificate) != 2 {
		t.Fatalf("installed chain does not load back: %q", p)
	}
	if m := mode(t, filepath.Join(s.Dir(), keyFile)); m != 0600 {
		t.Errorf("key mode %v", m)
	}
}

// encryptPBES2 encrypts a PKCS#8 key the way openssl pkcs8 -topk8 -v2 does.
// A nil prfOID leaves the PRF out, which means HMAC-SHA1.
func encryptPBES2(t *testing.T, pkcs8 []byte, pass string, prfOID asn1.ObjectIdentifier, prf func() hash.Hash, cipherOID asn1.ObjectIdentifier, keyLen int) string {
	t.Helper()
	salt := make([]byte, 16)
	iv := make([]byte, aes.BlockSize)
	rand.Read(salt)
	rand.Read(iv)
	const iter = 2048
	key, err := pbkdf2.Key(prf, pass, salt, iter, keyLen)
	if err != nil {
		t.Fatal(err)
	}
	n := aes.BlockSize - len(pkcs8)%aes.BlockSize
	padded := append(append([]byte{}, pkcs8...), []byte(strings.Repeat(string(rune(n)), n))...)
	block, _ := aes.NewCipher(key)
	enc := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(enc, padded)

	kdf := pbkdf2Params{Salt: salt, IterationCount: iter}
	if prfOID != nil {
		kdf.PRF = pkix.AlgorithmIdentifier{Algorithm: prfOID, Parameters: asn1.NullRawValue}
	}
	kdfDER, err := asn1.Marshal(kdf)
	if err != nil {
		t.Fatal(err)
	}
	ivDER, _ := asn1.Marshal(iv)
	paramsDER, err := asn1.Marshal(pbes2Params{
		KeyDerivationFunc: pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdfDER}},
		EncryptionScheme:  pkix.AlgorithmIdentifier{Algorithm: cipherOID, Parameters: asn1.RawValue{FullBytes: ivDER}},
	})
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(encryptedPrivateKeyInfo{
		Algorithm:     pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: paramsDER}},
		EncryptedData: enc,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der}))
}

func TestEncryptedKeys(t *testing.T) {
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	selfSigned := func(key crypto.Signer) string {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "nf.example"},
			DNSNames: []string{"nf.example"}, NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	ecCert, rsaCert := selfSigned(ecKey), selfSigned(rsaKey)
	ecPKCS8, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	rsaPKCS8, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	ecSEC1, _ := x509.MarshalECPrivateKey(ecKey)
	const pass = "open sesame"

	legacy := func(typ string, der []byte, alg x509.PEMCipher) string {
		b, err := x509.EncryptPEMBlock(rand.Reader, typ, der, []byte(pass), alg) //nolint:staticcheck // the format under test
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(b))
	}
	sha256OID := asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	aes256 := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	aes128 := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}

	cases := []struct {
		name, cert, key string
	}{
		{"PBES2 SHA-256 AES-256 EC", ecCert, encryptPBES2(t, ecPKCS8, pass, sha256OID, sha256.New, aes256, 32)},
		{"PBES2 SHA-1 AES-128 RSA", rsaCert, encryptPBES2(t, rsaPKCS8, pass, nil, sha1.New, aes128, 16)},
		{"Proc-Type EC AES-256", ecCert, legacy("EC PRIVATE KEY", ecSEC1, x509.PEMCipherAES256)},
		{"Proc-Type RSA AES-128", rsaCert, legacy("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey), x509.PEMCipherAES128)},
	}
	for _, tc := range cases {
		c, _, err := Check(tc.cert, tc.key, pass, testNow)
		if err != nil {
			t.Errorf("%s, right passphrase: %v", tc.name, err)
			continue
		}
		var want crypto.Signer = ecKey
		if strings.Contains(tc.name, "RSA") {
			want = rsaKey
		}
		if got, ok := c.PrivateKey.(crypto.Signer); !ok || !got.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(want.Public()) {
			t.Errorf("%s: decrypted key differs", tc.name)
		}
		if _, _, err := Check(tc.cert, tc.key, "wrong", testNow); !errors.Is(err, ErrKeyPassWrong) {
			t.Errorf("%s, wrong passphrase: %v", tc.name, err)
		}
		if _, _, err := Check(tc.cert, tc.key, "", testNow); !errors.Is(err, ErrKeyPassRequired) {
			t.Errorf("%s, no passphrase: %v", tc.name, err)
		}
	}

	// Installed, the key is stored decrypted, and the passphrase is not
	// needed again.
	s := New(t.TempDir())
	if _, _, err := s.Install(ecCert, cases[0].key, pass, testNow); err != nil {
		t.Fatal(err)
	}
	sealed, _ := os.ReadFile(filepath.Join(s.Dir(), keyFile))
	der, err := openKey(sealed)
	if err != nil || strings.Contains(string(sealed), pass) {
		t.Fatalf("stored key: %v", err)
	}
	stored := keyPEM(der)
	if p := New(filepath.Dir(s.Dir())).Load(testNow); p != "" {
		t.Fatalf("stored key does not load: %s", p)
	}

	// A scheme that is not supported is named.
	pbes1 := encryptPBES2(t, ecPKCS8, pass, sha256OID, sha256.New, aes256, 32)
	b, _ := pem.Decode([]byte(pbes1))
	var info encryptedPrivateKeyInfo
	asn1.Unmarshal(b.Bytes, &info)
	info.Algorithm = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 10}, Parameters: asn1.NullRawValue}
	der, _ = asn1.Marshal(info)
	_, _, err = Check(ecCert, string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})), pass, testNow)
	wantInputErr(t, "PBES1", err, "PBES1 (SHA-1, DES)")

	_, _, err = Check(ecCert, encryptPBES2(t, ecPKCS8, pass, asn1.ObjectIdentifier{1, 2, 3, 4}, sha256.New, aes256, 32), pass, testNow)
	wantInputErr(t, "unknown PRF", err, "1.2.3.4")

	if _, err := tls.X509KeyPair([]byte(ecCert), stored); err != nil {
		t.Fatalf("stored key does not pair with its certificate: %v", err)
	}
}

func TestIssuedByCA(t *testing.T) {
	s := New(t.TempDir())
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

// The key and the certificate are two files. A failed write of the second
// (a full disk, a crash) used to leave a new key beside the old certificate:
// the pair no longer matched, and the next start replaced it with a new
// self-signed certificate, losing an installed CA-issued one.
func TestPutFailureKeepsThePair(t *testing.T) {
	cfg := t.TempDir()
	s := New(cfg)
	if _, err := s.LoadOrCreate(testNow); err != nil {
		t.Fatal(err)
	}
	old := Fingerprint(s.Current().Leaf)

	writeFile = func(path string, data []byte) error {
		if strings.HasPrefix(filepath.Base(path), certFile) {
			return errors.New("no space left on device")
		}
		return writeFileAtomic(path, data)
	}
	defer func() { writeFile = writeFileAtomic }()
	if _, err := s.Renew(testNow); err == nil {
		t.Fatal("Renew reported success although the certificate was not written")
	}
	if got := Fingerprint(s.Current().Leaf); got != old {
		t.Error("the certificate in use changed although it was not stored")
	}
	s2 := New(cfg)
	if p := s2.Load(testNow); p != "" {
		t.Fatalf("the stored pair no longer loads: %s", p)
	}
	if got := Fingerprint(s2.Current().Leaf); got != old {
		t.Error("the stored certificate is not the old one")
	}
}

// A write of the pair that stopped part way, at each point a crash could
// leave it, loads as one whole pair: the new one when both new files were
// complete, the old one otherwise.
func TestLoadFinishesAnInterruptedPut(t *testing.T) {
	stages := []struct {
		name    string
		leave   func(dir string) // turn a finished put back into a stopped one
		wantNew bool
	}{
		{"new key only", func(dir string) {
			// cert.pem.new was never written: undo the renames and drop it.
			mv(t, filepath.Join(dir, keyFile), filepath.Join(dir, keyFile+newSuffix))
			os.Remove(filepath.Join(dir, certFile))
		}, false},
		{"both new, none renamed", func(dir string) {
			mv(t, filepath.Join(dir, keyFile), filepath.Join(dir, keyFile+newSuffix))
			mv(t, filepath.Join(dir, certFile), filepath.Join(dir, certFile+newSuffix))
		}, true},
		{"key renamed, certificate not", func(dir string) {
			mv(t, filepath.Join(dir, certFile), filepath.Join(dir, certFile+newSuffix))
		}, true},
	}
	for _, st := range stages {
		t.Run(st.name, func(t *testing.T) {
			cfg := t.TempDir()
			s := New(cfg)
			if _, err := s.LoadOrCreate(testNow); err != nil {
				t.Fatal(err)
			}
			dir := s.Dir()
			oldCert, _ := os.ReadFile(filepath.Join(dir, certFile))
			oldKey, _ := os.ReadFile(filepath.Join(dir, keyFile))
			oldFP := Fingerprint(s.Current().Leaf)
			if _, err := s.Renew(testNow); err != nil {
				t.Fatal(err)
			}
			newFP := Fingerprint(s.Current().Leaf)
			st.leave(dir)
			if !st.wantNew {
				// The old pair is what a put that stopped early leaves.
				os.WriteFile(filepath.Join(dir, certFile), oldCert, 0600)
				os.WriteFile(filepath.Join(dir, keyFile), oldKey, 0600)
			}

			s2 := New(cfg)
			if p := s2.Load(testNow); p != "" {
				t.Fatalf("does not load: %s", p)
			}
			want := oldFP
			if st.wantNew {
				want = newFP
			}
			if got := Fingerprint(s2.Current().Leaf); got != want {
				t.Errorf("loaded the wrong pair (new wanted: %v)", st.wantNew)
			}
			for _, f := range []string{keyFile + newSuffix, certFile + newSuffix} {
				if _, err := os.Stat(filepath.Join(dir, f)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s left behind", f)
				}
			}
		})
	}
}

func mv(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

// withMachineID points the machine ID the key is sealed with at a file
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

func TestKeyIsSealedToTheMachine(t *testing.T) {
	withMachineID(t, "0123456789abcdef0123456789abcdef")
	cfg := t.TempDir()
	s := New(cfg)
	if _, err := s.LoadOrCreate(testNow); err != nil {
		t.Fatal(err)
	}
	fp := Fingerprint(s.Current().Leaf)
	keyPath := filepath.Join(s.Dir(), keyFile)
	sealed, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sealed), "PRIVATE KEY") || strings.Contains(string(sealed), "-----BEGIN") {
		t.Fatal("the stored key is PEM")
	}
	if !strings.HasPrefix(string(sealed), string(keyMagic)) {
		t.Fatalf("the stored key does not start with %q", keyMagic)
	}
	if m := mode(t, keyPath); m != 0600 {
		t.Errorf("%s mode %v", keyFile, m)
	}
	if _, err := os.Stat(filepath.Join(s.Dir(), plainKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s written: %v", plainKeyFile, err)
	}

	// Another machine, or this one with a new machine ID, cannot use it.
	withMachineID(t, "fedcba9876543210fedcba9876543210")
	s2 := New(cfg)
	if p := s2.Load(testNow); !strings.Contains(p, "cannot be decrypted") || !strings.Contains(p, "may have changed") || s2.Current() != nil {
		t.Fatalf("Load with another machine ID: %q", p)
	}
	if after, _ := os.ReadFile(keyPath); string(after) != string(sealed) {
		t.Fatal("Load changed the key it could not decrypt")
	}

	withMachineID(t, "0123456789abcdef0123456789abcdef")
	s3 := New(cfg)
	if p := s3.Load(testNow); p != "" || Fingerprint(s3.Current().Leaf) != fp {
		t.Fatalf("Load with the same machine ID: %q", p)
	}

	// Started with the other ID, a new self-signed certificate is made.
	withMachineID(t, "fedcba9876543210fedcba9876543210")
	s4 := New(cfg)
	reason, err := s4.LoadOrCreate(testNow)
	if err != nil || !strings.Contains(reason, "may have changed") || Fingerprint(s4.Current().Leaf) == fp {
		t.Fatalf("LoadOrCreate with another machine ID: %q %v", reason, err)
	}
	if p := New(cfg).Load(testNow); p != "" {
		t.Fatalf("the new pair does not load: %s", p)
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

// writePlainPair stores c as version 4.0.0 did: cert.pem and an
// unencrypted key.pem.
func writePlainPair(t *testing.T, dir string, c *tls.Certificate) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, certFile), []byte(ChainPEM(c)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, plainKeyFile), keyPEM(der), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestPlainKeyIsEncrypted(t *testing.T) {
	withMachineID(t, "0123456789abcdef0123456789abcdef")
	cfg := t.TempDir()
	dir := filepath.Join(cfg, DirName)
	old, _ := Generate(testNow)
	writePlainPair(t, dir, old)

	s := New(cfg)
	if p := s.Load(testNow); p != "" {
		t.Fatalf("a plain pair does not load: %s", p)
	}
	if got := Fingerprint(s.Current().Leaf); got != Fingerprint(old.Leaf) {
		t.Fatal("loaded another certificate than the stored one")
	}
	if _, err := os.Stat(filepath.Join(dir, plainKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s not removed: %v", plainKeyFile, err)
	}
	if m := mode(t, filepath.Join(dir, keyFile)); m != 0600 {
		t.Errorf("%s mode %v", keyFile, m)
	}
	if n := s.Notice(); !strings.Contains(n, "encrypted "+plainKeyFile) {
		t.Errorf("notice %q", n)
	}
	sealed, _ := os.ReadFile(filepath.Join(dir, keyFile))
	der, err := openKey(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair([]byte(ChainPEM(old)), keyPEM(der)); err != nil {
		t.Fatalf("key.enc does not hold the key of cert.pem: %v", err)
	}

	s2 := New(cfg)
	if p := s2.Load(testNow); p != "" || Fingerprint(s2.Current().Leaf) != Fingerprint(old.Leaf) || s2.Notice() != "" {
		t.Fatalf("second start: %q %q", p, s2.Notice())
	}

	// Both there: key.enc is used and key.pem removed.
	writePlainPair(t, dir, old)
	s3 := New(cfg)
	if p := s3.Load(testNow); p != "" || Fingerprint(s3.Current().Leaf) != Fingerprint(old.Leaf) {
		t.Fatalf("with both keys: %q", p)
	}
	if _, err := os.Stat(filepath.Join(dir, plainKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s beside %s not removed: %v", plainKeyFile, keyFile, err)
	}
	if n := s3.Notice(); !strings.Contains(n, "removed the unencrypted") {
		t.Errorf("notice %q", n)
	}

	// An older version run in between wrote a new pair as cert.pem and
	// key.pem beside the key.enc of the old one.
	newer, _ := Generate(testNow)
	writePlainPair(t, dir, newer)
	s4 := New(cfg)
	if p := s4.Load(testNow); p != "" || Fingerprint(s4.Current().Leaf) != Fingerprint(newer.Leaf) {
		t.Fatalf("after an older version renewed: %q", p)
	}
	if _, err := os.Stat(filepath.Join(dir, plainKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s not removed: %v", plainKeyFile, err)
	}
	if p := New(cfg).Load(testNow); p != "" {
		t.Fatalf("the re-encrypted pair does not load: %s", p)
	}
}

func TestUnusablePlainKeyIsKept(t *testing.T) {
	withMachineID(t, "0123456789abcdef0123456789abcdef")
	cfg := t.TempDir()
	dir := filepath.Join(cfg, DirName)
	a, _ := Generate(testNow)
	b, _ := Generate(testNow)
	writePlainPair(t, dir, b)
	if err := os.WriteFile(filepath.Join(dir, certFile), []byte(ChainPEM(a)), 0600); err != nil {
		t.Fatal(err)
	}
	plain, _ := os.ReadFile(filepath.Join(dir, plainKeyFile))

	s := New(cfg)
	if p := s.Load(testNow); !strings.Contains(p, "not a usable pair") || s.Current() != nil {
		t.Fatalf("a mismatched plain pair: %q", p)
	}
	if after, err := os.ReadFile(filepath.Join(dir, plainKeyFile)); err != nil || string(after) != string(plain) {
		t.Fatalf("%s changed: %v", plainKeyFile, err)
	}
	if _, err := os.Stat(filepath.Join(dir, keyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s written for an unusable pair: %v", keyFile, err)
	}

	// Beside a key.enc that does not decrypt, it is kept too, and the
	// problem named is the key.enc one.
	withMachineID(t, "fedcba9876543210fedcba9876543210")
	sealed, _ := sealPrivateKey(a.PrivateKey)
	os.WriteFile(filepath.Join(dir, keyFile), sealed, 0600)
	withMachineID(t, "0123456789abcdef0123456789abcdef")
	if p := New(cfg).Load(testNow); !strings.Contains(p, "may have changed") {
		t.Fatalf("an undecryptable key.enc and a mismatched key.pem: %q", p)
	}
	if after, err := os.ReadFile(filepath.Join(dir, plainKeyFile)); err != nil || string(after) != string(plain) {
		t.Fatalf("%s changed: %v", plainKeyFile, err)
	}
}
