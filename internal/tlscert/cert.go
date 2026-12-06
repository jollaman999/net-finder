// Package tlscert makes, loads and replaces the certificate the web UI is
// served with over HTTPS. The certificate chain is kept as a PEM file and its
// private key encrypted with a key made from /etc/machine-id (see sealKey),
// both mode 0600, in the tls folder of the config directory.
package tlscert

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DirName is the folder inside the config directory the files are kept in.
const DirName = "tls"

const (
	certFile = "cert.pem"
	keyFile  = "key.enc"
	// plainKeyFile is the unencrypted key version 4.0.0 and older kept.
	plainKeyFile = "key.pem"

	// validity is the longest Apple accepts for a TLS server certificate,
	// including one a user trusted by hand.
	validity = 825 * 24 * time.Hour
	// clockSkew backdates the start so a client whose clock is a little
	// behind still accepts a certificate made a moment ago.
	clockSkew  = time.Hour
	serialBits = 128
)

// InputError is a certificate or key that was sent and is refused. The
// message says what is wrong with it.
type InputError struct{ Msg string }

func (e *InputError) Error() string { return e.Msg }

func inputErr(format string, args ...any) error {
	return &InputError{Msg: fmt.Sprintf(format, args...)}
}

// Store holds the certificate in use and writes it to its files. The
// certificate is swapped atomically, so a replacement applies to the next
// TLS handshake without a restart.
type Store struct {
	dir    string
	mu     sync.Mutex // serialises access to the files and notice
	cur    atomic.Pointer[inUse]
	notice string
}

type inUse struct {
	cert       *tls.Certificate
	selfSigned bool
}

func (s *Store) set(c *tls.Certificate) *tls.Certificate {
	prev := s.cur.Swap(&inUse{cert: c, selfSigned: SelfSigned(c.Leaf)})
	if prev == nil {
		return nil
	}
	return prev.cert
}

// New returns a store for configDir/tls with no certificate in use yet.
func New(configDir string) *Store {
	return &Store{dir: filepath.Join(configDir, DirName)}
}

// Dir is the folder the files are kept in.
func (s *Store) Dir() string { return s.dir }

// Current is the certificate in use, nil when there is none.
func (s *Store) Current() *tls.Certificate {
	if u := s.cur.Load(); u != nil {
		return u.cert
	}
	return nil
}

// IssuedByCA reports whether the certificate in use was issued by a
// certificate authority rather than signed by itself.
func (s *Store) IssuedByCA() bool {
	u := s.cur.Load()
	return u != nil && !u.selfSigned
}

// GetCertificate is the tls.Config hook: it hands every handshake the
// certificate in use at that moment.
func (s *Store) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := s.Current()
	if c == nil {
		return nil, errors.New("no TLS certificate is loaded")
	}
	return c, nil
}

// Notice says what the last Load or LoadOrCreate did to the files beyond
// reading them, such as encrypting an unencrypted key.pem into key.enc. It
// is empty when it did nothing more.
func (s *Store) Notice() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.notice
}

// Load puts the stored certificate in use. When there is none, or it cannot
// be used, nothing changes and the returned string says why.
func (s *Store) Load(now time.Time) string {
	c, problem := s.read(now)
	if c != nil {
		s.set(c)
	}
	return problem
}

// LoadOrCreate puts the stored certificate in use, or makes and stores a
// new self-signed one when there is none or it cannot be used. reason is
// empty when the stored one was used and says why otherwise.
func (s *Store) LoadOrCreate(now time.Time) (reason string, err error) {
	c, problem := s.read(now)
	if c != nil {
		s.set(c)
		return "", nil
	}
	if _, err := s.Renew(now); err != nil {
		return problem, err
	}
	return problem, nil
}

func (s *Store) read(now time.Time) (*tls.Certificate, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notice = ""
	if err := s.finishPut(); err != nil {
		return nil, fmt.Sprintf("cannot finish replacing the certificate in %s: %v", s.dir, err)
	}
	certPEM, err := os.ReadFile(s.path(certFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, "there is no certificate in " + s.dir
	}
	if err != nil {
		return nil, fmt.Sprintf("cannot read %s: %v", certFile, err)
	}
	sealed, err := os.ReadFile(s.path(keyFile))
	if errors.Is(err, os.ErrNotExist) {
		return s.adoptPlainKey(certPEM, now)
	}
	if err != nil {
		return nil, fmt.Sprintf("cannot read %s: %v", keyFile, err)
	}
	var c *tls.Certificate
	var problem string
	if keyDER, err := openKey(sealed); err != nil {
		problem = fmt.Sprintf("the private key in %s: %v", s.dir, err)
	} else {
		c, problem = pair(certPEM, keyPEM(keyDER), s.dir, now)
	}
	if c == nil {
		// An older version run in between finds no key.pem and writes a
		// new pair as cert.pem and key.pem, leaving key.enc behind.
		if pc, _ := s.adoptPlainKey(certPEM, now); pc != nil {
			return pc, ""
		}
		return nil, problem
	}
	if err := os.Remove(s.path(plainKeyFile)); err == nil {
		syncDir(s.dir)
		s.notice = fmt.Sprintf("removed the unencrypted %s left beside %s", plainKeyFile, keyFile)
	} else if !errors.Is(err, os.ErrNotExist) {
		s.notice = fmt.Sprintf("cannot remove the unencrypted %s left beside %s: %v", plainKeyFile, keyFile, err)
	}
	return c, ""
}

// adoptPlainKey takes the unencrypted key.pem of version 4.0.0 and older.
// When it and cert.pem are a usable pair, the key is encrypted into key.enc
// and key.pem removed. Otherwise nothing changes. The caller holds s.mu.
func (s *Store) adoptPlainKey(certPEM []byte, now time.Time) (*tls.Certificate, string) {
	plain, err := os.ReadFile(s.path(plainKeyFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, "there is no certificate in " + s.dir
	}
	if err != nil {
		return nil, fmt.Sprintf("cannot read %s: %v", plainKeyFile, err)
	}
	c, problem := pair(certPEM, plain, s.dir, now)
	if c == nil {
		return nil, problem
	}
	sealed, err := sealPrivateKey(c.PrivateKey)
	if err == nil {
		err = writeFile(s.path(keyFile), sealed)
	}
	if err != nil {
		s.notice = fmt.Sprintf("cannot encrypt %s into %s (%v); the key stays unencrypted", plainKeyFile, keyFile, err)
		return c, ""
	}
	if err := os.Remove(s.path(plainKeyFile)); err != nil {
		s.notice = fmt.Sprintf("encrypted %s into %s but cannot remove %s: %v", plainKeyFile, keyFile, plainKeyFile, err)
		return c, ""
	}
	syncDir(s.dir)
	s.notice = fmt.Sprintf("encrypted %s into %s and removed %s", plainKeyFile, keyFile, plainKeyFile)
	return c, ""
}

// pair reads a certificate chain and its key as stored in dir and checks
// that they can be served at now.
func pair(certPEM, keyPEM []byte, dir string, now time.Time) (*tls.Certificate, string) {
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Sprintf("the certificate and key in %s are not a usable pair: %v", dir, err)
	}
	if c.Leaf == nil {
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil, fmt.Sprintf("the certificate in %s cannot be parsed: %v", dir, err)
		}
	}
	if now.After(c.Leaf.NotAfter) {
		return nil, "the certificate expired on " + c.Leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	return &c, ""
}

func keyPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// Renew makes a new self-signed certificate, stores it and puts it in use.
// It returns the certificate it replaced, nil if there was none.
func (s *Store) Renew(now time.Time) (*tls.Certificate, error) {
	c, err := Generate(now)
	if err != nil {
		return nil, err
	}
	return s.put(c)
}

// Install checks the certificate chain and key that were sent (see Check),
// stores them and puts them in use. It returns the certificate it replaced
// and a warning when the new one is not valid yet.
func (s *Store) Install(certPEM, keyPEM, keyPass string, now time.Time) (prev *tls.Certificate, warning string, err error) {
	c, warning, err := Check(certPEM, keyPEM, keyPass, now)
	if err != nil {
		return nil, "", err
	}
	prev, err = s.put(c)
	if err != nil {
		return nil, "", err
	}
	return prev, warning, nil
}

func (s *Store) put(c *tls.Certificate) (*tls.Certificate, error) {
	sealed, err := sealPrivateKey(c.PrivateKey)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.dir, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(s.dir, 0700); err != nil {
		return nil, err
	}
	// The pair is two files, so neither replaces the one in place until both
	// are written in full beside them: key.enc.new first, then cert.pem.new.
	// finishPut renames them in that order, and on the next start a
	// cert.pem.new left over means both were complete, a key.enc.new alone
	// means the write stopped half way and the old pair still stands.
	keyNew, certNew := s.path(keyFile)+newSuffix, s.path(certFile)+newSuffix
	if err := writeFile(keyNew, sealed); err != nil {
		os.Remove(keyNew)
		return nil, err
	}
	if err := writeFile(certNew, []byte(ChainPEM(c))); err != nil {
		os.Remove(keyNew)
		os.Remove(certNew)
		return nil, err
	}
	if err := s.finishPut(); err != nil {
		return nil, err
	}
	return s.set(c), nil
}

const newSuffix = ".new"

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

// finishPut completes or drops a write of the pair that put began. The
// caller holds s.mu.
func (s *Store) finishPut() error {
	keyNew, certNew := s.path(keyFile)+newSuffix, s.path(certFile)+newSuffix
	if _, err := os.Stat(certNew); err != nil {
		// No complete new pair: drop a lone new key, keep the old pair.
		if err := os.Remove(keyNew); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.Rename(keyNew, s.path(keyFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err // the key was renamed already when it is gone
	}
	if err := os.Rename(certNew, s.path(certFile)); err != nil {
		return err
	}
	syncDir(s.dir)
	return nil
}

// machineIDPath is read for the key that encrypts the private key; tests
// point it elsewhere.
var machineIDPath = "/etc/machine-id"

// keyMagic starts key.enc and names its format: version 1 is a 12-byte
// nonce and the AES-256-GCM sealed PKCS#8 DER of the key, with keyMagic as
// additional data.
var keyMagic = []byte("NFKEY1\n")

// sealKey is the AES-256 key for key.enc: the SHA-256 of a salt and
// /etc/machine-id, as alerts.dat does with its own salt. Without a machine
// ID it falls back to the host name, as alerts.dat does.
func sealKey() []byte {
	id, err := os.ReadFile(machineIDPath)
	if err != nil {
		h, _ := os.Hostname()
		id = []byte(h)
	}
	sum := sha256.Sum256(append([]byte("net-finder-tls-key:"), id...))
	return sum[:]
}

func keyAEAD() (cipher.AEAD, error) {
	block, err := aes.NewCipher(sealKey())
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealPrivateKey encrypts key into the key.enc format.
func sealPrivateKey(key crypto.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encoding the private key: %w", err)
	}
	aead, err := keyAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(append([]byte{}, keyMagic...), nonce...)
	return aead.Seal(out, nonce, der, keyMagic), nil
}

// openKey decrypts key.enc into the PKCS#8 DER of the key.
func openKey(sealed []byte) ([]byte, error) {
	aead, err := keyAEAD()
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(sealed, keyMagic) || len(sealed) < len(keyMagic)+aead.NonceSize()+aead.Overhead() {
		return nil, fmt.Errorf("%s is not in a format this version reads", keyFile)
	}
	body := sealed[len(keyMagic):]
	der, err := aead.Open(nil, body[:aead.NonceSize()], body[aead.NonceSize():], keyMagic)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be decrypted on this machine; %s may have changed since it was stored (a reinstalled OS, or a container recreated without it mounted)", keyFile, machineIDPath)
	}
	return der, nil
}

// syncDir makes the renames in dir durable. A failure only weakens that, so
// it is not reported.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

// Check reads a certificate chain and its private key as they were pasted.
// keyPass decrypts the key when it is encrypted. A refusal is an
// *InputError that says which field is wrong and how. A certificate that is
// not valid yet is taken, with a warning.
func Check(certPEM, keyPEM, keyPass string, now time.Time) (*tls.Certificate, string, error) {
	certBlocks := pemBlocks(certPEM)
	if len(certBlocks) == 0 {
		return nil, "", inputErr("the certificate field holds no PEM block; paste the text that starts with -----BEGIN CERTIFICATE-----")
	}
	for i, b := range certBlocks {
		if b.Type == "CERTIFICATE" {
			continue
		}
		if i == 0 && strings.HasSuffix(b.Type, "PRIVATE KEY") {
			return nil, "", inputErr("the certificate field holds a %s block; the certificate and key fields may be swapped", b.Type)
		}
		return nil, "", inputErr("the certificate field holds a %s block; put only certificates in it, the server's own first", b.Type)
	}

	var keyBlock *pem.Block
	var keyTypes []string
	for _, b := range pemBlocks(keyPEM) {
		keyTypes = append(keyTypes, b.Type)
		if strings.HasSuffix(b.Type, "PRIVATE KEY") {
			keyBlock = b
			break
		}
	}
	switch {
	case keyBlock == nil && len(keyTypes) == 0:
		return nil, "", inputErr("the key field holds no PEM block; paste the whole private key file")
	case keyBlock == nil && keyTypes[0] == "CERTIFICATE":
		return nil, "", inputErr("the key field holds a CERTIFICATE block; the certificate and key fields may be swapped")
	case keyBlock == nil:
		return nil, "", inputErr("the key field holds no private key (found %s)", strings.Join(keyTypes, ", "))
	}
	plainKey, err := unlockKey(keyBlock, keyPass)
	if err != nil {
		return nil, "", err
	}

	chain := pemEncode(certBlocks)
	c, err := tls.X509KeyPair(chain, plainKey)
	if err != nil {
		for _, b := range certBlocks[1:] {
			if _, e := tls.X509KeyPair(pem.EncodeToMemory(b), plainKey); e == nil {
				return nil, "", inputErr("the key belongs to a later certificate in the chain; put the server's own certificate first, then the ones that issued it")
			}
		}
		return nil, "", inputErr("the certificate and the private key do not belong together: %v", err)
	}
	if c.Leaf == nil {
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil, "", inputErr("the certificate cannot be parsed: %v", err)
		}
	}
	leaf := c.Leaf
	if now.After(leaf.NotAfter) {
		return nil, "", inputErr("the certificate expired on %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if !servesTLS(leaf) {
		return nil, "", inputErr("the certificate is not for TLS servers: its extended key usage does not include serverAuth, so browsers would refuse it")
	}
	warning := ""
	if now.Before(leaf.NotBefore) {
		warning = fmt.Sprintf("the certificate is not valid until %s; browsers refuse it until then. If that looks wrong, check this server's clock", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	return &c, warning, nil
}

func pemBlocks(text string) []*pem.Block {
	var out []*pem.Block
	rest := []byte(text)
	for {
		b, r := pem.Decode(rest)
		if b == nil {
			return out
		}
		out = append(out, b)
		rest = r
	}
}

func pemEncode(blocks []*pem.Block) []byte {
	var buf bytes.Buffer
	for _, b := range blocks {
		pem.Encode(&buf, b)
	}
	return buf.Bytes()
}

// servesTLS reports whether the certificate may be used by a TLS server. A
// certificate with no extended key usage is not restricted.
func servesTLS(leaf *x509.Certificate) bool {
	if len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0 {
		return true
	}
	for _, u := range leaf.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
			return true
		}
	}
	return false
}

// Generate makes a self-signed ECDSA P-256 certificate for this machine's
// names and addresses. It is its own CA, so a user can trust it in the
// browser, but name constraints limit it to those same names and addresses:
// trusting it cannot vouch for any other site.
func Generate(now time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating the private key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	if err != nil {
		return nil, fmt.Errorf("generating the serial number: %w", err)
	}
	dnsNames, ips := subjectNames()
	cn := "localhost"
	if len(dnsNames) > 1 {
		cn = dnsNames[1]
	}
	notBefore := now.Add(-clockSkew).UTC()
	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     pkix.Name{Organization: []string{"net-finder"}, CommonName: cn},
		NotBefore:                   notBefore,
		NotAfter:                    notBefore.Add(validity),
		KeyUsage:                    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         dnsNames,
		PermittedIPRanges:           singleAddressRanges(ips),
		DNSNames:                    dnsNames,
		IPAddresses:                 ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("creating the certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// subjectNames is localhost and this machine's host name (and its first
// label when it has more), then 127.0.0.1, ::1 and the global unicast
// addresses of the interfaces. localhost always comes first; the host name,
// when there is one, second.
func subjectNames() ([]string, []net.IP) {
	names := []string{"localhost"}
	ips := map[string]net.IP{}
	add := func(ip net.IP) {
		if ip == nil {
			return
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		ips[ip.String()] = ip
	}
	add(net.IPv4(127, 0, 0, 1))
	add(net.IPv6loopback)
	if h, err := os.Hostname(); err == nil {
		for _, n := range hostnameForms(h) {
			if ip := net.ParseIP(n); ip != nil {
				add(ip)
			} else if !strings.EqualFold(n, "localhost") {
				names = append(names, n)
			}
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && usableAddress(n.IP) {
				add(n.IP)
			}
		}
	}
	keys := make([]string, 0, len(ips))
	for k := range ips {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]net.IP, 0, len(keys))
	for _, k := range keys {
		out = append(out, ips[k])
	}
	return names, out
}

func hostnameForms(h string) []string {
	h = strings.TrimSuffix(strings.TrimSpace(h), ".")
	if !plausibleHostname(h) {
		return nil
	}
	forms := []string{h}
	if short, _, ok := strings.Cut(h, "."); ok && plausibleHostname(short) && net.ParseIP(h) == nil {
		forms = append(forms, short)
	}
	return forms
}

func plausibleHostname(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// usableAddress keeps loopback and global unicast addresses. A link-local
// address only works with a zone, which is not part of what a browser
// matches against the certificate.
func usableAddress(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return false
	}
	return ip.IsLoopback() || ip.IsGlobalUnicast()
}

// singleAddressRanges writes each address as a range of one, in the length
// of its family, for the IP name constraint.
func singleAddressRanges(ips []net.IP) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(ips))
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)})
		} else if v6 := ip.To16(); v6 != nil {
			out = append(out, &net.IPNet{IP: v6, Mask: net.CIDRMask(128, 128)})
		}
	}
	return out
}

// Fingerprint is the SHA-256 of the certificate, written as openssl x509
// -fingerprint -sha256 writes it.
func Fingerprint(leaf *x509.Certificate) string {
	sum := sha256.Sum256(leaf.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = strings.ToUpper(hex.EncodeToString([]byte{b}))
	}
	return strings.Join(parts, ":")
}

// Hosts lists the DNS names and then the addresses the certificate is for.
func Hosts(leaf *x509.Certificate) []string {
	out := append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

// SelfSigned reports whether the certificate names itself as issuer and
// carries its own signature.
func SelfSigned(leaf *x509.Certificate) bool {
	return bytes.Equal(leaf.RawSubject, leaf.RawIssuer) &&
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
}

// ChainPEM is the certificate chain in PEM, the server's own first.
func ChainPEM(c *tls.Certificate) string {
	var buf bytes.Buffer
	for _, der := range c.Certificate {
		pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	return buf.String()
}

// writeFileAtomic writes data to path with mode 0600 through a temporary
// file and a rename, so a crash leaves either the old file or the new one.
// writeFile is writeFileAtomic; tests replace it to make a write fail.
var writeFile = writeFileAtomic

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
