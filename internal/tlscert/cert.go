// Package tlscert makes, loads and replaces the certificate the web UI is
// served with over HTTPS. The certificate chain and its private key are kept
// in one row of the certificates table of the database, the key encrypted
// with the cipher of the database (see internal/crypto).
package tlscert

import (
	"bytes"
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

	"gorm.io/gorm"

	"net-finder/internal/db"
)

const (
	// validity is the longest Apple accepts for a TLS server certificate,
	// including one a user trusted by hand.
	validity = 825 * 24 * time.Hour
	// clockSkew backdates the start so a client whose clock is a little
	// behind still accepts a certificate made a moment ago.
	clockSkew  = time.Hour
	serialBits = 128
)

// certificateID is the primary key of the one row the certificate in use is
// kept in.
const certificateID = 1

// certificate is the stored certificate. CertPEM is the chain, the server's
// own first. KeySealed is the PKCS#8 PEM of the private key as the database
// cipher encrypted it, never the key itself.
type certificate struct {
	ID        uint   `gorm:"primaryKey"`
	CertPEM   string `gorm:"type:text;not null"`
	KeySealed string `gorm:"type:text;not null"`
	UpdatedAt time.Time
}

func (certificate) TableName() string { return "certificates" }

// InputError is a certificate or key that was sent and is refused. The
// message says what is wrong with it.
type InputError struct{ Msg string }

func (e *InputError) Error() string { return e.Msg }

func inputErr(format string, args ...any) error {
	return &InputError{Msg: fmt.Sprintf(format, args...)}
}

// Store holds the certificate in use and writes it to the database. The
// certificate is swapped atomically, so a replacement applies to the next
// TLS handshake without a restart.
type Store struct {
	store     *db.Store
	configDir string
	legacyDir string
	mu        sync.Mutex // serialises access to the table and notice
	migrated  bool
	cur       atomic.Pointer[inUse]
	notice    string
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

// New returns a store that keeps the certificate in store, with no
// certificate in use yet. configDir is the config directory, whose tls
// folder is read once for a certificate an older version kept in files.
func New(store *db.Store, configDir string) *Store {
	return &Store{store: store, configDir: configDir, legacyDir: filepath.Join(configDir, DirName)}
}

// Dir is where the certificate is kept, the database file, for messages.
func (s *Store) Dir() string { return s.store.Path }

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

// Notice says what the last Load or LoadOrCreate did beyond reading the
// database, such as importing the files an older version kept. It is empty
// when it did nothing more.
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

// migrate creates the certificates table once. The caller holds s.mu.
func (s *Store) migrate() error {
	if s.migrated {
		return nil
	}
	if err := s.store.DB.AutoMigrate(&certificate{}); err != nil {
		return fmt.Errorf("creating the certificates table: %w", err)
	}
	s.migrated = true
	return nil
}

func (s *Store) read(now time.Time) (*tls.Certificate, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notice = ""
	if err := s.migrate(); err != nil {
		return nil, fmt.Sprintf("cannot read the certificate from %s: %v", s.Dir(), err)
	}
	var row certificate
	err := s.store.DB.Take(&row, certificateID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return s.importLegacy(now)
	}
	if err != nil {
		return nil, fmt.Sprintf("cannot read the certificate from %s: %v", s.Dir(), err)
	}
	key, err := s.store.Cipher.Decrypt(row.KeySealed)
	if err != nil {
		return nil, fmt.Sprintf("the private key in %s does not decrypt with %s; the key file may have been replaced since the certificate was stored (%v)",
			s.Dir(), filepath.Join(s.configDir, db.KeyFile), err)
	}
	return pair([]byte(row.CertPEM), []byte(key), s.Dir(), now)
}

// pair reads a certificate chain and its key as stored in where and checks
// that they can be served at now.
func pair(certPEM, keyPEM []byte, where string, now time.Time) (*tls.Certificate, string) {
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Sprintf("the certificate and key in %s are not a usable pair: %v", where, err)
	}
	if c.Leaf == nil {
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return nil, fmt.Sprintf("the certificate in %s cannot be parsed: %v", where, err)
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.migrate(); err != nil {
		return nil, err
	}
	if err := s.write(c); err != nil {
		return nil, err
	}
	return s.set(c), nil
}

// write stores c, its chain and its sealed key in one row, so the two are
// always replaced together. The caller holds s.mu.
func (s *Store) write(c *tls.Certificate) error {
	der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return fmt.Errorf("encoding the private key: %w", err)
	}
	sealed, err := s.store.Cipher.Encrypt(string(keyPEM(der)))
	if err != nil {
		return fmt.Errorf("encrypting the private key: %w", err)
	}
	row := certificate{ID: certificateID, CertPEM: ChainPEM(c), KeySealed: sealed}
	err = s.store.DB.Transaction(func(tx *gorm.DB) error {
		return tx.Save(&row).Error
	})
	if err != nil {
		return fmt.Errorf("storing the certificate in %s: %w", s.Dir(), err)
	}
	return nil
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
