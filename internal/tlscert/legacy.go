package tlscert

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"net-finder/internal/logx"
)

// DirName is the folder inside the config directory that versions before the
// database kept the certificate in. It is only read, to import what is there.
const DirName = "tls"

const (
	certFile = "cert.pem"
	keyFile  = "key.enc"
	// plainKeyFile is the unencrypted key version 4.0.0 and older kept.
	plainKeyFile = "key.pem"
	// newSuffix marks the files of a replacement that was written in full
	// beside the old pair but not yet renamed over it.
	newSuffix = ".new"
)

// importLegacy reads the certificate and key an older version kept in the
// tls folder and stores them in the database, when the database holds none.
// The files are left as they are. The caller holds s.mu.
func (s *Store) importLegacy(now time.Time) (*tls.Certificate, string) {
	c, keyName, problem := readLegacy(s.legacyDir, now)
	if c == nil && problem == "" {
		return nil, "there is no certificate in " + s.Dir()
	}
	if c == nil {
		logx.Warnf("HTTPS certificate: the files in %s are not imported into %s: %s", s.legacyDir, s.Dir(), problem)
		return nil, problem
	}
	if err := s.write(c); err != nil {
		s.notice = fmt.Sprintf("using the certificate in %s, but cannot import it into the database (%v); it is read from there again on the next start", s.legacyDir, err)
		return c, ""
	}
	s.notice = fmt.Sprintf("imported the certificate and key in %s into the database; the files there are left as they were", s.legacyDir)
	if keyName == plainKeyFile {
		s.notice += fmt.Sprintf(", and %s there holds the private key unencrypted", plainKeyFile)
	}
	return c, ""
}

// readLegacy reads the pair kept in dir: cert.pem with key.enc, or with the
// unencrypted key.pem of version 4.0.0 and older. A replacement that was
// written in full but not renamed (cert.pem.new present) is the pair in
// place; a lone key.enc.new is a replacement that stopped part way and is
// not. Nothing in dir is changed. It returns the certificate and the key file
// it came from, or why there is none; both are empty when dir holds no
// certificate.
func readLegacy(dir string, now time.Time) (*tls.Certificate, string, string) {
	certName, keyName := certFile, keyFile
	if _, err := os.Stat(filepath.Join(dir, certFile+newSuffix)); err == nil {
		certName = certFile + newSuffix
		if _, err := os.Stat(filepath.Join(dir, keyFile+newSuffix)); err == nil {
			keyName = keyFile + newSuffix
		}
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, certName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", ""
	}
	if err != nil {
		return nil, "", fmt.Sprintf("cannot read %s: %v", certName, err)
	}

	problem := ""
	sealed, err := os.ReadFile(filepath.Join(dir, keyName))
	switch {
	case err == nil:
		der, err := openKey(sealed)
		if err != nil {
			problem = fmt.Sprintf("the private key in %s: %v", dir, err)
			break
		}
		c, p := pair(certPEM, keyPEM(der), dir, now)
		if c != nil {
			return c, keyFile, ""
		}
		problem = p
	case !errors.Is(err, os.ErrNotExist):
		problem = fmt.Sprintf("cannot read %s: %v", keyName, err)
	}

	// key.pem is the key of version 4.0.0 and older, or of a pair an older
	// version wrote beside a key.enc it did not read.
	plain, err := os.ReadFile(filepath.Join(dir, plainKeyFile))
	switch {
	case err == nil:
		c, p := pair(certPEM, plain, dir, now)
		if c != nil {
			return c, plainKeyFile, ""
		}
		if problem == "" {
			problem = p
		}
	case !errors.Is(err, os.ErrNotExist):
		if problem == "" {
			problem = fmt.Sprintf("cannot read %s: %v", plainKeyFile, err)
		}
	case problem == "":
		problem = fmt.Sprintf("%s in %s has no key beside it", certName, dir)
	}
	return nil, "", problem
}

// machineIDPath is read for the key that decrypts key.enc; tests point it
// elsewhere.
var machineIDPath = "/etc/machine-id"

// keyMagic starts key.enc and names its format: version 1 is a 12-byte
// nonce and the AES-256-GCM sealed PKCS#8 DER of the key, with keyMagic as
// additional data.
var keyMagic = []byte("NFKEY1\n")

// sealKey is the AES-256 key of key.enc: the SHA-256 of a salt and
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
