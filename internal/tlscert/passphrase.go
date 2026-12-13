package tlscert

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"strings"
)

// Errors for an encrypted private key. Both are InputErrors.
var (
	ErrKeyPassRequired = &InputError{Msg: "the private key is encrypted; enter its passphrase"}
	ErrKeyPassWrong    = &InputError{Msg: "the passphrase does not decrypt the private key"}
)

// maxKDFIter bounds the PBKDF2 rounds a key may ask for, so a pasted key
// cannot keep the server hashing for minutes. openssl uses 2048.
const maxKDFIter = 10_000_000

var (
	oidPBES2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
)

// kdfPRFs are the PBKDF2 pseudo-random functions accepted. PBKDF2 without
// one uses HMAC-SHA1.
var kdfPRFs = []struct {
	oid  asn1.ObjectIdentifier
	hash func() hash.Hash
}{
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}, sha1.New},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 8}, sha256.New224},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}, sha256.New},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}, sha512.New384},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}, sha512.New},
}

// aesCBC is the AES-CBC ciphers accepted and their key sizes.
var aesCBC = []struct {
	oid     asn1.ObjectIdentifier
	keySize int
}{
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}, 16},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}, 24},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}, 32},
}

// schemeNames names the schemes that are refused, so the error can say
// which one the key uses.
var schemeNames = []struct {
	oid  asn1.ObjectIdentifier
	name string
}{
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 3}, "PBES1 (MD5, DES)"},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 6}, "PBES1 (MD5, RC2)"},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 10}, "PBES1 (SHA-1, DES)"},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 11}, "PBES1 (SHA-1, RC2)"},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}, "PKCS#12 (SHA-1, 3DES)"},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 6}, "PKCS#12 (SHA-1, RC2-40)"},
	{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}, "scrypt"},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}, "DES-EDE3-CBC"},
	{asn1.ObjectIdentifier{1, 3, 14, 3, 2, 7}, "DES-CBC"},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 2}, "RC2-CBC"},
}

type encryptedPrivateKeyInfo struct {
	Algorithm     pkix.AlgorithmIdentifier
	EncryptedData []byte
}

type pbes2Params struct {
	KeyDerivationFunc pkix.AlgorithmIdentifier
	EncryptionScheme  pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt           []byte
	IterationCount int
	KeyLength      int                      `asn1:"optional"`
	PRF            pkix.AlgorithmIdentifier `asn1:"optional"`
}

// unlockKey returns the private key in b as PEM, decrypted with pass when
// it is encrypted: PKCS#8 "ENCRYPTED PRIVATE KEY" (PBES2 with PBKDF2 and
// AES-CBC) or the old OpenSSL Proc-Type/DEK-Info form.
func unlockKey(b *pem.Block, pass string) ([]byte, error) {
	var der []byte
	var err error
	switch {
	case b.Type == "ENCRYPTED PRIVATE KEY":
		der, err = decryptPBES2(b.Bytes, pass)
	//lint:ignore SA1019 the README accepts the old Proc-Type: 4,ENCRYPTED keys, and this is the standard check for them
	case x509.IsEncryptedPEMBlock(b):
		der, err = decryptLegacy(b, pass)
	default:
		return pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: b.Bytes}), nil
	}
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func schemeName(oid asn1.ObjectIdentifier) string {
	for _, s := range schemeNames {
		if oid.Equal(s.oid) {
			return s.name
		}
	}
	return "the scheme " + oid.String()
}

func unsupported(oid asn1.ObjectIdentifier) error {
	return inputErr("the private key is encrypted with %s, which is not supported; "+
		"use PBES2 with AES-CBC (openssl pkcs8 -topk8 -v2 aes-256-cbc) or remove the passphrase (openssl pkey)", schemeName(oid))
}

func malformed(part string, err error) error {
	why := "it is malformed"
	if err != nil {
		why = err.Error()
	}
	return inputErr("the encrypted private key cannot be read: %s: %s", part, why)
}

func decryptPBES2(der []byte, pass string) ([]byte, error) {
	var info encryptedPrivateKeyInfo
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) != 0 {
		return nil, malformed("outer structure", err)
	}
	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil, unsupported(info.Algorithm.Algorithm)
	}
	var params pbes2Params
	if rest, err := asn1.Unmarshal(info.Algorithm.Parameters.FullBytes, &params); err != nil || len(rest) != 0 {
		return nil, malformed("PBES2 parameters", err)
	}
	if !params.KeyDerivationFunc.Algorithm.Equal(oidPBKDF2) {
		return nil, unsupported(params.KeyDerivationFunc.Algorithm)
	}
	keySize := 0
	for _, c := range aesCBC {
		if params.EncryptionScheme.Algorithm.Equal(c.oid) {
			keySize = c.keySize
		}
	}
	if keySize == 0 {
		return nil, unsupported(params.EncryptionScheme.Algorithm)
	}
	var kdf pbkdf2Params
	if rest, err := asn1.Unmarshal(params.KeyDerivationFunc.Parameters.FullBytes, &kdf); err != nil || len(rest) != 0 {
		return nil, malformed("PBKDF2 parameters", err)
	}
	if kdf.IterationCount < 1 || kdf.IterationCount > maxKDFIter {
		return nil, inputErr("the encrypted private key asks for %d PBKDF2 rounds; at most %d are accepted", kdf.IterationCount, maxKDFIter)
	}
	if kdf.KeyLength != 0 && kdf.KeyLength != keySize {
		return nil, malformed("PBKDF2 parameters", fmt.Errorf("key length %d for a %d-byte cipher key", kdf.KeyLength, keySize))
	}
	prf := sha1.New
	if len(kdf.PRF.Algorithm) != 0 {
		prf = nil
		for _, p := range kdfPRFs {
			if kdf.PRF.Algorithm.Equal(p.oid) {
				prf = p.hash
			}
		}
		if prf == nil {
			return nil, unsupported(kdf.PRF.Algorithm)
		}
	}
	var iv []byte
	if rest, err := asn1.Unmarshal(params.EncryptionScheme.Parameters.FullBytes, &iv); err != nil || len(rest) != 0 {
		return nil, malformed("IV", err)
	}
	if len(iv) != aes.BlockSize {
		return nil, malformed("IV", fmt.Errorf("%d bytes, not %d", len(iv), aes.BlockSize))
	}
	if len(info.EncryptedData) == 0 || len(info.EncryptedData)%aes.BlockSize != 0 {
		return nil, malformed("encrypted data", fmt.Errorf("%d bytes is not a whole number of AES blocks", len(info.EncryptedData)))
	}
	if pass == "" {
		return nil, ErrKeyPassRequired
	}
	key, err := pbkdf2.Key(prf, pass, kdf.Salt, kdf.IterationCount, keySize)
	if err != nil {
		return nil, fmt.Errorf("deriving the key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(info.EncryptedData))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, info.EncryptedData)
	plain, ok := unpad(plain)
	if !ok {
		return nil, ErrKeyPassWrong
	}
	if _, err := x509.ParsePKCS8PrivateKey(plain); err != nil {
		return nil, ErrKeyPassWrong
	}
	return plain, nil
}

func unpad(b []byte) ([]byte, bool) {
	if len(b) == 0 {
		return nil, false
	}
	n := int(b[len(b)-1])
	if n == 0 || n > aes.BlockSize || n > len(b) {
		return nil, false
	}
	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, false
		}
	}
	return b[:len(b)-n], true
}

// legacyCiphers are the DEK-Info ciphers x509.DecryptPEMBlock knows.
var legacyCiphers = map[string]bool{
	"DES-CBC": true, "DES-EDE3-CBC": true, "AES-128-CBC": true, "AES-192-CBC": true, "AES-256-CBC": true,
}

func decryptLegacy(b *pem.Block, pass string) ([]byte, error) {
	name, _, _ := strings.Cut(b.Headers["DEK-Info"], ",")
	if !legacyCiphers[name] {
		return nil, inputErr("the private key is encrypted with %q, which is not supported; "+
			"use AES-CBC (openssl pkey -aes256) or remove the passphrase (openssl pkey)", name)
	}
	if pass == "" {
		return nil, ErrKeyPassRequired
	}
	//lint:ignore SA1019 the only standard reader of the old Proc-Type: 4,ENCRYPTED keys the README accepts
	der, err := x509.DecryptPEMBlock(b, []byte(pass))
	if errors.Is(err, x509.IncorrectPasswordError) {
		return nil, ErrKeyPassWrong
	}
	if err != nil {
		return nil, malformed("encrypted data", err)
	}
	var key any
	switch b.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(der)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(der)
	default:
		key, err = x509.ParsePKCS8PrivateKey(der)
	}
	if err != nil {
		return nil, ErrKeyPassWrong
	}
	return x509.MarshalPKCS8PrivateKey(key)
}
