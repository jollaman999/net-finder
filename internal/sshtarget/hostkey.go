package sshtarget

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

// FormatHostKey writes k the way a target stores it: "<algorithm> <base64>".
func FormatHostKey(k ssh.PublicKey) string {
	return k.Type() + " " + base64.StdEncoding.EncodeToString(k.Marshal())
}

// NormalizeHostKey reads an authorized_keys line (a comment after the key is
// dropped) and writes it the way a target stores it.
func NormalizeHostKey(line string) (string, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(line)))
	if err != nil {
		return "", errors.New("not a public key in authorized_keys form")
	}
	return FormatHostKey(k), nil
}

// Fingerprint is the SHA256 fingerprint of a stored host key, as ssh(1)
// prints it, or "" when there is none.
func Fingerprint(key string) string {
	if key == "" {
		return ""
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(k)
}

// SetPendingHostKey records key as the one the server of the target id
// presented and that is not trusted. A key equal to the trusted one leaves
// nothing waiting.
func (s *Store) SetPendingHostKey(id uint, key string) error {
	key, err := NormalizeHostKey(key)
	if err != nil {
		return err
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		t, err := get(tx, id)
		if err != nil {
			return err
		}
		pending := key
		if key == t.HostKey {
			pending = ""
		}
		if err := tx.Model(&Target{}).Where("id = ?", id).UpdateColumn("pending_host_key", pending).Error; err != nil {
			return fmt.Errorf("failed to store the host key of SSH target %d: %w", id, err)
		}
		return nil
	})
}

// ApproveHostKey trusts the key waiting on the target id, when fingerprint is
// its SHA256 fingerprint (with or without the "SHA256:" prefix).
func (s *Store) ApproveHostKey(id uint, fingerprint string) error {
	fp := strings.TrimSpace(fingerprint)
	if fp != "" && !strings.HasPrefix(fp, "SHA256:") {
		fp = "SHA256:" + fp
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		t, err := get(tx, id)
		if err != nil {
			return err
		}
		if t.PendingHostKey == "" {
			return ErrNoPendingKey
		}
		if Fingerprint(t.PendingHostKey) != fp {
			return ErrFingerprintMismatch
		}
		err = tx.Model(&Target{}).Where("id = ? AND pending_host_key = ?", id, t.PendingHostKey).
			Updates(map[string]any{"host_key": t.PendingHostKey, "pending_host_key": ""}).Error
		if err != nil {
			return fmt.Errorf("failed to store the host key of SSH target %d: %w", id, err)
		}
		return nil
	})
}

// ClearHostKey forgets the trusted and the waiting host key of the target
// id; it is not connected to again until a key is approved.
func (s *Store) ClearHostKey(id uint) error {
	return s.db.Transaction(func(tx *gorm.DB) error {
		if _, err := get(tx, id); err != nil {
			return err
		}
		err := tx.Model(&Target{}).Where("id = ?", id).
			Updates(map[string]any{"host_key": "", "pending_host_key": ""}).Error
		if err != nil {
			return fmt.Errorf("failed to clear the host key of SSH target %d: %w", id, err)
		}
		return nil
	})
}
