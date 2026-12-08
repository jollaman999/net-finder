package sshtarget

import (
	"fmt"

	"gorm.io/gorm"
)

// Hop is one SSH connection on the way to a target, with its secrets opened.
// String and GoString leave the secrets out, so a Hop printed by mistake
// does not put them in a log.
type Hop struct {
	TargetID   uint
	Name       string
	Addr       string // host:port
	User       string
	Password   string
	PrivateKey []byte
	Passphrase string
	HostKey    string // "<algorithm> <base64>", or "" when none is trusted
}

func (h Hop) String() string   { return fmt.Sprintf("%s (%s@%s)", h.Name, h.User, h.Addr) }
func (h Hop) GoString() string { return "sshtarget.Hop{" + h.String() + "}" }

// Resolve returns the path to the target id: its jump route in order, then
// the target itself.
func (s *Store) Resolve(id uint) ([]Hop, error) {
	var hops []Hop
	err := s.db.Transaction(func(tx *gorm.DB) error {
		t, err := get(tx, id)
		if err != nil {
			return err
		}
		route, err := jumpsOf(tx, id)
		if err != nil {
			return err
		}
		targets := make([]Target, 0, len(route)+1)
		for _, j := range route {
			jt, err := get(tx, j)
			if err != nil {
				return fmt.Errorf("the jump route of SSH target %q: %w", t.Name, err)
			}
			targets = append(targets, jt)
		}
		targets = append(targets, t)
		for _, x := range targets {
			h, err := s.hop(x)
			if err != nil {
				return err
			}
			hops = append(hops, h)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return hops, nil
}

func (s *Store) hop(t Target) (Hop, error) {
	h := Hop{TargetID: t.ID, Name: t.Name, Addr: t.Addr(), User: t.User, HostKey: t.HostKey}
	open := func(sealed, what string) (string, error) {
		if sealed == "" {
			return "", nil
		}
		v, err := s.cipher.Decrypt(sealed)
		if err != nil {
			return "", fmt.Errorf("the %s of SSH target %q does not open with the encryption key in use; enter it again", what, t.Name)
		}
		return v, nil
	}
	var err error
	if h.Password, err = open(t.Password, "password"); err != nil {
		return Hop{}, err
	}
	key, err := open(t.PrivateKey, "private key")
	if err != nil {
		return Hop{}, err
	}
	if key != "" {
		h.PrivateKey = []byte(key)
	}
	if h.Passphrase, err = open(t.KeyPassphrase, "key passphrase"); err != nil {
		return Hop{}, err
	}
	return h, nil
}
