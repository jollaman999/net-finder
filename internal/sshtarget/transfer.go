package sshtarget

import (
	"errors"
	"fmt"
	"slices"

	"gorm.io/gorm"

	"net-finder/internal/logx"
)

// Exported is a target as the settings file carries it: the secrets in the
// clear (the file as a whole is sealed with its own password) and the jump
// route by name, since the IDs are those of one database.
type Exported struct {
	Name          string   `json:"name"`
	Address       string   `json:"address"`
	Port          int      `json:"port"`
	User          string   `json:"user"`
	Password      string   `json:"password,omitempty"`
	PrivateKey    string   `json:"privateKey,omitempty"`
	KeyPassphrase string   `json:"keyPassphrase,omitempty"`
	Kind          string   `json:"kind"`
	Enabled       bool     `json:"enabled"`
	Description   string   `json:"description,omitempty"`
	HostKey       string   `json:"hostKey,omitempty"`
	Jumps         []string `json:"jumps,omitempty"`
}

// Export returns every target for a settings file, never nil. A secret that
// does not open with the encryption key in use is left out and has to be
// typed again after an import.
func (s *Store) Export() ([]Exported, error) {
	list, err := s.List()
	if err != nil {
		return nil, err
	}
	routes, err := s.AllJumps()
	if err != nil {
		return nil, err
	}
	names := make(map[uint]string, len(list))
	for _, t := range list {
		names[t.ID] = t.Name
	}
	out := make([]Exported, 0, len(list))
	for _, t := range list {
		e := Exported{Name: t.Name, Address: t.Address, Port: t.Port, User: t.User, Kind: t.Kind,
			Enabled: t.Enabled, Description: t.Description, HostKey: t.HostKey}
		for _, f := range []struct {
			sealed string
			to     *string
			what   string
		}{{t.Password, &e.Password, "password"}, {t.PrivateKey, &e.PrivateKey, "private key"}, {t.KeyPassphrase, &e.KeyPassphrase, "key passphrase"}} {
			if f.sealed == "" {
				continue
			}
			v, err := s.cipher.Decrypt(f.sealed)
			if err != nil {
				logx.Warnf("The %s of SSH target %q does not open with the encryption key in use and is left out of the export", f.what, t.Name)
				continue
			}
			*f.to = v
		}
		for _, j := range routes[t.ID] {
			e.Jumps = append(e.Jumps, names[j])
		}
		out = append(out, e)
	}
	return out, nil
}

// Checked is a list of targets CheckImport passed, as ImportChecked stores
// it. Checking opens every private key with its passphrase, which is slow on
// purpose; storing a Checked does not do it again.
type Checked struct {
	s     *Store
	rows  []Target
	jumps [][]string
}

// CheckImport checks a list Import would store, without storing anything,
// and returns it checked for ImportChecked.
func (s *Store) CheckImport(list []Exported) (*Checked, error) {
	rows, err := s.importRows(list)
	if err != nil {
		return nil, err
	}
	jumps := make([][]string, len(list))
	for i, e := range list {
		jumps[i] = slices.Clone(e.Jumps)
	}
	return &Checked{s: s, rows: rows, jumps: jumps}, nil
}

// Import checks list and puts it in place of every target, as CheckImport
// and ImportChecked do.
func (s *Store) Import(list []Exported) error {
	c, err := s.CheckImport(list)
	if err != nil {
		return err
	}
	return s.ImportChecked(c)
}

// ImportChecked puts a list CheckImport of this store passed in place of
// every target, in one transaction: on an error nothing changes. A target
// without a password or a private key is taken (its secret was lost before
// the export) and fails to log in until one is entered.
func (s *Store) ImportChecked(c *Checked) error {
	if c == nil || c.s != s {
		return errors.New("the SSH targets to import were not checked by this store")
	}
	rows := slices.Clone(c.rows)
	return s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("1 = 1").Delete(&Jump{}).Error; err != nil {
			return fmt.Errorf("failed to replace the SSH targets: %w", err)
		}
		if err := tx.Where("1 = 1").Delete(&Target{}).Error; err != nil {
			return fmt.Errorf("failed to replace the SSH targets: %w", err)
		}
		ids := make(map[string]uint, len(rows))
		for i := range rows {
			if err := tx.Create(&rows[i]).Error; err != nil {
				return fmt.Errorf("failed to store SSH target %q: %w", rows[i].Name, err)
			}
			ids[rows[i].Name] = rows[i].ID
		}
		for i, names := range c.jumps {
			route := make([]uint, len(names))
			for k, n := range names {
				route[k] = ids[n]
			}
			if err := writeJumps(tx, rows[i].ID, route); err != nil {
				return err
			}
		}
		return nil
	})
}

// importRows checks list and returns the rows it is stored as, in order.
func (s *Store) importRows(list []Exported) ([]Target, error) {
	rows := make([]Target, len(list))
	seen := make(map[string]bool, len(list))
	for i, e := range list {
		t, err := s.build(nil, Input{Name: e.Name, Address: e.Address, Port: e.Port, User: e.User,
			Password: e.Password, PrivateKey: e.PrivateKey, KeyPassphrase: e.KeyPassphrase,
			Kind: e.Kind, Enabled: e.Enabled, Description: e.Description}, false)
		if err != nil {
			return nil, fmt.Errorf("SSH target %d (%q): %w", i+1, e.Name, err)
		}
		if seen[t.Name] {
			return nil, fmt.Errorf("SSH target %d (%q): %w", i+1, e.Name, ErrNameTaken)
		}
		seen[t.Name] = true
		if e.HostKey != "" {
			if t.HostKey, err = NormalizeHostKey(e.HostKey); err != nil {
				return nil, fmt.Errorf("SSH target %d (%q): the host key: %w", i+1, e.Name, err)
			}
		}
		rows[i] = t
	}
	for i, e := range list {
		if len(e.Jumps) > MaxJumps {
			return nil, fmt.Errorf("SSH target %d (%q): %w", i+1, e.Name, ErrTooManyJumps)
		}
		on := map[string]bool{}
		for _, n := range e.Jumps {
			var err error
			switch {
			case n == rows[i].Name:
				err = ErrJumpSelf
			case on[n]:
				err = ErrJumpRepeated
			case !seen[n]:
				err = ErrJumpMissing
			}
			if err != nil {
				return nil, fmt.Errorf("SSH target %d (%q): %w", i+1, e.Name, err)
			}
			on[n] = true
		}
	}
	return rows, nil
}
