package sshtarget

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"net-finder/internal/crypto"
	"net-finder/internal/db"
)

const testPass = "target secret one" // hook:allow (a fake test password)

func openStore(t *testing.T) (*Store, *db.Store, string) {
	t.Helper()
	dir := t.TempDir()
	d, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return s, d, dir
}

func newKey(t *testing.T, passphrase string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), pk
}

func input(name string) Input {
	return Input{Name: name, Address: "192.0.2.10", User: "ops", Password: testPass, Enabled: true}
}

func fieldOf(err error) string {
	var fe *FieldError
	if errors.As(err, &fe) {
		return fe.Field
	}
	return ""
}

func TestCreateGetListUpdateDelete(t *testing.T) {
	s, _, _ := openStore(t)
	a, err := s.Create(input("alpha"))
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == 0 || a.Port != DefaultPort || a.Kind != KindAuto || !a.PasswordSet() || a.KeySet() {
		t.Fatalf("created: %+v", a)
	}
	if _, err := s.Create(input(" alpha ")); fieldOf(err) != "name" || !errors.Is(err, ErrNameTaken) {
		t.Fatalf("duplicate name: %v", err)
	}
	for _, c := range []struct {
		in    Input
		field string
	}{
		{Input{Address: "192.0.2.1", User: "u", Password: "p"}, "name"},
		{Input{Name: "x", User: "u", Password: "p"}, "address"},
		{Input{Name: "x", Address: "192.0.2.1:22", User: "u", Password: "p"}, "address"},
		{Input{Name: "x", Address: "-sfiles", User: "u", Password: "p"}, "address"},
		{Input{Name: "x", Address: "192.0.2.1", Port: 70000, User: "u", Password: "p"}, "port"},
		{Input{Name: "x", Address: "192.0.2.1", Password: "p"}, "user"},
		{Input{Name: "x", Address: "192.0.2.1", User: "u", Password: "p", Kind: "windows"}, "kind"},
		{Input{Name: "x", Address: "192.0.2.1", User: "u"}, "password"},
		{Input{Name: "x", Address: "192.0.2.1", User: "u", PrivateKey: "not a key"}, "privateKey"},
	} {
		if _, err := s.Create(c.in); fieldOf(err) != c.field {
			t.Errorf("create %+v: %v, want a %s error", c.in, err, c.field)
		}
	}
	b, err := s.Create(Input{Name: "beta", Address: "[2001:db8::5]", Port: 2222, User: "root", Password: "p", Kind: KindNetdev})
	if err != nil {
		t.Fatal(err)
	}
	if b.Address != "2001:db8::5" || b.Addr() != "[2001:db8::5]:2222" {
		t.Errorf("IPv6 address stored as %q, addr %q", b.Address, b.Addr())
	}
	list, err := s.List()
	if err != nil || len(list) != 2 || list[0].Name != "alpha" || list[1].Name != "beta" {
		t.Fatalf("list: %+v %v", list, err)
	}

	in := input("alpha2")
	in.Password = ""
	in.Description = "edge router"
	in.Enabled = false
	u, err := s.Update(a.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	if u.Name != "alpha2" || u.Enabled || u.Description != "edge router" || u.Password != a.Password {
		t.Errorf("updated: %+v", u)
	}
	if _, err := s.Update(a.ID, Input{Name: "beta", Address: "192.0.2.1", User: "u"}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("renaming onto another target: %v", err)
	}
	if _, err := s.Update(999, input("zz")); !errors.Is(err, ErrNotFound) {
		t.Errorf("update of a missing target: %v", err)
	}

	if err := s.Delete(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("get after delete: %v", err)
	}
	if err := s.Delete(a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
}

// The secrets are in the database file only sealed.
func TestSecretsSealedOnDisk(t *testing.T) {
	s, d, dir := openStore(t)
	key, _ := newKey(t, "key passphrase here")
	in := input("alpha")
	in.PrivateKey = key
	in.KeyPassphrase = "key passphrase here"
	if _, err := s.Create(in); err != nil {
		t.Fatal(err)
	}
	if err := d.DB.Exec("PRAGMA wal_checkpoint(TRUNCATE)").Error; err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{db.File, db.File + "-wal"} {
		raw, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		for _, secret := range []string{testPass, "key passphrase here", "OPENSSH PRIVATE KEY"} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Errorf("%s holds %q in the clear", f, secret)
			}
		}
	}
	var row Target
	d.DB.Take(&row)
	for _, v := range []string{row.Password, row.PrivateKey, row.KeyPassphrase} {
		if !crypto.IsEncrypted(v) {
			t.Errorf("a secret column is not sealed: %q", v)
		}
	}
}

// An update with empty secrets keeps them; a clear flag removes one.
func TestSecretsKeptAndCleared(t *testing.T) {
	s, _, _ := openStore(t)
	key, _ := newKey(t, "")
	in := input("alpha")
	in.PrivateKey = key
	a, err := s.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	keep := input("alpha")
	keep.Password = ""
	if _, err := s.Update(a.ID, keep); err != nil {
		t.Fatal(err)
	}
	hops, err := s.Resolve(a.ID)
	if err != nil || len(hops) != 1 || hops[0].Password != testPass || string(hops[0].PrivateKey) != key {
		t.Fatalf("after a keeping update: %v %v", hops, err)
	}

	clear := keep
	clear.ClearPassword = true
	if _, err := s.Update(a.ID, clear); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get(a.ID)
	if got.PasswordSet() || !got.KeySet() {
		t.Fatalf("after clearing the password: password %v key %v", got.PasswordSet(), got.KeySet())
	}
	clear.ClearPrivateKey = true
	if _, err := s.Update(a.ID, clear); fieldOf(err) != "password" {
		t.Fatalf("clearing the last secret: %v, want a password error", err)
	}
	got, _ = s.Get(a.ID)
	if !got.KeySet() {
		t.Error("a refused update changed the key")
	}
}

// A protected key needs its passphrase, and the right one.
func TestKeyPassphraseChecked(t *testing.T) {
	s, _, _ := openStore(t)
	key, _ := newKey(t, "right phrase")
	in := Input{Name: "k", Address: "192.0.2.1", User: "u", PrivateKey: key}
	if _, err := s.Create(in); fieldOf(err) != "keyPassphrase" {
		t.Fatalf("protected key without passphrase: %v", err)
	}
	in.KeyPassphrase = "wrong phrase"
	if _, err := s.Create(in); fieldOf(err) != "keyPassphrase" {
		t.Fatalf("protected key with a wrong passphrase: %v", err)
	}
	in.KeyPassphrase = "right phrase"
	a, err := s.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	// Clearing the passphrase of a key kept as it is is refused.
	if _, err := s.Update(a.ID, Input{Name: "k", Address: "192.0.2.1", User: "u", ClearKeyPassphrase: true}); fieldOf(err) != "keyPassphrase" {
		t.Fatalf("clearing the passphrase: %v", err)
	}
}

// listWaitDuring runs save while another user of the database keeps reading
// the list, and returns the longest a read waited.
func listWaitDuring(t *testing.T, s *Store, save func() error) time.Duration {
	t.Helper()
	var longest atomic.Int64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			start := time.Now()
			if _, err := s.List(); err != nil {
				t.Error(err)
				return
			}
			if d := int64(time.Since(start)); d > longest.Load() {
				longest.Store(d)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(10 * time.Millisecond)
	err := save()
	close(stop)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	return time.Duration(longest.Load())
}

// keyCheckTime is how long opening key with pass takes on its own.
func keyCheckTime(t *testing.T, key, pass string) time.Duration {
	t.Helper()
	start := time.Now()
	if err := checkKeyText([]byte(key), pass, true); err != nil {
		t.Fatal(err)
	}
	return time.Since(start)
}

// Opening a key with a passphrase runs a slow KDF. The database has one
// connection, so a save must not hold it while the key is checked: a List
// made meanwhile waits far less than the check takes.
func TestSaveChecksKeyOutsideTransaction(t *testing.T) {
	const pass = "slow key phrase" // hook:allow (a fake test password)
	key, _ := newKey(t, pass)
	kdf := keyCheckTime(t, key, pass)
	s, _, _ := openStore(t)

	in := Input{Name: "k", Address: "192.0.2.1", User: "u", PrivateKey: key, KeyPassphrase: pass, Enabled: true}
	var id uint
	wait := listWaitDuring(t, s, func() error {
		a, err := s.Create(in)
		id = a.ID
		return err
	})
	t.Logf("Create: key check %v, longest List wait %v", kdf, wait)
	if wait >= kdf/2 {
		t.Errorf("Create: a List waited %v; the key check alone takes %v", wait, kdf)
	}

	// The passphrase typed again: the stored key is checked with it.
	again := Input{Name: "k", Address: "192.0.2.1", User: "u", KeyPassphrase: pass, Enabled: true, Description: "again"}
	wait = listWaitDuring(t, s, func() error {
		_, err := s.Update(id, again)
		return err
	})
	t.Logf("Update: key check %v, longest List wait %v", kdf, wait)
	if wait >= kdf/2 {
		t.Errorf("Update: a List waited %v; the key check alone takes %v", wait, kdf)
	}
	got, err := s.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Description != "again" || !got.KeySet() || !got.PassphraseSet() {
		t.Fatalf("after the update: %+v", got)
	}
}

// A change made to the target while an update checks its key is kept, and
// the update still lands.
func TestUpdateKeepsChangeMadeDuringKeyCheck(t *testing.T) {
	const pass = "slow key phrase" // hook:allow (a fake test password)
	key, _ := newKey(t, pass)
	kdf := keyCheckTime(t, key, pass)
	s, _, _ := openStore(t)
	a, err := s.Create(Input{Name: "k", Address: "192.0.2.1", User: "u", PrivateKey: key, KeyPassphrase: pass, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	_, pk := newKey(t, "")
	hostKey := FormatHostKey(pk)

	done := make(chan error, 1)
	go func() {
		_, err := s.Update(a.ID, Input{Name: "k", Address: "192.0.2.2", User: "u", KeyPassphrase: pass, Enabled: true})
		done <- err
	}()
	time.Sleep(kdf / 3)
	if err := s.SetPendingHostKey(a.ID, hostKey); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PendingHostKey != hostKey || got.Address != "192.0.2.2" {
		t.Fatalf("pending host key %q (want %q), address %q (want 192.0.2.2)", got.PendingHostKey, hostKey, got.Address)
	}
}

// An update of a target that changes during every key check gives up after
// a few rounds and changes nothing.
func TestUpdateGivesUpWhenTargetKeepsChanging(t *testing.T) {
	const pass = "slow key phrase" // hook:allow (a fake test password)
	key, _ := newKey(t, pass)
	s, _, _ := openStore(t)
	a, err := s.Create(Input{Name: "k", Address: "192.0.2.1", User: "u", PrivateKey: key, KeyPassphrase: pass, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := uint32(1); ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			// A new key each time, so the row is never back to what an
			// update read.
			raw := make(ed25519.PublicKey, ed25519.PublicKeySize)
			binary.BigEndian.PutUint32(raw, i)
			pk, err := ssh.NewPublicKey(raw)
			if err != nil {
				t.Error(err)
				return
			}
			if err := s.SetPendingHostKey(a.ID, FormatHostKey(pk)); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	_, err = s.Update(a.ID, Input{Name: "k", Address: "192.0.2.2", User: "u", KeyPassphrase: pass, Enabled: true})
	close(stop)
	<-done
	if !errors.Is(err, ErrChanged) {
		t.Fatalf("update of a target that keeps changing: %v, want %v", err, ErrChanged)
	}
	got, err := s.Get(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Address != "192.0.2.1" {
		t.Fatalf("address %q after a refused update, want 192.0.2.1", got.Address)
	}
}

func TestJumps(t *testing.T) {
	s, _, _ := openStore(t)
	a, _ := s.Create(input("a"))
	b, _ := s.Create(input("b"))
	c, _ := s.Create(input("c"))
	for _, tc := range []struct {
		route []uint
		want  error
	}{
		{[]uint{c.ID}, ErrJumpSelf},
		{[]uint{a.ID, b.ID, a.ID}, ErrJumpRepeated},
		{[]uint{a.ID, 999}, ErrJumpMissing},
		{make([]uint, MaxJumps+1), ErrTooManyJumps},
	} {
		if err := s.SetJumps(c.ID, tc.route); !errors.Is(err, tc.want) || fieldOf(err) != "jumps" {
			t.Errorf("route %v: %v, want %v", tc.route, err, tc.want)
		}
	}
	if err := s.SetJumps(c.ID, []uint{b.ID, a.ID}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Jumps(c.ID); !reflect.DeepEqual(got, []uint{b.ID, a.ID}) {
		t.Errorf("route = %v", got)
	}

	hops, err := s.Resolve(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, h := range hops {
		names = append(names, h.Name)
	}
	if !reflect.DeepEqual(names, []string{"b", "a", "c"}) || hops[2].Addr != "192.0.2.10:22" || hops[0].Password != testPass {
		t.Errorf("resolve: %v", hops)
	}
	if s := hops[0].String() + hops[0].GoString(); strings.Contains(s, testPass) {
		t.Errorf("a printed hop shows the password: %s", s)
	}

	err = s.Delete(a.ID)
	if !errors.Is(err, ErrInUse) || !strings.Contains(err.Error(), "c") {
		t.Fatalf("deleting a jump target: %v", err)
	}
	// An update without Jumps leaves the route; an empty one removes it.
	in := input("c")
	if _, err := s.Update(c.ID, in); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Jumps(c.ID); len(got) != 2 {
		t.Errorf("route after an update without jumps = %v", got)
	}
	in.Jumps = &[]uint{}
	if _, err := s.Update(c.ID, in); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(a.ID); err != nil {
		t.Fatalf("deleting a target no longer on a route: %v", err)
	}
	all, _ := s.AllJumps()
	if len(all) != 0 {
		t.Errorf("routes left: %v", all)
	}
}

func TestHostKeyApproval(t *testing.T) {
	s, _, _ := openStore(t)
	a, _ := s.Create(input("a"))
	_, pk := newKey(t, "")
	line := FormatHostKey(pk) + " comment@host"
	if err := s.ApproveHostKey(a.ID, "SHA256:x"); !errors.Is(err, ErrNoPendingKey) {
		t.Fatalf("approve with nothing waiting: %v", err)
	}
	if err := s.SetPendingHostKey(a.ID, "junk"); err == nil {
		t.Fatal("a junk key was taken")
	}
	if err := s.SetPendingHostKey(a.ID, line); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get(a.ID)
	if got.PendingHostKey != FormatHostKey(pk) || got.HostKey != "" {
		t.Fatalf("pending = %q host = %q", got.PendingHostKey, got.HostKey)
	}
	fp := ssh.FingerprintSHA256(pk)
	if Fingerprint(got.PendingHostKey) != fp {
		t.Fatalf("fingerprint %q, want %q", Fingerprint(got.PendingHostKey), fp)
	}
	_, other := newKey(t, "")
	if err := s.ApproveHostKey(a.ID, ssh.FingerprintSHA256(other)); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("approve with another fingerprint: %v", err)
	}
	if got, _ := s.Get(a.ID); got.HostKey != "" {
		t.Fatal("a wrong fingerprint trusted the key")
	}
	if err := s.ApproveHostKey(a.ID, strings.TrimPrefix(fp, "SHA256:")); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Get(a.ID)
	if got.HostKey != FormatHostKey(pk) || got.PendingHostKey != "" {
		t.Fatalf("after approval: host %q pending %q", got.HostKey, got.PendingHostKey)
	}
	if hops, _ := s.Resolve(a.ID); hops[0].HostKey != FormatHostKey(pk) {
		t.Errorf("resolved host key = %q", hops[0].HostKey)
	}

	// The trusted key presented again leaves nothing waiting; another waits.
	s.SetPendingHostKey(a.ID, FormatHostKey(pk))
	if got, _ := s.Get(a.ID); got.PendingHostKey != "" {
		t.Errorf("the trusted key was put waiting")
	}
	s.SetPendingHostKey(a.ID, FormatHostKey(other))
	if got, _ := s.Get(a.ID); got.PendingHostKey != FormatHostKey(other) || got.HostKey != FormatHostKey(pk) {
		t.Errorf("a changed key: %+v", got)
	}
	if err := s.ClearHostKey(a.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Get(a.ID); got.HostKey != "" || got.PendingHostKey != "" {
		t.Errorf("after clear: %+v", got)
	}
}

// A list exported from one database and imported into another gives the
// same targets, secrets, host keys and routes.
func TestExportImport(t *testing.T) {
	src, _, _ := openStore(t)
	key, pk := newKey(t, "phrase for key")
	a, _ := src.Create(input("a"))
	in := input("b")
	in.Password = ""
	in.PrivateKey = key
	in.KeyPassphrase = "phrase for key"
	in.Kind = KindLinux
	in.Jumps = &[]uint{a.ID}
	b, err := src.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	src.SetPendingHostKey(b.ID, FormatHostKey(pk))
	src.ApproveHostKey(b.ID, ssh.FingerprintSHA256(pk))
	list, err := src.Export()
	if err != nil || len(list) != 2 {
		t.Fatalf("export: %v %v", list, err)
	}
	if list[1].Password != "" || list[1].PrivateKey != key || list[1].KeyPassphrase != "phrase for key" || !reflect.DeepEqual(list[1].Jumps, []string{"a"}) {
		t.Errorf("exported b: %+v", list[1])
	}

	dst, _, _ := openStore(t)
	old, _ := dst.Create(input("old"))
	if err := dst.Import(list); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.Get(old.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a target from before the import is still there: %v", err)
	}
	got, _ := dst.List()
	if len(got) != 2 || got[1].Name != "b" || got[1].Kind != KindLinux || got[1].HostKey != FormatHostKey(pk) {
		t.Fatalf("imported: %+v", got)
	}
	hops, err := dst.Resolve(got[1].ID)
	if err != nil || len(hops) != 2 || hops[0].Name != "a" || hops[0].Password != testPass || string(hops[1].PrivateKey) != key || hops[1].Passphrase != "phrase for key" {
		t.Fatalf("resolve after import: %v %v", hops, err)
	}

	// A file that would be refused changes nothing.
	bad := append([]Exported(nil), list...)
	bad[0].Jumps = []string{"nope"}
	if err := dst.Import(bad); !errors.Is(err, ErrJumpMissing) {
		t.Fatalf("import with a missing jump: %v", err)
	}
	dup := []Exported{list[0], list[0]}
	if _, err := dst.CheckImport(dup); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("import with a name twice: %v", err)
	}
	if after, _ := dst.List(); len(after) != 2 {
		t.Errorf("targets after refused imports: %d", len(after))
	}
	// A target whose secret was lost before the export is taken.
	if _, err := dst.CheckImport([]Exported{{Name: "nosecret", Address: "192.0.2.3", User: "u"}}); err != nil {
		t.Errorf("a target without a secret: %v", err)
	}
}

// An import checked and then stored opens each private key once: the check
// with its passphrase is slow on purpose and runs under the lock of the
// settings writes.
func TestImportChecksKeysOnce(t *testing.T) {
	const pass = "phrase for key" // hook:allow (a fake test password)
	key, _ := newKey(t, pass)
	s, _, _ := openStore(t)
	var checks int
	orig := keyCheck
	keyCheck = func(key []byte, pass string, strict bool) error {
		checks++
		return orig(key, pass, strict)
	}
	t.Cleanup(func() { keyCheck = orig })
	list := []Exported{{Name: "k", Address: "192.0.2.1", User: "u", PrivateKey: key, KeyPassphrase: pass, Kind: KindAuto, Enabled: true}}
	c, err := s.CheckImport(list)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ImportChecked(c); err != nil {
		t.Fatal(err)
	}
	if checks != 1 {
		t.Fatalf("key checked %d times for one import, want 1", checks)
	}
	got, _ := s.List()
	if len(got) != 1 || got[0].Name != "k" || !got[0].KeySet() || !got[0].PassphraseSet() {
		t.Fatalf("imported: %+v", got)
	}

	// A list checked by another store, sealed with its key, is not taken.
	other, _, _ := openStore(t)
	if err := other.ImportChecked(c); err == nil {
		t.Fatal("a list checked by another store was imported")
	}
	if err := other.ImportChecked(nil); err == nil {
		t.Fatal("a nil list was imported")
	}
	if list, _ := other.List(); len(list) != 0 {
		t.Fatalf("targets after refused imports: %+v", list)
	}
}
