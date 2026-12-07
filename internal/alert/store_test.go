package alert

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"net-finder/internal/crypto"
	"net-finder/internal/db"
	"net-finder/internal/logx"
	"net-finder/internal/models"
)

// openManager opens the database in dir and an AlertManager on it, with
// dir as the folder of the old alerts.dat.
func openManager(t *testing.T, dir string) *AlertManager {
	t.Helper()
	store, err := db.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	am, err := NewAlertManager(store, dir)
	if err != nil {
		t.Fatal(err)
	}
	return am
}

// useMachineID points the alerts.dat key at a machine-id file holding id.
func useMachineID(t *testing.T, id string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "machine-id")
	if err := os.WriteFile(p, []byte(id+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := machineIDPath
	machineIDPath = p
	t.Cleanup(func() { machineIDPath = old })
}

// writeLegacy writes rules to dir/alerts.dat the way the file-based version
// saved them, and returns the bytes written.
func writeLegacy(t *testing.T, dir string, rules []models.AlertConfig) []byte {
	t.Helper()
	plaintext, err := json.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	key := legacyKey()
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatal(err)
	}
	data := gcm.Seal(nonce, nonce, plaintext, nil)
	if err := os.WriteFile(filepath.Join(dir, LegacyFile), data, 0600); err != nil {
		t.Fatal(err)
	}
	return data
}

func rawRow(t *testing.T, am *AlertManager, id string) ruleRow {
	t.Helper()
	var r ruleRow
	if err := am.store.DB.Where("id = ?", id).Take(&r).Error; err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRulesPersistAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	am := openManager(t, dir)
	plain := models.AlertConfig{ID: "r2", Type: "email", SmtpHost: "relay.example.com", SmtpFrom: "nf@example.com", SmtpTo: "ops@example.com",
		SubnetsV4: []string{"192.0.2.0/24"}, EventsV6: []string{"ndp_spoofing"}}
	gone := models.AlertConfig{ID: "r3", SmtpHost: "old.example.com"}
	for _, r := range []models.AlertConfig{savedRule, plain, gone} {
		if err := am.AddConfig(r); err != nil {
			t.Fatal(err)
		}
	}
	edited := savedRule
	edited.SmtpTo = "noc@example.com"
	edited.SmtpPass = ""
	if err := am.UpdateConfig(edited); err != nil {
		t.Fatal(err)
	}
	if err := am.DeleteConfig("r3"); err != nil {
		t.Fatal("delete r3 failed")
	}
	want := am.GetConfigs()
	am.store.Close()

	again := openManager(t, dir)
	got := again.GetConfigs()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("after reopen\n got %+v\nwant %+v", got, want)
	}
	if len(got) != 2 || got[0].SmtpTo != "noc@example.com" || got[0].SmtpPass != "s3cret" || got[1].ID != "r2" {
		t.Fatalf("unexpected rules after reopen: %+v", got)
	}
}

func TestAddConfigMakesID(t *testing.T) {
	am := newTestManager(t)
	if err := am.AddConfig(models.AlertConfig{SmtpHost: "mail.example.com"}); err != nil {
		t.Fatal(err)
	}
	got := am.GetConfigs()
	if len(got) != 1 || got[0].ID == "" {
		t.Fatalf("rules: %+v", got)
	}
	if err := am.AddConfig(got[0]); err == nil || len(am.GetConfigs()) != 1 {
		t.Fatalf("second rule with the same ID: %v, %d rules", err, len(am.GetConfigs()))
	}
}

func TestStoredPassIsSealed(t *testing.T) {
	am := newTestManager(t, savedRule, models.AlertConfig{ID: "nopass", SmtpHost: "relay.example.com"})
	r := rawRow(t, am, "r1")
	if r.SmtpPass == "s3cret" || !strings.HasPrefix(r.SmtpPass, "nfenc:v1:") || !crypto.IsEncrypted(r.SmtpPass) {
		t.Fatalf("stored password column %q is not sealed", r.SmtpPass)
	}
	if strings.Contains(r.Data, "s3cret") || strings.Contains(r.Data, "smtpPass") {
		t.Fatalf("rule data holds the password: %s", r.Data)
	}
	if pass, err := am.store.Cipher.Decrypt(r.SmtpPass); err != nil || pass != "s3cret" {
		t.Fatalf("sealed password opens to %q, %v", pass, err)
	}
	if r := rawRow(t, am, "nopass"); r.SmtpPass != "" {
		t.Fatalf("rule without a password stored %q", r.SmtpPass)
	}
}

func TestLostPassMustBeEnteredAgain(t *testing.T) {
	dir := t.TempDir()
	am := openManager(t, dir)
	if err := am.AddConfig(savedRule); err != nil {
		t.Fatal(err)
	}
	other, err := crypto.NewCipher(bytes.Repeat([]byte{7}, crypto.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := other.Encrypt("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	if err := am.store.DB.Model(&ruleRow{}).Where("id = ?", "r1").Update("smtp_pass", foreign).Error; err != nil {
		t.Fatal(err)
	}
	am.store.Close()

	am = openManager(t, dir)
	if got := am.GetConfigs(); len(got) != 1 || got[0].SmtpPass != "" {
		t.Fatalf("rules: %+v", got)
	}
	form := savedRule
	form.SmtpPass = ""
	if _, err := am.FillStoredPass(form); !errors.Is(err, ErrPassNeeded) {
		t.Fatalf("fill with a lost password: %v, want ErrPassNeeded", err)
	}
	if err := am.UpdateConfig(form); !errors.Is(err, ErrPassNeeded) {
		t.Fatalf("update with a lost password: %v, want ErrPassNeeded", err)
	}
	if r := rawRow(t, am, "r1"); r.SmtpPass != foreign {
		t.Fatal("refused update changed the sealed password")
	}
	form.SmtpPass = "typed"
	if err := am.UpdateConfig(form); err != nil {
		t.Fatal(err)
	}
	if got := am.GetConfigs()[0]; got.SmtpPass != "typed" {
		t.Fatalf("after typing it again: %+v", got)
	}
}

func TestLegacyImportedOnce(t *testing.T) {
	useMachineID(t, "0123456789abcdef0123456789abcdef")
	dir := t.TempDir()
	old := []models.AlertConfig{
		savedRule,
		{ID: "r2", Type: "email", SmtpHost: "relay.example.com", SmtpFrom: "nf@example.com", SmtpTo: "ops@example.com",
			Subnets: []string{"192.0.2.0/24", "2001:db8::/64"}, Events: []string{"conflicts", "dhcp", "ndp_spoofing"}},
	}
	file := writeLegacy(t, dir, old)

	am := openManager(t, dir)
	got := am.GetConfigs()
	if len(got) != 2 || !reflect.DeepEqual(got[0], savedRule) {
		t.Fatalf("imported rules: %+v", got)
	}
	r2 := got[1]
	if r2.ID != "r2" || r2.Subnets != nil || r2.Events != nil ||
		!reflect.DeepEqual(r2.SubnetsV4, []string{"192.0.2.0/24"}) || !reflect.DeepEqual(r2.SubnetsV6, []string{"2001:db8::/64"}) ||
		!reflect.DeepEqual(r2.EventsV4, []string{"conflicts", "dhcp"}) || !reflect.DeepEqual(r2.EventsV6, []string{"conflicts", "ndp_spoofing"}) {
		t.Fatalf("old fields not moved: %+v", r2)
	}
	if r := rawRow(t, am, "r1"); !crypto.IsEncrypted(r.SmtpPass) {
		t.Fatalf("imported password not sealed: %q", r.SmtpPass)
	}

	// Rules deleted after the import stay deleted at the next start.
	for _, c := range got {
		am.DeleteConfig(c.ID)
	}
	am.store.Close()
	am = openManager(t, dir)
	if got := am.GetConfigs(); len(got) != 0 {
		t.Fatalf("alerts.dat imported again: %+v", got)
	}
	if now, err := os.ReadFile(filepath.Join(dir, LegacyFile)); err != nil || !bytes.Equal(now, file) {
		t.Fatalf("alerts.dat changed: %v", err)
	}
}

func TestLegacyFromOtherMachineIsLeftAlone(t *testing.T) {
	useMachineID(t, "11111111111111111111111111111111")
	dir := t.TempDir()
	file := writeLegacy(t, dir, []models.AlertConfig{savedRule})

	useMachineID(t, "22222222222222222222222222222222")
	am := openManager(t, dir)
	if got := am.GetConfigs(); len(got) != 0 {
		t.Fatalf("rules from a file that does not decrypt: %+v", got)
	}
	warned := false
	for _, e := range logx.Lines(20) {
		if e.Level == "warn" && strings.Contains(e.Message, LegacyFile) && strings.Contains(e.Message, "must be entered again") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("no warning about the unreadable alerts.dat: %+v", logx.Lines(20))
	}
	if now, err := os.ReadFile(filepath.Join(dir, LegacyFile)); err != nil || !bytes.Equal(now, file) {
		t.Fatalf("alerts.dat changed: %v", err)
	}
	am.store.Close()

	// A failed read is not recorded as an import: with the right machine-id
	// the rules come in.
	useMachineID(t, "11111111111111111111111111111111")
	if got := openManager(t, dir).GetConfigs(); len(got) != 1 || !reflect.DeepEqual(got[0], savedRule) {
		t.Fatalf("rules once the machine-id matches: %+v", got)
	}
}

func TestReplaceConfigs(t *testing.T) {
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	am, err := NewAlertManager(store, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	am.AddConfig(models.AlertConfig{ID: "old", SmtpHost: "mail.example.com", SmtpFrom: "a@example.com", SmtpTo: "b@example.com"})
	err = am.ReplaceConfigs([]models.AlertConfig{
		{ID: "a", SmtpHost: "smtp.example.com", SmtpFrom: "a@example.com", SmtpTo: "b@example.com", SmtpAuth: true, SmtpUser: "u", SmtpPass: "imported secret"},
		{ID: "a", SmtpHost: "smtp.example.org", SmtpFrom: "a@example.com", SmtpTo: "b@example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := am.GetConfigs()
	if len(got) != 2 || got[0].ID != "a" || got[1].ID == "a" || got[0].SmtpPass != "imported secret" {
		t.Fatalf("after replace: %+v", got)
	}
	store.Close()
	store2, _ := db.Open(filepath.Dir(store.Path))
	am2, err := NewAlertManager(store2, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := am2.GetConfigs(); len(got) != 2 || got[0].SmtpPass != "imported secret" {
		t.Fatalf("after reopen: %+v", got)
	}
}

func TestReplaceConfigsRefusesIncompleteRule(t *testing.T) {
	store, err := db.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	am, err := NewAlertManager(store, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	am.AddConfig(models.AlertConfig{ID: "keep", SmtpHost: "smtp.example.com", SmtpFrom: "a@example.com", SmtpTo: "b@example.com"})
	if err := am.ReplaceConfigs([]models.AlertConfig{{ID: "bad", SmtpHost: "smtp.example.com"}}); err == nil {
		t.Fatal("a rule without sender and recipient was taken")
	}
	if got := am.GetConfigs(); len(got) != 1 || got[0].ID != "keep" {
		t.Fatalf("rules after a refused replace: %+v", got)
	}
}
