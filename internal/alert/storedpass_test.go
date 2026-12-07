package alert

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"net-finder/internal/models"
)

func newTestManager(t *testing.T, rules ...models.AlertConfig) *AlertManager {
	t.Helper()
	am := &AlertManager{filePath: filepath.Join(t.TempDir(), "alerts.dat"), encKey: [32]byte{1}}
	for _, r := range rules {
		am.AddConfig(r)
	}
	return am
}

var savedRule = models.AlertConfig{
	ID: "r1", Type: "email", SmtpFrom: "nf@example.com", SmtpTo: "ops@example.com",
	SmtpHost: "mail.example.com", SmtpPort: 587, SmtpAuth: true, SmtpUser: "nf", SmtpPass: "s3cret",
}

func TestFillStoredPassOnlyForSameAccount(t *testing.T) {
	sslRule := models.AlertConfig{ID: "r2", SmtpHost: "smtp.example.com", SmtpSSL: true, SmtpAuth: true, SmtpUser: "nf", SmtpPass: "other"}
	am := newTestManager(t, savedRule, sslRule)

	form := func(change func(*models.AlertConfig)) models.AlertConfig {
		c := savedRule
		c.SmtpPass = ""
		change(&c)
		return c
	}
	for _, tc := range []struct {
		name     string
		cfg      models.AlertConfig
		wantPass string
		wantErr  error
	}{
		{"same server", form(func(c *models.AlertConfig) {}), "s3cret", nil},
		{"host in other case", form(func(c *models.AlertConfig) { c.SmtpHost = "MAIL.Example.com" }), "s3cret", nil},
		{"other host", form(func(c *models.AlertConfig) { c.SmtpHost = "attacker.example" }), "", ErrPassNeeded},
		{"other port", form(func(c *models.AlertConfig) { c.SmtpPort = 2525 }), "", ErrPassNeeded},
		{"other user", form(func(c *models.AlertConfig) { c.SmtpUser = "admin" }), "", ErrPassNeeded},
		{"other host with a new password", form(func(c *models.AlertConfig) { c.SmtpHost = "new.example"; c.SmtpPass = "typed" }), "typed", nil},
		{"auth off", form(func(c *models.AlertConfig) { c.SmtpHost = "attacker.example"; c.SmtpAuth = false }), "", nil},
		{"unknown rule", form(func(c *models.AlertConfig) { c.ID = "nope"; c.SmtpHost = "attacker.example" }), "", nil},
		{"no id", form(func(c *models.AlertConfig) { c.ID = "" }), "", nil},
		// Port 0 with SSL is 465, so it is the same server as an explicit 465.
		{"default port spelled out", models.AlertConfig{ID: "r2", SmtpHost: "smtp.example.com", SmtpPort: 465, SmtpSSL: true, SmtpAuth: true, SmtpUser: "nf"}, "other", nil},
		{"default port of the other mode", models.AlertConfig{ID: "r2", SmtpHost: "smtp.example.com", SmtpPort: 25, SmtpAuth: true, SmtpUser: "nf"}, "", ErrPassNeeded},
	} {
		got, err := am.FillStoredPass(tc.cfg)
		if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
			t.Errorf("%s: error %v, want %v", tc.name, err, tc.wantErr)
		}
		if got.SmtpPass != tc.wantPass {
			t.Errorf("%s: password %q, want %q", tc.name, got.SmtpPass, tc.wantPass)
		}
	}
}

func TestUpdateConfigKeepsPassOnlyForSameAccount(t *testing.T) {
	am := newTestManager(t, savedRule)

	moved := savedRule
	moved.SmtpPass = ""
	moved.SmtpHost = "attacker.example"
	if err := am.UpdateConfig(moved); !errors.Is(err, ErrPassNeeded) {
		t.Fatalf("moved rule without a password: %v, want ErrPassNeeded", err)
	}
	if got := am.GetConfigs()[0]; !reflect.DeepEqual(got, savedRule) {
		t.Fatalf("refused update changed the rule: %+v", got)
	}

	// With the password typed again the move is saved with that password.
	moved.SmtpPass = "typed"
	if err := am.UpdateConfig(moved); err != nil {
		t.Fatal(err)
	}
	if got := am.GetConfigs()[0]; got.SmtpHost != "attacker.example" || got.SmtpPass != "typed" {
		t.Fatalf("after the move: %+v", got)
	}

	// Editing something else on the same server keeps the stored password.
	same := am.GetConfigs()[0]
	same.SmtpPass = ""
	same.SmtpTo = "noc@example.com"
	if err := am.UpdateConfig(same); err != nil {
		t.Fatal(err)
	}
	if got := am.GetConfigs()[0]; got.SmtpTo != "noc@example.com" || got.SmtpPass != "typed" {
		t.Fatalf("after an edit on the same server: %+v", got)
	}

	if err := am.UpdateConfig(models.AlertConfig{ID: "nope"}); !errors.Is(err, ErrRuleNotFound) {
		t.Fatalf("unknown rule: %v, want ErrRuleNotFound", err)
	}
}
