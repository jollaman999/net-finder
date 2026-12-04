package server

import (
	"encoding/json"
	"strings"
	"testing"

	"net-finder/internal/models"
)

func TestAlertViewsHidePassword(t *testing.T) {
	in := []models.AlertConfig{
		{ID: "a", SmtpAuth: true, SmtpUser: "u", SmtpPass: "s3cret"},
		{ID: "b"},
	}
	b, err := json.Marshal(alertViews(in))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "s3cret") || strings.Contains(string(b), "smtpPass\"") {
		t.Fatalf("password leaked: %s", b)
	}
	var out []map[string]any
	_ = json.Unmarshal(b, &out)
	if out[0]["smtpPassSet"] != true || out[1]["smtpPassSet"] != nil {
		t.Fatalf("smtpPassSet wrong: %s", b)
	}
	if in[0].SmtpPass != "s3cret" {
		t.Fatal("alertViews changed the stored config")
	}
}
