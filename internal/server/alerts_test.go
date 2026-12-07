package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"net-finder/internal/alert"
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

func TestPassNeededAnswer(t *testing.T) {
	rec := httptest.NewRecorder()
	passNeeded(rec)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
	var out map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("body is not JSON: %q", rec.Body.String())
	}
	// The alert form shows message when status is "error".
	if out["status"] != "error" || out["message"] != alert.ErrPassNeeded.Error() {
		t.Fatalf("body %v", out)
	}
}
