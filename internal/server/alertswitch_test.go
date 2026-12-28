package server

import (
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	"net-finder/internal/alert"
)

// PATCH /api/alerts turns a rule off and on, the list always tells which,
// and a PUT that leaves enabled out does not turn a rule back on.
func TestAlertRuleSwitch(t *testing.T) {
	dir := t.TempDir()
	alerts, err := alert.NewAlertManager(testDB(t, dir), dir)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAlertRules(mux, alerts, &sync.Mutex{})
	enabled := func() any {
		t.Helper()
		code, body := serve(mux, "GET", "/api/alerts", "")
		var out []map[string]any
		if err := json.Unmarshal([]byte(body), &out); code != 200 || err != nil || len(out) != 1 {
			t.Fatalf("list: %d %s %v", code, body, err)
		}
		return out[0]["enabled"]
	}
	do := func(method, body string, want int) {
		t.Helper()
		if code, out := serve(mux, method, "/api/alerts", body); code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, body, code, out, want)
		}
	}
	const rule = `{"id":"r1","smtpHost":"smtp.example.com","smtpFrom":"a@example.com","smtpTo":"b@example.com"}`
	do("POST", rule, 200)
	if got := enabled(); got != true {
		t.Fatalf("a new rule: enabled = %v, want true", got)
	}
	do("PATCH", `{"id":"r1","enabled":false}`, 200)
	if got := enabled(); got != false {
		t.Fatalf("after switching off: enabled = %v, want false", got)
	}
	do("PUT", rule, 200)
	if got := enabled(); got != false {
		t.Fatalf("after saving the form: enabled = %v, want false", got)
	}
	do("PATCH", `{"id":"r1"}`, 400)
	do("PATCH", `{"enabled":true}`, 400)
	do("PATCH", `{"id":"other","enabled":true}`, 404)
	do("PATCH", `{"id":"r1","enabled":true}`, 200)
	if got := enabled(); got != true {
		t.Fatalf("after switching on: enabled = %v, want true", got)
	}
}
