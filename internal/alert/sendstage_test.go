package alert

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"

	"net-finder/internal/models"
)

func TestSummary(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{sendFailed(StageAuth, errors.New("535 secret-banner")), StageAuth},
		{fmt.Errorf("wrapped: %w", sendFailed(StageStartTLS, errors.New("x"))), StageStartTLS},
		{errIncomplete, errIncomplete.Error()},
		{errors.New("secret-banner"), StageSend},
	} {
		if got := Summary(tc.err); got != tc.want {
			t.Errorf("Summary(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

// The error of a failed send keeps the text it had and names the step.
func TestSendErrorKeepsText(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	cfg := models.AlertConfig{SmtpHost: "127.0.0.1", SmtpPort: port, SmtpFrom: "a@example.com", SmtpTo: "b@example.com"}
	err = sendEmailHTML(cfg, "s", "b")
	var se *SendError
	if !errors.As(err, &se) || se.Stage != StageConnect {
		t.Fatalf("error %v is not a %q SendError", err, StageConnect)
	}
	if !strings.HasPrefix(err.Error(), "dial failed: ") || !strings.Contains(err.Error(), strconv.Itoa(port)) {
		t.Fatalf("error text %q lost the dial error", err)
	}
}
