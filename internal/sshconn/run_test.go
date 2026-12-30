package sshconn

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func connect(t *testing.T) (*fakeServer, *ssh.Client) {
	t.Helper()

	s := startServer(t, serverAuth{password: "pw-run"}) // hook:allow (a fake server's test password)
	c, err := dial(t, passwordHop(s, "target", "pw-run", s.hostKey()))
	if err != nil {
		t.Fatal(err)
	}

	return s, c
}

func TestOutputReturnsStdoutAndTheExitStatus(t *testing.T) {
	_, c := connect(t)

	out, err := Output(c, "fail", testTimeout)
	var exit *ssh.ExitError
	if !errors.As(err, &exit) || exit.ExitStatus() != 3 {
		t.Fatalf("got %v, want an ExitError with status 3", err)
	}
	if string(out) != "partial\n" {
		t.Errorf("got %q, want %q", out, "partial\n")
	}
	if !strings.Contains(err.Error(), "boom second line") {
		t.Errorf("the error %q does not carry the standard error", err)
	}
}

func TestOutputGivesUpAfterTheTimeout(t *testing.T) {
	_, c := connect(t)

	start := time.Now()
	out, err := Output(c, "hang", 200*time.Millisecond)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("got %v, want os.ErrDeadlineExceeded", err)
	}
	if out != nil {
		t.Errorf("got output %q after a timeout, want none", out)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("gave up after %s, want about 200ms", took)
	}

	// The connection still works after a command was given up on.
	if _, err := Output(c, "uname -m", testTimeout); err != nil {
		t.Fatal(err)
	}
}

func TestUploadSendsTheBytesToAQuotedPath(t *testing.T) {
	s, c := connect(t)

	data := make([]byte, 300<<10)
	for i := range data {
		data[i] = byte(i * 7)
	}
	path := "/tmp/nf agent's.bin"

	if err := Upload(c, path, 0o700, data, testTimeout); err != nil {
		t.Fatal(err)
	}

	wantCmd := `umask 077; cat > '/tmp/nf agent'\''s.bin' && chmod 700 '/tmp/nf agent'\''s.bin'`
	s.mu.Lock()
	got, ok := s.received[wantCmd]
	cmds := append([]string(nil), s.execs...)
	s.mu.Unlock()

	if !ok {
		t.Fatalf("the server ran %q, want %q", cmds, wantCmd)
	}
	if !bytes.Equal(got, data) {
		t.Errorf("the server received %d bytes that differ from the %d sent", len(got), len(data))
	}
}

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"":             "''",
		"/tmp/a":       "'/tmp/a'",
		"it's":         `'it'\''s'`,
		"$(rm -rf x)":  "'$(rm -rf x)'",
		"a b\nc":       "'a b\nc'",
		"''":           `''\'''\'''`,
		"/tmp/nf.1234": "'/tmp/nf.1234'",
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStartEchoesAndCloseEndsTheRemoteInput(t *testing.T) {
	s, c := connect(t)

	p, err := Start(c, "echo-stdin", testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, p.Stderr) }()

	lines := bufio.NewReader(p.Stdout)
	for i := range 3 {
		msg := fmt.Sprintf("line %d", i)
		if _, err := io.WriteString(p.Stdin, msg+"\n"); err != nil {
			t.Fatal(err)
		}
		got, err := lines.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if got != msg+"\n" {
			t.Errorf("got %q, want %q", got, msg+"\n")
		}
	}

	select {
	case <-s.stdinEOF:
		t.Fatal("the remote input ended before Close")
	default:
	}

	if err := p.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-s.stdinEOF:
	case <-time.After(testTimeout):
		t.Fatal("the remote end did not read end of file after Close")
	}

	if err := p.Close(); err != nil {
		t.Errorf("a second Close: %v", err)
	}
}

func TestStartWaitReturnsTheExitStatus(t *testing.T) {
	_, c := connect(t)

	p, err := Start(c, "fail", testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, p.Stdout) }()
	go func() { _, _ = io.Copy(io.Discard, p.Stderr) }()

	var exit *ssh.ExitError
	if err := p.Wait(); !errors.As(err, &exit) || exit.ExitStatus() != 3 {
		t.Fatalf("got %v, want an ExitError with status 3", err)
	}
	_ = p.Close()
}

func TestShellAsksForAWidePty(t *testing.T) {
	s, c := connect(t)

	sh, err := Shell(c, testTimeout)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := io.WriteString(sh, "show version\n"); err != nil {
		t.Fatal(err)
	}
	got, err := bufio.NewReader(sh).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if got != "show version\n" {
		t.Errorf("got %q, want the line echoed", got)
	}

	s.mu.Lock()
	ptys := append([]ptyRequest(nil), s.ptys...)
	s.mu.Unlock()
	if len(ptys) != 1 {
		t.Fatalf("got %d pty requests, want 1", len(ptys))
	}
	if p := ptys[0]; p.Term != "vt100" || p.Cols != 512 || p.Rows != 50 {
		t.Errorf("got pty %q %dx%d, want vt100 512x50", p.Term, p.Cols, p.Rows)
	}

	if err := sh.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.stdinEOF:
	case <-time.After(testTimeout):
		t.Fatal("the shell did not read end of file after Close")
	}
}
