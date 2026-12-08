package sshconn

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const testTimeout = 5 * time.Second

func dial(t *testing.T, route ...Hop) (*ssh.Client, error) {
	t.Helper()

	c, err := Dial(context.Background(), route, testTimeout)
	if err == nil {
		t.Cleanup(func() { _ = c.Close() })
	}

	return c, err
}

func passwordHop(s *fakeServer, name, password, hostKey string) Hop {
	return Hop{Name: name, Addr: s.addr, User: "tester", Password: password, HostKey: hostKey}
}

func TestAHopWithNoApprovedKeyIsRefusedWithTheKeyItPresented(t *testing.T) {
	s := startServer(t, serverAuth{password: "pw-unapproved"}) // hook:allow (a fake server's test password)

	_, err := dial(t, passwordHop(s, "target", "pw-unapproved", ""))

	var keyErr *HostKeyError
	if !errors.As(err, &keyErr) {
		t.Fatalf("got %v, want a HostKeyError", err)
	}
	if keyErr.Hop != 0 || keyErr.Name != "target" || keyErr.Addr != s.addr {
		t.Errorf("got hop %d %q %q, want 0 target %s", keyErr.Hop, keyErr.Name, keyErr.Addr, s.addr)
	}
	if keyErr.Presented != s.hostKey() {
		t.Errorf("presented %q, want %q", keyErr.Presented, s.hostKey())
	}
	if want := ssh.FingerprintSHA256(s.signer.PublicKey()); keyErr.Fingerprint != want {
		t.Errorf("fingerprint %q, want %q", keyErr.Fingerprint, want)
	}
	if keyErr.Mismatch {
		t.Error("a hop with no approved key was reported as a mismatch")
	}
	if n := s.loginCount(); n != 0 {
		t.Errorf("the server was offered a login %d times before its key was approved", n)
	}
}

func TestTheApprovedKeyConnects(t *testing.T) {
	s := startServer(t, serverAuth{password: "pw-approved"}) // hook:allow (a fake server's test password)

	_, err := dial(t, passwordHop(s, "target", "pw-approved", ""))
	var keyErr *HostKeyError
	if !errors.As(err, &keyErr) {
		t.Fatalf("got %v, want a HostKeyError", err)
	}

	// The key is approved as it was presented, with a comment and spaces
	// around it the way a pasted line might have, which must not matter.
	c, err := dial(t, passwordHop(s, "target", "pw-approved", "  "+keyErr.Presented+" root@example\n"))
	if err != nil {
		t.Fatalf("dial with the approved key: %v", err)
	}

	out, err := Output(c, "uname -m", testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "x86_64\n" {
		t.Errorf("got %q, want %q", out, "x86_64\n")
	}
}

func TestADifferentKeyIsAMismatch(t *testing.T) {
	s := startServer(t, serverAuth{password: "pw-mismatch"})     // hook:allow (a fake server's test password)
	other := startServer(t, serverAuth{password: "pw-mismatch"}) // hook:allow (a fake server's test password)

	_, err := dial(t, passwordHop(s, "target", "pw-mismatch", other.hostKey()))

	var keyErr *HostKeyError
	if !errors.As(err, &keyErr) {
		t.Fatalf("got %v, want a HostKeyError", err)
	}
	if !keyErr.Mismatch {
		t.Error("a key other than the approved one was not reported as a mismatch")
	}
	if keyErr.Presented != s.hostKey() {
		t.Errorf("presented %q, want the key of the server %q", keyErr.Presented, s.hostKey())
	}
	if n := s.loginCount(); n != 0 {
		t.Errorf("the server was offered a login %d times on a mismatched key", n)
	}
}

func TestAnUnreadableApprovedKeyIsAMismatch(t *testing.T) {
	s := startServer(t, serverAuth{password: "pw"})

	_, err := dial(t, passwordHop(s, "target", "pw", "ssh-ed25519 not-base64"))

	var keyErr *HostKeyError
	if !errors.As(err, &keyErr) || !keyErr.Mismatch {
		t.Fatalf("got %v, want a HostKeyError with Mismatch", err)
	}
}

func TestAJumpRouteChecksTheKeyOfEveryHop(t *testing.T) {
	a := startServer(t, serverAuth{password: "pw-a"}) // hook:allow (a fake server's test password)
	b := startServer(t, serverAuth{password: "pw-b"}) // hook:allow (a fake server's test password)

	_, err := dial(t, passwordHop(a, "jump", "pw-a", ""), passwordHop(b, "target", "pw-b", b.hostKey()))
	var keyErr *HostKeyError
	if !errors.As(err, &keyErr) {
		t.Fatalf("got %v, want a HostKeyError", err)
	}
	if keyErr.Hop != 0 || keyErr.Name != "jump" || keyErr.Presented != a.hostKey() {
		t.Errorf("got hop %d %q presenting %q, want hop 0 jump presenting the key of A",
			keyErr.Hop, keyErr.Name, keyErr.Presented)
	}

	_, err = dial(t, passwordHop(a, "jump", "pw-a", a.hostKey()), passwordHop(b, "target", "pw-b", ""))
	if !errors.As(err, &keyErr) {
		t.Fatalf("got %v, want a HostKeyError", err)
	}
	if keyErr.Hop != 1 || keyErr.Name != "target" || keyErr.Presented != b.hostKey() || keyErr.Mismatch {
		t.Errorf("got hop %d %q presenting %q mismatch %v, want hop 1 target presenting the key of B",
			keyErr.Hop, keyErr.Name, keyErr.Presented, keyErr.Mismatch)
	}
	// The connection to A that the refused hop ran over is closed. The first
	// attempt never finished a handshake with A, so this is the second.
	a.waitConnEnded(t)
}

func TestAJumpRouteReachesTheLastHopAndClosesAsOne(t *testing.T) {
	a := startServer(t, serverAuth{password: "pw-a"}) // hook:allow (a fake server's test password)
	b := startServer(t, serverAuth{password: "pw-b"}) // hook:allow (a fake server's test password)

	c, err := Dial(context.Background(),
		[]Hop{passwordHop(a, "jump", "pw-a", a.hostKey()), passwordHop(b, "target", "pw-b", b.hostKey())},
		testTimeout)
	if err != nil {
		t.Fatal(err)
	}

	out, err := Output(c, "uname -m", testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "x86_64\n" {
		t.Errorf("got %q, want %q", out, "x86_64\n")
	}

	a.mu.Lock()
	directs := append([]string(nil), a.directs...)
	aExecs := len(a.execs)
	a.mu.Unlock()
	if len(directs) != 1 || directs[0] != b.addr {
		t.Errorf("the jump host was asked for %v, want one channel to %s", directs, b.addr)
	}
	if aExecs != 0 {
		t.Errorf("the jump host ran %d commands, want none", aExecs)
	}

	_ = c.Close()
	b.waitConnEnded(t)
	a.waitConnEnded(t)
}

func TestARefusedLoginIsAnAuthErrorWithoutThePassword(t *testing.T) {
	const wrong = "wrong-secret-4711"

	t.Run("target", func(t *testing.T) {
		s := startServer(t, serverAuth{password: "right"})
		_, err := dial(t, passwordHop(s, "target", wrong, s.hostKey()))

		var authErr *AuthError
		if !errors.As(err, &authErr) {
			t.Fatalf("got %v, want an AuthError", err)
		}
		if authErr.Hop != 0 || authErr.Name != "target" {
			t.Errorf("got hop %d %q, want 0 target", authErr.Hop, authErr.Name)
		}
		if strings.Contains(err.Error(), wrong) {
			t.Errorf("the error carries the password: %v", err)
		}
	})

	t.Run("jump", func(t *testing.T) {
		a := startServer(t, serverAuth{password: "right"})
		b := startServer(t, serverAuth{password: "right"})
		_, err := dial(t, passwordHop(a, "jump", "right", a.hostKey()), passwordHop(b, "target", wrong, b.hostKey()))

		var authErr *AuthError
		if !errors.As(err, &authErr) {
			t.Fatalf("got %v, want an AuthError", err)
		}
		if authErr.Hop != 1 || authErr.Name != "target" {
			t.Errorf("got hop %d %q, want 1 target", authErr.Hop, authErr.Name)
		}
		if strings.Contains(err.Error(), wrong) {
			t.Errorf("the error carries the password: %v", err)
		}
	})

	t.Run("no credentials", func(t *testing.T) {
		s := startServer(t, serverAuth{password: "right"})
		_, err := dial(t, Hop{Name: "target", Addr: s.addr, User: "tester", HostKey: s.hostKey()})

		var authErr *AuthError
		if !errors.As(err, &authErr) {
			t.Fatalf("got %v, want an AuthError", err)
		}
	})
}

func TestKeyboardInteractiveIsAnsweredWithThePassword(t *testing.T) {
	s := startServer(t, serverAuth{kbPassword: "kb-secret"}) // hook:allow (a fake server's test password)

	c, err := dial(t, passwordHop(s, "switch", "kb-secret", s.hostKey()))
	if err != nil {
		t.Fatalf("keyboard-interactive login: %v", err)
	}
	if _, err := Output(c, "uname -m", testTimeout); err != nil {
		t.Fatal(err)
	}

	const wrong = "kb-wrong-0815"
	_, err = dial(t, passwordHop(s, "switch", wrong, s.hostKey()))
	var authErr *AuthError
	if !errors.As(err, &authErr) {
		t.Fatalf("got %v, want an AuthError", err)
	}
	if strings.Contains(err.Error(), wrong) {
		t.Errorf("the error carries the password: %v", err)
	}
}

func TestAPrivateKeyLogsIn(t *testing.T) {
	const passphrase = "key-pass-9931"

	plainPub, plainPEM := newUserKey(t, "")
	lockedPub, lockedPEM := newUserKey(t, passphrase)

	t.Run("plain", func(t *testing.T) {
		s := startServer(t, serverAuth{userKey: plainPub})
		_, err := dial(t, Hop{Name: "target", Addr: s.addr, User: "tester", PrivateKey: plainPEM, HostKey: s.hostKey()})
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("passphrase", func(t *testing.T) {
		s := startServer(t, serverAuth{userKey: lockedPub})
		_, err := dial(t, Hop{Name: "target", Addr: s.addr, User: "tester", PrivateKey: lockedPEM,
			Passphrase: passphrase, HostKey: s.hostKey()})
		if err != nil {
			t.Fatal(err)
		}
	})

	cases := []struct {
		name       string
		key        []byte
		passphrase string
		reason     string
	}{
		{"wrong passphrase", lockedPEM, "not-the-pass-5521", reasonWrongPass},
		{"no passphrase", lockedPEM, "", reasonNeedsPass},
		{"not a key", []byte("-----BEGIN NOTHING-----\nAAAA\n-----END NOTHING-----\n"), "", reasonUnreadableKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := startServer(t, serverAuth{userKey: lockedPub})
			_, err := dial(t, Hop{Name: "target", Addr: s.addr, User: "tester", PrivateKey: tc.key,
				Passphrase: tc.passphrase, HostKey: s.hostKey()})

			var authErr *AuthError
			if !errors.As(err, &authErr) {
				t.Fatalf("got %v, want an AuthError", err)
			}
			if authErr.Reason != tc.reason {
				t.Errorf("reason %q, want %q", authErr.Reason, tc.reason)
			}
			if tc.passphrase != "" && strings.Contains(err.Error(), tc.passphrase) {
				t.Errorf("the error carries the passphrase: %v", err)
			}
			if strings.Contains(err.Error(), "BEGIN") {
				t.Errorf("the error carries the key: %v", err)
			}
		})
	}

	t.Run("wrong key", func(t *testing.T) {
		s := startServer(t, serverAuth{userKey: lockedPub})
		_, err := dial(t, Hop{Name: "target", Addr: s.addr, User: "tester", PrivateKey: plainPEM, HostKey: s.hostKey()})

		var authErr *AuthError
		if !errors.As(err, &authErr) || authErr.Reason != reasonRejected {
			t.Fatalf("got %v, want an AuthError that the server refused", err)
		}
	})
}

func TestAServerThatNeverAnswersTimesOut(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	start := time.Now()
	_, err = Dial(context.Background(), []Hop{{Name: "silent", Addr: ln.Addr().String(), Password: "x"}},
		200*time.Millisecond)

	var hopErr *HopError
	if !errors.As(err, &hopErr) || hopErr.Hop != 0 || hopErr.Name != "silent" {
		t.Fatalf("got %v, want a HopError at hop 0", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, want it to wrap context.DeadlineExceeded", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("gave up after %s, want about 200ms", took)
	}
}

func TestACancelledContextStopsTheDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = conn.Close() })
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)

	_, err = Dial(ctx, []Hop{{Name: "silent", Addr: ln.Addr().String()}}, 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want it to wrap context.Canceled", err)
	}
}

func TestAnEmptyRouteIsRefused(t *testing.T) {
	if _, err := Dial(context.Background(), nil, testTimeout); err == nil {
		t.Fatal("an empty route was dialled")
	}
}

func TestFingerprint(t *testing.T) {
	signer := newSigner(t)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))

	got, err := Fingerprint(line + " comment")
	if err != nil {
		t.Fatal(err)
	}
	if want := ssh.FingerprintSHA256(signer.PublicKey()); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if !strings.HasPrefix(got, "SHA256:") {
		t.Errorf("got %q, want it to start with SHA256:", got)
	}

	if _, err := Fingerprint("not a key"); err == nil {
		t.Error("a line that is not a key gave a fingerprint")
	}
	if _, err := Fingerprint(""); err == nil {
		t.Error("an empty line gave a fingerprint")
	}
}
