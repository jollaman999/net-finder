package sshconn

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"
)

// before is called ahead of every hop with the client of the hop before it,
// and can run commands over it; an error from it stops the dial before the
// hop is reached and comes back as it is.
func TestDialWithCallsBeforeEachHop(t *testing.T) {
	a := startServer(t, serverAuth{password: "pw-a"}) // hook:allow (a fake server's test password)
	b := startServer(t, serverAuth{password: "pw-b"}) // hook:allow (a fake server's test password)
	route := []Hop{passwordHop(a, "jump", "pw-a", a.hostKey()), passwordHop(b, "target", "pw-b", b.hostKey())}

	var calls []int
	var throughNil []bool
	var ranOnJump string
	c, err := DialWith(context.Background(), route, testTimeout, func(i int, through *ssh.Client) error {
		calls = append(calls, i)
		throughNil = append(throughNil, through == nil)
		if through != nil {
			out, err := Output(through, "uname -m", testTimeout)
			if err != nil {
				return err
			}
			ranOnJump = string(out)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if len(calls) != 2 || calls[0] != 0 || calls[1] != 1 || !throughNil[0] || throughNil[1] || ranOnJump != "x86_64\n" {
		t.Errorf("calls %v, through nil %v, ran %q", calls, throughNil, ranOnJump)
	}
	b.waitConnEnded(t)
	a.waitConnEnded(t)
	b.mu.Lock()
	before := b.logins
	b.mu.Unlock()

	stop := errors.New("not this hop")
	_, err = DialWith(context.Background(), route, testTimeout, func(i int, _ *ssh.Client) error {
		if i == 1 {
			return stop
		}
		return nil
	})
	if err != stop {
		t.Fatalf("err %v, want the error of before", err)
	}
	a.waitConnEnded(t)
	b.mu.Lock()
	logins := b.logins
	b.mu.Unlock()
	if logins != before {
		t.Errorf("the hop before refused was logged in to %d more times", logins-before)
	}
	a.mu.Lock()
	directs := len(a.directs)
	a.mu.Unlock()
	if directs != 1 {
		t.Errorf("the jump host opened %d channels, want only the first dial's", directs)
	}
}
