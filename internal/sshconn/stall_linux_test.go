package sshconn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// stallSlack is how far past its timeout a call on a stalled connection may
// return.
const stallSlack = closeGrace + 3*time.Second

// stallProxy passes connections on to addr until stalled reports true. From
// then on it reads nothing more from the client and closes nothing, as a
// server whose process hangs while its kernel keeps the connection. The other
// direction keeps passing.
func stallProxy(t *testing.T, addr string, stalled func() bool) string {
	t.Helper()

	// The segment size of an Ethernet link instead of loopback's 64K, so
	// that the send buffer of the client starts as small as towards a real
	// server.
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		err := rc.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, 1460)
		})
		return errors.Join(err, serr)
	}}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	t.Cleanup(func() {
		close(ended)
		_ = ln.Close()
	})

	go func() {
		for {
			down, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", addr)
			if err != nil {
				_ = down.Close()
				continue
			}
			go func() {
				_, _ = io.Copy(down, up)
				_ = down.Close()
			}()
			go func() {
				defer up.Close()
				b := make([]byte, 4096)
				for {
					n, err := down.Read(b)
					if err != nil {
						return
					}
					if stalled() {
						<-ended
						return
					}
					if _, err := up.Write(b[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()

	return ln.Addr().String()
}

// ran reports whether s was asked to run a command that starts with prefix.
// The client sends the input of a command only once the server took the
// command, so a proxy that asks this stalls at the input.
func (s *fakeServer) ran(prefix string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cmd := range s.execs {
		if strings.HasPrefix(cmd, prefix) {
			return true
		}
	}
	return false
}

// asClient runs fn with every goroutine it starts, and those they start,
// marked as the client's, which tells them from those of the fake servers.
func asClient(t *testing.T, fn func()) {
	pprof.Do(context.Background(), pprof.Labels("side", t.Name()), func(context.Context) { fn() })
}

// clientGoroutines counts the goroutines asClient marked, and those of them
// that wait for room in the send buffer of a connection.
func clientGoroutines(t *testing.T) (total, sending int) {
	t.Helper()

	// The profile holds a block for each stack: "<count> @ <addresses>", the
	// labels of its goroutines when they have any, then the stack.
	var b strings.Builder
	if err := pprof.Lookup("goroutine").WriteTo(&b, 1); err != nil {
		t.Fatal(err)
	}
	label := fmt.Sprintf("\"side\":%q", t.Name())
	for block := range strings.SplitSeq(b.String(), "\n\n") {
		if !strings.Contains(block, label) {
			continue
		}
		for line := range strings.Lines(block) {
			if s, _, ok := strings.Cut(line, " @ "); ok {
				n, err := strconv.Atoi(s)
				if err != nil {
					t.Fatalf("unexpected line in the goroutine profile: %q", line)
				}
				total += n
				if strings.Contains(block, "poll.runtime_pollWait") && strings.Contains(block, "poll.(*FD).Write") {
					sending += n
				}
			}
		}
	}
	return total, sending
}

func waitClientGoroutines(t *testing.T, want int) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for {
		got, _ := clientGoroutines(t)
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("%d goroutines of the client are left, want %d", got, want)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitBlocked waits until a write of the client has waited for room in the
// send buffer for a while. The first wait can be short: the buffers of the
// kernel still grow then.
func waitBlocked(t *testing.T) {
	t.Helper()

	deadline := time.Now().Add(2 * testTimeout)
	for seen := 0; seen < 20; {
		if _, sending := clientGoroutines(t); sending > 0 {
			seen++
		} else {
			seen = 0
		}
		if time.Now().After(deadline) {
			t.Fatal("no write to the stalled server blocks")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// finish runs fn as the client and returns its error and how long it took.
// It fails the test when fn is still running limit after its start.
func finish(t *testing.T, limit time.Duration, fn func() error) (time.Duration, error) {
	t.Helper()

	start := time.Now()
	done := make(chan error, 1)
	asClient(t, func() { go func() { done <- fn() }() })
	select {
	case err := <-done:
		return time.Since(start), err
	case <-time.After(limit):
		t.Fatalf("still blocked after %s", limit)
		return 0, nil
	}
}

func dialAsClient(t *testing.T, route ...Hop) *ssh.Client {
	t.Helper()

	var c *ssh.Client
	var err error
	asClient(t, func() { c, err = dial(t, route...) })
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := clientGoroutines(t); n == 0 {
		t.Fatal("no goroutine of the client is counted")
	}
	return c
}

// wantDropped checks that the connection of c was closed and that nothing the
// client started is left, with the server still stalled.
func wantDropped(t *testing.T, c *ssh.Client) {
	t.Helper()

	waitClientGoroutines(t, 0)
	if _, err := Output(c, "uname -m", testTimeout); err == nil || timedOut(err) {
		t.Errorf("a command on the dropped connection: got %v, want it to fail at once", err)
	}
}

const uploadCmd = "umask 077; cat > "

// An upload to a server that stops reading gives up at its timeout, although
// the message that closes its session cannot be sent, and the connection is
// closed. That holds as well when the server that stops is a jump host, and
// when the data is so little that all of it, and the message, fit in the send
// buffer.
func TestUploadToAStalledServerGivesUp(t *testing.T) {
	const timeout = 500 * time.Millisecond

	check := func(t *testing.T, c *ssh.Client, size int) {
		took, err := finish(t, timeout+stallSlack, func() error {
			return Upload(c, "/tmp/x", 0o700, make([]byte, size), timeout)
		})
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("got %v, want os.ErrDeadlineExceeded", err)
		}
		t.Logf("gave up after %s", took.Round(time.Millisecond))
		wantDropped(t, c)
	}

	for name, size := range map[string]int{"direct": 8 << 20, "little data": 1 << 10} {
		t.Run(name, func(t *testing.T) {
			s := startServer(t, serverAuth{password: "pw"}) // hook:allow (a fake test password)
			hop := passwordHop(s, "target", "pw", s.hostKey())
			hop.Addr = stallProxy(t, s.addr, func() bool { return s.ran(uploadCmd) })
			check(t, dialAsClient(t, hop), size)
		})
	}

	t.Run("jump host stalls", func(t *testing.T) {
		jump := startServer(t, serverAuth{password: "pw"}) // hook:allow (a fake test password)
		s := startServer(t, serverAuth{password: "pw"})    // hook:allow (a fake test password)
		first := passwordHop(jump, "jump", "pw", jump.hostKey())
		first.Addr = stallProxy(t, jump.addr, func() bool { return s.ran(uploadCmd) })
		check(t, dialAsClient(t, first, passwordHop(s, "target", "pw", s.hostKey())), 8<<20)
	})
}

// A jump host that stops passing data on, while its own connection still
// works, blocks the connection to the target. Giving up closes the
// connections of the whole route.
func TestUploadBehindAJumpHostThatStopsPassingGivesUp(t *testing.T) {
	const timeout = time.Second

	s := startServer(t, serverAuth{password: "pw"})    // hook:allow (a fake test password)
	jump := startServer(t, serverAuth{password: "pw"}) // hook:allow (a fake test password)
	// What one session may send ahead just fits in what the jump host takes
	// without passing it on, and that of two does not.
	jump.hold = func() bool { return s.ran(uploadCmd+"'/tmp/one'") && s.ran(uploadCmd+"'/tmp/two'") }
	c := dialAsClient(t, passwordHop(jump, "jump", "pw", jump.hostKey()), passwordHop(s, "target", "pw", s.hostKey()))

	one := make(chan error, 1)
	asClient(t, func() {
		go func() { one <- Upload(c, "/tmp/one", 0o700, make([]byte, 256<<20), time.Minute) }()
	})
	for !s.ran(uploadCmd + "'/tmp/one'") {
		time.Sleep(time.Millisecond)
	}
	took, err := finish(t, timeout+stallSlack, func() error {
		return Upload(c, "/tmp/two", 0o700, make([]byte, 8<<20), timeout)
	})
	t.Logf("the second upload gave up after %s: %v", took.Round(time.Millisecond), err)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the second upload: got %v, want os.ErrDeadlineExceeded", err)
	}
	select {
	case err := <-one:
		if err == nil || timedOut(err) {
			t.Errorf("the first upload: got %v, want it ended by the connection", err)
		}
	case <-time.After(stallSlack):
		t.Fatal("the first upload is still blocked")
	}
	jump.waitConnEnded(t)
	wantDropped(t, c)
}

// A command on a server that no longer answers at all gives up as well, and
// the connection is closed since not even a session could be opened.
func TestASessionThatNeverOpensDropsTheConnection(t *testing.T) {
	const timeout = 300 * time.Millisecond

	for name, fn := range map[string]func(*ssh.Client) error{
		"Output": func(c *ssh.Client) error { _, err := Output(c, "uname -m", timeout); return err },
		"Upload": func(c *ssh.Client) error { return Upload(c, "/tmp/x", 0o700, []byte("data"), timeout) },
		"Start":  func(c *ssh.Client) error { _, err := Start(c, "hang", timeout); return err },
		"Shell":  func(c *ssh.Client) error { _, err := Shell(c, timeout); return err },
	} {
		t.Run(name, func(t *testing.T) {
			s := startServer(t, serverAuth{password: "pw"}) // hook:allow (a fake test password)
			hop := passwordHop(s, "target", "pw", s.hostKey())
			var stall atomic.Bool
			hop.Addr = stallProxy(t, s.addr, stall.Load)
			c := dialAsClient(t, hop)
			stall.Store(true)

			_, err := finish(t, timeout+stallSlack, func() error { return fn(c) })
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("got %v, want os.ErrDeadlineExceeded", err)
			}
			wantDropped(t, c)
		})
	}
}

// Closing a process, or a shell, whose server stopped reading its input does
// not wait for the server, and closes the connection.
func TestCloseOnAStalledServerReturns(t *testing.T) {
	for name, open := range map[string]func(*ssh.Client) (io.WriteCloser, error){
		"Start": func(c *ssh.Client) (io.WriteCloser, error) {
			p, err := Start(c, "hang", testTimeout)
			if err != nil {
				return nil, err
			}
			return shell{p}, nil
		},
		"Shell": func(c *ssh.Client) (io.WriteCloser, error) { return Shell(c, testTimeout) },
	} {
		t.Run(name, func(t *testing.T) {
			s := startServer(t, serverAuth{password: "pw"}) // hook:allow (a fake test password)
			hop := passwordHop(s, "target", "pw", s.hostKey())
			var stall atomic.Bool
			hop.Addr = stallProxy(t, s.addr, stall.Load)
			c := dialAsClient(t, hop)

			var w io.WriteCloser
			var err error
			asClient(t, func() { w, err = open(c) })
			if err != nil {
				t.Fatal(err)
			}
			stall.Store(true)
			wrote := make(chan error, 1)
			asClient(t, func() {
				go func() {
					_, err := w.Write(make([]byte, 8<<20))
					wrote <- err
				}()
			})
			waitBlocked(t)

			if _, err := finish(t, stallSlack, w.Close); err == nil {
				t.Error("Close returned no error although the connection was dropped")
			}
			if err := <-wrote; err == nil {
				t.Error("the write to the stalled server succeeded")
			}
			wantDropped(t, c)
		})
	}
}

// The connection and only what it runs on is left after a command that fails,
// one given up on while the server still reads, and an upload.
func TestAConnectionThatWorksIsKept(t *testing.T) {
	jump := startServer(t, serverAuth{password: "pw"}) // hook:allow (a fake test password)
	s := startServer(t, serverAuth{password: "pw"})    // hook:allow (a fake test password)
	c := dialAsClient(t, passwordHop(jump, "jump", "pw", jump.hostKey()), passwordHop(s, "target", "pw", s.hostKey()))
	if _, err := Output(c, "uname -m", testTimeout); err != nil {
		t.Fatal(err)
	}
	before, _ := clientGoroutines(t)

	for _, tc := range []struct {
		name    string
		fn      func() error
		timeout bool
		fails   bool
	}{
		{name: "a failed command", fn: func() error { _, err := Output(c, "fail", testTimeout); return err }, fails: true},
		{name: "a hanging command", fn: func() error { _, err := Output(c, "hang", 200*time.Millisecond); return err }, fails: true, timeout: true},
		{name: "a hanging upload", fn: func() error {
			return Upload(c, "/tmp/flood-stderr", 0o600, []byte("data"), 200*time.Millisecond)
		}, fails: true, timeout: true},
		{name: "an upload", fn: func() error { return Upload(c, "/tmp/x", 0o600, make([]byte, 4<<20), testTimeout) }},
		{name: "a closed process", fn: func() error {
			p, err := Start(c, "hang", testTimeout)
			if err != nil {
				return err
			}
			return p.Close()
		}},
	} {
		_, err := finish(t, 2*testTimeout, tc.fn)
		if (err != nil) != tc.fails || timedOut(err) != tc.timeout {
			t.Errorf("%s: got %v, want failed %v, timed out %v", tc.name, err, tc.fails, tc.timeout)
		}
		waitClientGoroutines(t, before)
		if out, err := Output(c, "uname -m", testTimeout); err != nil || string(out) != "x86_64\n" {
			t.Fatalf("after %s: got %q, %v, want x86_64", tc.name, out, err)
		}
	}
}
