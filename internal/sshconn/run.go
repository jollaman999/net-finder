package sshconn

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Shell size asked for on the pty. A wide line keeps network devices from
// wrapping table rows, and the height matters little once paging is off.
const (
	shellTerm = "vt100"
	shellCols = 512
	shellRows = 50
)

// maxStderr is how much of the standard error of a failed command is put in
// the error.
const maxStderr = 512

// maxOutput bounds the standard output Output holds. The largest outputs
// asked for are the kernel's ARP and IPv6 neighbor tables, some 80 to 100
// bytes an entry, so 16 MiB holds over 160,000 entries; Linux keeps at most
// 1024 unless gc_thresh3 is raised. A command that writes more is cut off.
const maxOutput = 16 << 20

// keptStderr is how much of a command's standard error is held for the
// error message; the rest is read and dropped.
const keptStderr = 64 << 10

// closeGrace is how long closing a session may take before the connection is
// closed instead.
const closeGrace = 2 * time.Second

// Quote returns s quoted for a POSIX shell, so that it is passed as one word
// whatever it holds.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Output runs cmd on one exec channel and returns what it wrote to standard
// output. A command that exits non-zero returns its output together with an
// error that wraps *ssh.ExitError and carries the start of its standard
// error. timeout bounds the whole run; zero leaves it unbounded. A command
// that writes more than maxOutput is closed and returns only an error.
//
// A command given up on leaves c open when the server still answers, and
// closes it when the server does not. The same holds for Upload, Start and
// Shell.
func Output(c *ssh.Client, cmd string, timeout time.Duration) ([]byte, error) {
	stdout := &capped{max: maxOutput}
	stderr := &capped{max: keptStderr}

	err := bounded(c, "the command", timeout, func(s *ssh.Session) error {
		defer s.Close()

		stdout.full = func() { _ = s.Close() }
		s.Stdout = stdout
		s.Stderr = stderr

		return s.Run(cmd)
	})
	if timedOut(err) {
		return nil, err
	}
	if stdout.over {
		return nil, fmt.Errorf("ssh: the command wrote more than %d MiB", maxOutput>>20)
	}
	if err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			if msg := firstLines(stderr.Bytes()); msg != "" {
				err = fmt.Errorf("%w: %s", err, msg)
			}
		}

		return stdout.Bytes(), err
	}

	return stdout.Bytes(), nil
}

// Upload writes data to path on the remote end with mode, over an exec
// channel and the standard input of cat, so the remote end needs neither scp
// nor sftp. The file is created under umask 077, so it is never readable by
// others even before the chmod.
func Upload(c *ssh.Client, path string, mode os.FileMode, data []byte, timeout time.Duration) error {
	q := Quote(path)
	cmd := fmt.Sprintf("umask 077; cat > %s && chmod %o %s", q, mode.Perm(), q)

	stderr := &capped{max: keptStderr}

	err := bounded(c, "the upload", timeout, func(s *ssh.Session) error {
		defer s.Close()

		s.Stdin = bytes.NewReader(data)
		s.Stderr = stderr

		return s.Run(cmd)
	})
	if timedOut(err) {
		return err
	}
	if err != nil {
		if msg := firstLines(stderr.Bytes()); msg != "" {
			return fmt.Errorf("ssh: upload to %s: %w: %s", path, err, msg)
		}

		return fmt.Errorf("ssh: upload to %s: %w", path, err)
	}

	return nil
}

// Proc is a remote process that runs for as long as it is needed.
//
// Stdout and Stderr must both be read: one that is left alone fills up and
// stops the remote process once it writes more.
type Proc struct {
	Stdin  io.WriteCloser
	Stdout io.Reader
	Stderr io.Reader

	client  *ssh.Client
	session *ssh.Session
	stdin   *input
	once    sync.Once
}

// input is the standard input of a remote process. ssh does not allow for it
// to be ended while a write to it is in progress, so the two take turns.
type input struct {
	mu sync.Mutex
	w  io.WriteCloser
}

func (i *input) Write(b []byte) (int, error) {
	i.mu.Lock()
	defer i.mu.Unlock()

	return i.w.Write(b)
}

func (i *input) Close() error {
	i.mu.Lock()
	defer i.mu.Unlock()

	return i.w.Close()
}

// tryClose is Close, left out while a write is in progress.
func (i *input) tryClose() {
	if i.mu.TryLock() {
		defer i.mu.Unlock()
		_ = i.w.Close()
	}
}

// Wait waits for the remote process to exit and returns how it did, as
// ssh.Session.Wait does.
func (p *Proc) Wait() error {
	return p.session.Wait()
}

// Close ends the standard input of the remote process and closes the
// session, so that the process reads end of file and loses its channel. When
// the server takes no more data, the connection is closed instead.
func (p *Proc) Close() error {
	var err error
	p.once.Do(func() {
		err = closeOrDrop(p.client, func() error {
			// Closing the session ends the input as well.
			p.stdin.tryClose()
			return p.session.Close()
		})
		if errors.Is(err, io.EOF) {
			err = nil
		}
	})

	return err
}

// Start starts cmd on an exec channel and leaves it running. timeout bounds
// the starting only; zero leaves it unbounded.
func Start(c *ssh.Client, cmd string, timeout time.Duration) (*Proc, error) {
	return open(c, "starting the command", timeout, func(s *ssh.Session) error {
		return s.Start(cmd)
	})
}

// open opens a session with its pipes and runs start on it.
func open(c *ssh.Client, what string, timeout time.Duration, start func(*ssh.Session) error) (*Proc, error) {
	var p *Proc

	err := bounded(c, what, timeout, func(s *ssh.Session) error {
		var err error
		p, err = pipes(c, s)
		if err == nil {
			err = start(s)
		}
		if err != nil {
			_ = s.Close()
		}

		return err
	})
	if err != nil {
		return nil, err
	}

	return p, nil
}

func pipes(c *ssh.Client, s *ssh.Session) (*Proc, error) {
	stdin, err := s.StdinPipe()
	if err != nil {
		return nil, err
	}

	stdout, err := s.StdoutPipe()
	if err != nil {
		return nil, err
	}

	stderr, err := s.StderrPipe()
	if err != nil {
		return nil, err
	}

	in := &input{w: stdin}

	return &Proc{Stdin: in, Stdout: stdout, Stderr: stderr, client: c, session: s, stdin: in}, nil
}

// shell is the interactive shell Shell hands back. A pty merges standard
// error into standard output on the remote end, so only the latter is read.
type shell struct {
	*Proc
}

func (s shell) Read(b []byte) (int, error)  { return s.Stdout.Read(b) }
func (s shell) Write(b []byte) (int, error) { return s.Stdin.Write(b) }

// Shell opens an interactive shell on a pty, as network devices expect of a
// login. timeout bounds the opening only; zero leaves it unbounded.
func Shell(c *ssh.Client, timeout time.Duration) (io.ReadWriteCloser, error) {
	p, err := open(c, "opening the shell", timeout, func(s *ssh.Session) error {
		modes := ssh.TerminalModes{
			ssh.TTY_OP_ISPEED: 38400,
			ssh.TTY_OP_OSPEED: 38400,
		}
		if err := s.RequestPty(shellTerm, shellRows, shellCols, modes); err != nil {
			return err
		}

		return s.Shell()
	})
	if err != nil {
		return nil, err
	}

	go io.Copy(io.Discard, p.Stderr)

	return shell{p}, nil
}

// bounded opens a session and runs fn on it, giving up after timeout. On
// giving up the session is closed, which ends whatever fn waits on. When the
// server no longer answers, the connection is closed, so that nothing stays
// blocked on it. fn closes the session itself when it is done with it.
func bounded(c *ssh.Client, what string, timeout time.Duration, fn func(*ssh.Session) error) error {
	if timeout <= 0 {
		s, err := c.NewSession()
		if err != nil {
			return err
		}

		return fn(s)
	}

	var (
		mu      sync.Mutex
		session *ssh.Session
		expired bool
	)

	done := make(chan error, 1)

	go func() {
		s, err := c.NewSession()
		if err != nil {
			done <- err
			return
		}

		mu.Lock()
		if expired {
			mu.Unlock()
			_ = s.Close()
			return
		}
		session = s
		mu.Unlock()

		done <- fn(s)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err := <-done:
		return err
	case <-timer.C:
		mu.Lock()
		expired = true
		s := session
		mu.Unlock()

		if s != nil {
			_ = closeOrDrop(c, func() error {
				_ = s.Close()
				// The message that closes the session may have gone no
				// further than the send buffer. Any server has to answer
				// this request, even one that does not know it.
				_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
				return err
			})
		} else {
			// The server did not answer the opening of a session, which it
			// has to even when it refuses one.
			_ = c.Close()
		}

		return &timeoutError{what: what, timeout: timeout}
	}
}

// errDropped is a session that could not be closed.
var errDropped = errors.New("ssh: the server takes no more data; the connection was closed")

// closeOrDrop runs closing, which closes a session of c. That sends a message
// over the connection, behind whatever else is being sent, and it can block
// for as long as the server reads nothing. After closeGrace the connection is
// closed, which sends nothing and ends every read and write on it. Behind
// jump hosts it closes those connections too, as Dial says.
func closeOrDrop(c *ssh.Client, closing func() error) error {
	done := make(chan error, 1)
	go func() { done <- closing() }()

	timer := time.NewTimer(closeGrace)
	defer timer.Stop()

	select {
	case err := <-done:
		return err
	case <-timer.C:
		_ = c.Close()
		return errDropped
	}
}

// timeoutError is bounded giving up. What fn writes to may still be written
// to after it is returned, so the caller reads none of it.
type timeoutError struct {
	what    string
	timeout time.Duration
}

func (e *timeoutError) Error() string {
	return fmt.Sprintf("ssh: %s did not finish within %s", e.what, e.timeout)
}

func (e *timeoutError) Unwrap() error { return os.ErrDeadlineExceeded }

func timedOut(err error) bool {
	var t *timeoutError
	return errors.As(err, &t)
}

// capped is a buffer that holds the first max bytes written to it. Without
// full it drops what comes after; with full it calls full once and fails
// the write that would pass max. It has no ReadFrom, so that io.Copy goes
// through Write.
type capped struct {
	buf  bytes.Buffer
	max  int
	full func()
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.max - c.buf.Len()
	if len(p) <= room {
		return c.buf.Write(p)
	}
	if c.full == nil {
		c.buf.Write(p[:max(room, 0)])
		return len(p), nil
	}
	if !c.over {
		c.over = true
		c.full()
	}
	return 0, errTooMuch
}

func (c *capped) Bytes() []byte { return c.buf.Bytes() }

var errTooMuch = errors.New("ssh: output over its bound")

// firstLines is the start of a command's standard error, on one line.
func firstLines(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > maxStderr {
		s = s[:maxStderr]
	}

	return strings.Join(strings.Fields(s), " ")
}
