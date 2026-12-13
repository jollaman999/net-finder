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

	session *ssh.Session
	once    sync.Once
}

// Wait waits for the remote process to exit and returns how it did, as
// ssh.Session.Wait does.
func (p *Proc) Wait() error {
	return p.session.Wait()
}

// Close ends the standard input of the remote process and closes the
// session, so that the process reads end of file and loses its channel.
func (p *Proc) Close() error {
	var err error
	p.once.Do(func() {
		_ = p.Stdin.Close()
		err = p.session.Close()
		if errors.Is(err, io.EOF) {
			err = nil
		}
	})

	return err
}

// Start starts cmd on an exec channel and leaves it running.
func Start(c *ssh.Client, cmd string) (*Proc, error) {
	s, err := c.NewSession()
	if err != nil {
		return nil, err
	}

	p, err := pipes(s)
	if err != nil {
		_ = s.Close()
		return nil, err
	}

	if err := s.Start(cmd); err != nil {
		_ = s.Close()
		return nil, err
	}

	return p, nil
}

func pipes(s *ssh.Session) (*Proc, error) {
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

	return &Proc{Stdin: stdin, Stdout: stdout, Stderr: stderr, session: s}, nil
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
	var p *Proc

	err := bounded(c, "opening the shell", timeout, func(s *ssh.Session) error {
		var err error
		p, err = pipes(s)
		if err == nil {
			modes := ssh.TerminalModes{
				ssh.TTY_OP_ISPEED: 38400,
				ssh.TTY_OP_OSPEED: 38400,
			}
			err = s.RequestPty(shellTerm, shellRows, shellCols, modes)
		}
		if err == nil {
			err = s.Shell()
		}
		if err != nil {
			_ = s.Close()
		}

		return err
	})
	if err != nil {
		return nil, err
	}

	go io.Copy(io.Discard, p.Stderr)

	return shell{p}, nil
}

// bounded opens a session and runs fn on it, giving up after timeout. On
// giving up the session is closed, which ends whatever fn waits on. fn closes
// the session itself when it is done with it.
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
		if session != nil {
			_ = session.Close()
		}
		mu.Unlock()

		return &timeoutError{what: what, timeout: timeout}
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
