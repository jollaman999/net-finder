package sshconn

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeServer is an SSH server on 127.0.0.1 that takes the logins it is set up
// for, runs a few fixed commands, opens direct-tcpip channels and records
// what it was asked.
type fakeServer struct {
	t      *testing.T
	ln     net.Listener
	addr   string
	signer ssh.Signer
	// hold, when set, makes a jump host stop passing on what a direct-tcpip
	// channel brings from the client once it reports true, until ended.
	hold  func() bool
	ended chan struct{}

	mu        sync.Mutex
	logins    int
	execs     []string
	received  map[string][]byte
	ptys      []ptyRequest
	directs   []string
	connEnded chan struct{}
	stdinEOF  chan struct{}
}

type serverAuth struct {
	password   string
	kbPassword string
	userKey    ssh.PublicKey
}

type ptyRequest struct {
	Term   string
	Cols   uint32
	Rows   uint32
	Width  uint32
	Height uint32
	Modes  string
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	return signer
}

// newUserKey makes a client key and its PEM, encrypted when passphrase is
// not empty.
func newUserKey(t *testing.T, passphrase string) (ssh.PublicKey, []byte) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}

	return sshPub, pem.EncodeToMemory(block)
}

func startServer(t *testing.T, auth serverAuth) *fakeServer {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	s := &fakeServer{
		t:         t,
		ln:        ln,
		addr:      ln.Addr().String(),
		signer:    newSigner(t),
		ended:     make(chan struct{}),
		received:  map[string][]byte{},
		connEnded: make(chan struct{}, 16),
		stdinEOF:  make(chan struct{}, 16),
	}

	config := &ssh.ServerConfig{}
	if auth.password != "" {
		config.PasswordCallback = func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			s.countLogin()
			if string(pw) == auth.password {
				return nil, nil
			}
			return nil, errors.New("wrong password")
		}
	}
	if auth.kbPassword != "" {
		config.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata,
			challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			s.countLogin()
			answers, err := challenge("", "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(answers) == 1 && answers[0] == auth.kbPassword {
				return nil, nil
			}
			return nil, errors.New("wrong answer")
		}
	}
	if auth.userKey != nil {
		want := auth.userKey.Marshal()
		config.PublicKeyCallback = func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.countLogin()
			if string(key.Marshal()) == string(want) {
				return nil, nil
			}
			return nil, errors.New("unknown key")
		}
	}
	config.AddHostKey(s.signer)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn, config)
		}
	}()

	t.Cleanup(func() {
		close(s.ended)
		_ = ln.Close()
	})

	return s
}

func (s *fakeServer) countLogin() {
	s.mu.Lock()
	s.logins++
	s.mu.Unlock()
}

func (s *fakeServer) loginCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

func (s *fakeServer) hostKey() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.signer.PublicKey())))
}

func (s *fakeServer) serve(conn net.Conn, config *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		_ = conn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)

	go func() {
		_ = sc.Wait()
		s.connEnded <- struct{}{}
	}()

	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			go s.session(nc)
		case "direct-tcpip":
			go s.direct(nc)
		default:
			_ = nc.Reject(ssh.UnknownChannelType, "no")
		}
	}
}

func (s *fakeServer) direct(nc ssh.NewChannel) {
	var payload struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}
	if err := ssh.Unmarshal(nc.ExtraData(), &payload); err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, "bad payload")
		return
	}
	addr := net.JoinHostPort(payload.Host, strconv.Itoa(int(payload.Port)))

	s.mu.Lock()
	s.directs = append(s.directs, addr)
	s.mu.Unlock()

	target, err := net.Dial("tcp", addr)
	if err != nil {
		_ = nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		_ = target.Close()
		return
	}
	go ssh.DiscardRequests(reqs)

	go func() {
		_, _ = io.Copy(ch, target)
		_ = ch.Close()
	}()
	_, _ = io.Copy(target, heldReader{ch, s})
	_ = target.Close()
}

type heldReader struct {
	io.Reader
	s *fakeServer
}

func (r heldReader) Read(b []byte) (int, error) {
	if r.s.hold != nil && r.s.hold() {
		<-r.s.ended
		return 0, io.EOF
	}
	return r.Reader.Read(b)
}

func exitWith(ch ssh.Channel, status uint32) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
	_ = ch.Close()
}

func (s *fakeServer) session(nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}

	for req := range reqs {
		switch req.Type {
		case "pty-req":
			var p ptyRequest
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				_ = req.Reply(false, nil)
				continue
			}
			s.mu.Lock()
			s.ptys = append(s.ptys, p)
			s.mu.Unlock()
			_ = req.Reply(true, nil)
		case "shell":
			_ = req.Reply(true, nil)
			go s.echo(ch)
		case "exec":
			var p struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				_ = req.Reply(false, nil)
				continue
			}
			s.mu.Lock()
			s.execs = append(s.execs, p.Command)
			s.mu.Unlock()
			_ = req.Reply(true, nil)
			go s.exec(ch, p.Command)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// echo sends back what it reads until its input ends, and then tells the
// test so.
func (s *fakeServer) echo(ch ssh.Channel) {
	_, _ = io.Copy(ch, ch)
	s.stdinEOF <- struct{}{}
	exitWith(ch, 0)
}

func (s *fakeServer) exec(ch ssh.Channel, cmd string) {
	switch {
	case cmd == "uname -m":
		_, _ = io.WriteString(ch, "x86_64\n")
		exitWith(ch, 0)
	case cmd == "fail":
		_, _ = io.WriteString(ch, "partial\n")
		_, _ = io.WriteString(ch.Stderr(), "boom\nsecond line\n")
		exitWith(ch, 3)
	case cmd == "echo-stdin":
		s.echo(ch)
	case cmd == "hang":
		_, _ = io.Copy(io.Discard, ch)
	case cmd == "flood":
		flood(ch)
	case cmd == "flood-stderr":
		flood(ch.Stderr())
	case strings.HasPrefix(cmd, "big "):
		n, _ := strconv.Atoi(strings.TrimPrefix(cmd, "big "))
		_, _ = ch.Write(bigOutput(n))
		exitWith(ch, 0)
	case strings.HasPrefix(cmd, "umask 077; cat > ") && strings.Contains(cmd, "flood-stderr"):
		_, _ = io.Copy(io.Discard, ch)
		flood(ch.Stderr())
	case strings.HasPrefix(cmd, "umask 077; cat > "):
		data, _ := io.ReadAll(ch)
		s.mu.Lock()
		s.received[cmd] = data
		s.mu.Unlock()
		exitWith(ch, 0)
	default:
		_, _ = io.WriteString(ch.Stderr(), "unknown command\n")
		exitWith(ch, 127)
	}
}

// flood writes to w until a write fails.
func flood(w io.Writer) {
	chunk := []byte(strings.Repeat("192.0.2.1 0x1 0x2 02:00:00:00:00:01 * eth0\n", 1024))
	for {
		if _, err := w.Write(chunk); err != nil {
			return
		}
	}
}

// bigOutput is n bytes of lines for a command with a large output.
func bigOutput(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'a' + byte(i%26)
		if i%80 == 79 {
			b[i] = '\n'
		}
	}
	return b
}

func (s *fakeServer) waitConnEnded(t *testing.T) {
	t.Helper()

	select {
	case <-s.connEnded:
	case <-time.After(5 * time.Second):
		t.Fatalf("the connection to %s did not end", s.addr)
	}
}
