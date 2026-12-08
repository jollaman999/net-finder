// Package sshconn opens SSH connections to the targets net-finder collects
// from, through any number of jump hosts, and runs commands and shells over
// them.
//
// A host key is never trusted on first use. Every hop of a route, the jump
// hosts included, must carry the key it was approved on, and a hop that
// presents no approved key or a different one is refused with a HostKeyError
// that carries the key it presented, so that it can be shown and approved.
// The host key check runs inside the handshake before any authentication, so
// a server that fails it is never offered the password or the private key.
//
// Nothing in this package puts a password, a private key or its passphrase in
// an error.
package sshconn

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// Hop is one SSH server of a route.
type Hop struct {
	// Name is what the hop is called on the screen. It is only used in
	// errors.
	Name string
	// Addr is "host:port".
	Addr     string
	User     string
	Password string
	// PrivateKey is a PEM private key, and Passphrase what opens it when it
	// is encrypted.
	PrivateKey []byte
	Passphrase string
	// HostKey is the approved host key as "<algorithm> <base64>". An empty
	// one is a hop that has not been approved, and nothing connects to it.
	HostKey string
}

// HostKeyError is a hop that presented a host key other than the one it is
// approved on, or presented one while none is approved.
type HostKeyError struct {
	// Hop is the index of the hop in the route, from 0.
	Hop  int
	Name string
	Addr string
	// Presented is the key the server presented, as "<algorithm> <base64>".
	Presented string
	// Fingerprint is the SHA256 fingerprint of Presented, as ssh(1) prints
	// it.
	Fingerprint string
	// Mismatch is whether the hop had an approved key and the server
	// presented a different one.
	Mismatch bool
}

func (e *HostKeyError) Error() string {
	if e.Mismatch {
		return fmt.Sprintf("ssh: %s (%s) presented the host key %s, which is not the approved one",
			e.Name, e.Addr, e.Fingerprint)
	}

	return fmt.Sprintf("ssh: %s (%s) presented the host key %s, and no host key is approved for it",
		e.Name, e.Addr, e.Fingerprint)
}

// AuthError is a hop that did not accept the login, or whose private key
// could not be opened.
type AuthError struct {
	// Hop is the index of the hop in the route, from 0.
	Hop  int
	Name string
	Addr string
	// Reason says what failed, in words that never carry a secret.
	Reason string
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("ssh: login to %s (%s) failed: %s", e.Name, e.Addr, e.Reason)
}

// HopError is any other failure to reach a hop: the connection was refused or
// timed out, the hop before it could not open a connection to it, or the
// handshake broke off.
type HopError struct {
	// Hop is the index of the hop in the route, from 0.
	Hop  int
	Name string
	Addr string
	Err  error
}

func (e *HopError) Error() string {
	return fmt.Sprintf("ssh: cannot reach %s (%s): %v", e.Name, e.Addr, e.Err)
}

func (e *HopError) Unwrap() error { return e.Err }

const (
	reasonRejected      = "the server did not accept the credentials"
	reasonNeedsPass     = "the private key is protected by a passphrase and none is set"
	reasonWrongPass     = "the passphrase does not open the private key"
	reasonUnreadableKey = "the private key cannot be read"
)

// errNoMethodLeft is returned from the authentication callback once every
// method this side has was tried and refused. It is what tells a refused
// login apart from any other failure of the handshake.
var errNoMethodLeft = errors.New("no authentication method left")

// Fingerprint returns the SHA256 fingerprint of a key given as
// "<algorithm> <base64>".
func Fingerprint(authorizedKey string) (string, error) {
	key, err := parseKey(authorizedKey)
	if err != nil {
		return "", err
	}

	return ssh.FingerprintSHA256(key), nil
}

func parseKey(authorizedKey string) (ssh.PublicKey, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(authorizedKey)))
	if err != nil {
		return nil, fmt.Errorf("ssh: not a public key: %w", err)
	}

	return key, nil
}

func marshalKey(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// Dial connects to the last hop of route through every hop before it, in
// order: the first is dialled from here and each one after it over a
// direct-tcpip channel of the one before, which is what ssh -J does.
//
// timeout bounds each hop on its own, the TCP connection and the handshake
// together; zero leaves only ctx. Cancelling ctx stops a Dial in progress. It
// does not touch a client already handed back.
//
// Closing the client handed back closes every connection it was made
// through, and a hop that drops ends every hop after it.
func Dial(ctx context.Context, route []Hop, timeout time.Duration) (*ssh.Client, error) {
	return DialWith(ctx, route, timeout, nil)
}

// DialWith is Dial with before called ahead of each hop: with the index of
// the hop and the client of the hop before it, nil for the first. It is
// where the caller looks at a hop through what will reach it, before
// anything is sent to the hop. An error from before stops the dial: what was
// opened is closed and the error is returned as it is. before may be nil.
func DialWith(ctx context.Context, route []Hop, timeout time.Duration, before func(i int, through *ssh.Client) error) (*ssh.Client, error) {
	if len(route) == 0 {
		return nil, errors.New("ssh: the route has no hop")
	}

	var client *ssh.Client

	for i, hop := range route {
		if before != nil {
			if err := before(i, client); err != nil {
				if client != nil {
					_ = client.Close()
				}

				return nil, err
			}
		}

		next, err := dialHop(ctx, client, i, hop, timeout)
		if err != nil {
			if client != nil {
				_ = client.Close()
			}

			return nil, err
		}

		client = next
	}

	return client, nil
}

// dialHop connects to one hop, from here when through is nil and over a
// channel of through when it is not. A failure closes what was opened for
// this hop and leaves through to the caller.
func dialHop(ctx context.Context, through *ssh.Client, i int, hop Hop, timeout time.Duration) (*ssh.Client, error) {
	config, authErr := clientConfig(i, hop)
	if authErr != nil {
		return nil, authErr
	}

	hopErr := func(err error) error {
		return &HopError{Hop: i, Name: hop.Name, Addr: hop.Addr, Err: err}
	}

	hctx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		hctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	var (
		conn    net.Conn
		chained *chainedConn
		abort   func()
	)

	if through == nil {
		var dialer net.Dialer
		c, err := dialer.DialContext(hctx, "tcp", hop.Addr)
		if err != nil {
			return nil, hopErr(err)
		}
		conn = c
		abort = func() { _ = c.Close() }
	} else {
		channel, err := through.DialContext(hctx, "tcp", hop.Addr)
		if err != nil {
			return nil, hopErr(err)
		}
		chained = &chainedConn{Conn: channel, through: through}
		conn = chained
		// A channel takes no deadline, so a handshake that runs too long is
		// cut by closing what it runs on. Closing the connection underneath
		// first ends every read at once, even when the hop before stopped
		// answering. The caller closes through on any failure anyway.
		abort = func() {
			_ = through.Close()
			_ = channel.Close()
		}
	}

	stop := context.AfterFunc(hctx, abort)

	c, chans, reqs, err := ssh.NewClientConn(conn, hop.Addr, config)

	// stop reports false once abort ran, which is a handshake that was cut
	// short whether it noticed or not.
	cut := !stop()
	if cut {
		if err == nil {
			_ = c.Close()
		}
		cause := context.Cause(hctx)
		if cause == nil {
			cause = context.DeadlineExceeded
		}

		return nil, hopErr(fmt.Errorf("the handshake did not finish: %w", cause))
	}

	if err != nil {
		var keyErr *HostKeyError
		if errors.As(err, &keyErr) {
			return nil, keyErr
		}
		if errors.Is(err, errNoMethodLeft) {
			return nil, &AuthError{Hop: i, Name: hop.Name, Addr: hop.Addr, Reason: reasonRejected}
		}

		return nil, hopErr(err)
	}

	if chained != nil {
		chained.owned.Store(true)
	}

	return ssh.NewClient(c, chans, reqs), nil
}

// clientConfig is the configuration a hop is dialled with. A private key that
// cannot be opened is an AuthError before anything is dialled.
func clientConfig(i int, hop Hop) (*ssh.ClientConfig, *AuthError) {
	var (
		methods []ssh.AuthMethod
		names   []string
	)

	if len(hop.PrivateKey) > 0 {
		signer, reason := signerOf(hop.PrivateKey, hop.Passphrase)
		if reason != "" {
			return nil, &AuthError{Hop: i, Name: hop.Name, Addr: hop.Addr, Reason: reason}
		}
		methods = append(methods, ssh.PublicKeys(signer))
		names = append(names, "publickey")
	}

	if hop.Password != "" {
		methods = append(methods,
			ssh.Password(hop.Password),
			ssh.KeyboardInteractive(answerWithPassword(hop.User, hop.Password)))
		names = append(names, "password", "keyboard-interactive")
	}

	return &ssh.ClientConfig{
		User:            hop.User,
		Auth:            methods,
		AuthCallback:    stopWhenNoneLeft(names),
		HostKeyCallback: checkHostKey(i, hop),
	}, nil
}

// stopWhenNoneLeft ends the authentication with errNoMethodLeft once every
// method in names was tried or is not one the server takes. Until then it
// leaves the choice of the next method to the library.
func stopWhenNoneLeft(names []string) ssh.ClientAuthCallback {
	return func(ctx *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
		for _, name := range names {
			if !slices.Contains(ctx.TriedMethods, name) && slices.Contains(ctx.AllowedMethods, name) {
				return nil, nil
			}
		}

		return nil, errNoMethodLeft
	}
}

// maxPromptRounds is how many rounds of keyboard-interactive questions are
// answered before giving up on a server that keeps asking.
const maxPromptRounds = 3

// answerWithPassword answers keyboard-interactive questions the way a person
// would at a login prompt: the password to every hidden question and the user
// name to every shown one. Network devices often take only this method.
func answerWithPassword(user, password string) ssh.KeyboardInteractiveChallenge {
	rounds := 0

	return func(_, _ string, questions []string, echos []bool) ([]string, error) {
		if len(questions) == 0 {
			return nil, nil
		}

		rounds++
		if rounds > maxPromptRounds {
			return nil, errors.New("the server kept asking for more answers")
		}

		answers := make([]string, len(questions))
		for i := range questions {
			if i < len(echos) && echos[i] {
				answers[i] = user
			} else {
				answers[i] = password
			}
		}

		return answers, nil
	}
}

// signerOf opens a PEM private key. A failure is given as a reason that
// carries none of the key or the passphrase.
func signerOf(pemKey []byte, passphrase string) (ssh.Signer, string) {
	signer, err := ssh.ParsePrivateKey(pemKey)
	if err == nil {
		return signer, ""
	}

	var locked *ssh.PassphraseMissingError
	if !errors.As(err, &locked) {
		return nil, reasonUnreadableKey
	}

	if passphrase == "" {
		return nil, reasonNeedsPass
	}

	signer, err = ssh.ParsePrivateKeyWithPassphrase(pemKey, []byte(passphrase))
	if err == nil {
		return signer, ""
	}

	if errors.Is(err, x509.IncorrectPasswordError) {
		return nil, reasonWrongPass
	}

	return nil, reasonUnreadableKey
}

// checkHostKey accepts the key a hop is approved on and nothing else. An
// approved key that cannot be read counts as a different key.
func checkHostKey(i int, hop Hop) ssh.HostKeyCallback {
	approved := strings.TrimSpace(hop.HostKey)
	if approved != "" {
		if key, err := parseKey(approved); err == nil {
			approved = marshalKey(key)
		}
	}

	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		presented := marshalKey(key)
		if approved != "" && presented == approved {
			return nil
		}

		return &HostKeyError{
			Hop:         i,
			Name:        hop.Name,
			Addr:        hop.Addr,
			Presented:   presented,
			Fingerprint: ssh.FingerprintSHA256(key),
			Mismatch:    approved != "",
		}
	}
}

// chainedConn is the channel a hop after the first runs over. Once that hop
// stands, closing it closes the client of the hop before as well, which is
// what makes closing the client at the end of a route close all of it.
//
// Until then the client underneath is left alone: a hop that fails is closed
// by the library through this same Close, and Dial closes what came before.
type chainedConn struct {
	net.Conn
	through *ssh.Client
	owned   atomic.Bool
	once    sync.Once
}

// The connection underneath is closed before the channel. Closing the channel
// writes a message to that connection, and the write would wait behind a hop
// before that stopped reading.
func (c *chainedConn) Close() error {
	if c.owned.Load() {
		c.once.Do(func() {
			_ = c.through.Close()
		})
	}

	return c.Conn.Close()
}
