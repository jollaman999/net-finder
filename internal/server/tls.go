package server

import (
	"bufio"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/tlscert"
)

// tlsHandshakeRecord is the first byte of every TLS connection. A plain
// HTTP request starts with a method name, so it never begins with it.
const tlsHandshakeRecord = 0x16

// peekTimeout is how long a new connection has to send its first byte
// before it is closed.
const peekTimeout = 10 * time.Second

// hstsHeader asks browsers to use https for 30 days. It is only sent with
// a CA-issued certificate: with a self-signed one it would lock a browser
// that has not accepted the certificate out of the site.
const hstsHeader = "max-age=2592000"

// serveHTTPS serves srv over TLS on ln and answers plain HTTP on the same
// port with a redirect to https. The certificate comes from certs on every
// handshake, so replacing it needs no restart.
func serveHTTPS(ln net.Listener, srv *http.Server, port int, certs *tlscert.Store) error {
	sp := newSplitter(ln, peekTimeout)
	errLog := log.New(debugWriter{}, "", 0)
	srv.TLSConfig = &tls.Config{GetCertificate: certs.GetCertificate, MinVersion: tls.VersionTLS12}
	srv.ErrorLog = errLog
	redirect := &http.Server{
		Handler:           securityHeaders(redirectHandler(port, certs)),
		ReadHeaderTimeout: peekTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       time.Minute,
		ErrorLog:          errLog,
	}
	go redirect.Serve(sp.plain)
	return srv.ServeTLS(sp.tls, "", "")
}

// debugWriter logs what net/http reports about single connections, such
// as a browser refusing a self-signed certificate, at debug.
type debugWriter struct{}

func (debugWriter) Write(p []byte) (int, error) {
	logx.Debugf("%s", strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// hsts adds Strict-Transport-Security to answers sent over TLS with a
// CA-issued certificate.
func hsts(certs *tlscert.Store, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && certs != nil && certs.IssuedByCA() {
			w.Header().Set("Strict-Transport-Security", hstsHeader)
		}
		next.ServeHTTP(w, r)
	})
}

// redirectHandler answers a plain HTTP request with 307 to the same path
// under https on the port the server listens on. The body is never read.
// The host comes from the Host header, but only when the certificate is
// for it, so a forged header cannot send a visitor to another site.
func redirectHandler(port int, certs *tlscert.Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostWithoutPort(r.Host)
		if host == "" {
			http.Error(w, "This server only answers over HTTPS, and the request names no host to send it to.", http.StatusBadRequest)
			return
		}
		c := certs.Current()
		if c == nil || c.Leaf == nil {
			http.Error(w, "This server has no TLS certificate loaded.", http.StatusInternalServerError)
			return
		}
		if c.Leaf.VerifyHostname(host) != nil {
			http.Error(w, "This server only answers over HTTPS, and its certificate is not for the address in this request. Open the https:// address of this server instead.", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "https://"+net.JoinHostPort(host, strconv.Itoa(port))+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	})
}

// hostWithoutPort is the host of a Host header without its port and
// without the brackets around an IPv6 address.
func hostWithoutPort(h string) string {
	h = strings.TrimSpace(h)
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return strings.Trim(h, "[]")
}

// splitter accepts the connections of one port and hands each one, by its
// first byte, to the TLS listener or the plain one. The first byte is read
// in a goroutine per connection, so a client that sends nothing holds up
// only itself.
type splitter struct {
	ln         net.Listener
	peek       time.Duration
	done       chan struct{}
	closeOnce  sync.Once
	closeErr   error
	tls, plain *sideListener
}

func newSplitter(ln net.Listener, peek time.Duration) *splitter {
	s := &splitter{ln: ln, peek: peek, done: make(chan struct{})}
	s.tls = &sideListener{s: s, conns: make(chan net.Conn)}
	s.plain = &sideListener{s: s, conns: make(chan net.Conn)}
	go s.acceptLoop()
	return s
}

func (s *splitter) close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.closeErr = s.ln.Close()
	})
	return s.closeErr
}

func (s *splitter) acceptLoop() {
	var delay time.Duration
	for {
		c, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				s.close()
				return
			}
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			logx.Warnf("Accepting a web connection failed: %v (retrying in %v)", err, delay)
			select {
			case <-time.After(delay):
			case <-s.done:
				return
			}
			continue
		}
		delay = 0
		go s.classify(c)
	}
}

func (s *splitter) classify(c net.Conn) {
	if err := c.SetReadDeadline(time.Now().Add(s.peek)); err != nil {
		c.Close()
		return
	}
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		c.Close()
		return
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		c.Close()
		return
	}
	side := s.plain
	if first[0] == tlsHandshakeRecord {
		side = s.tls
	}
	select {
	case side.conns <- &peekedConn{Conn: c, r: br}:
	case <-s.done:
		c.Close()
	}
}

// peekedConn reads through the buffer that holds the byte already looked
// at, so the server sees the stream from its start.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// sideListener is one of the two listeners a splitter feeds. Closing
// either closes the port.
type sideListener struct {
	s     *splitter
	conns chan net.Conn
}

func (l *sideListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.s.done:
		return nil, &net.OpError{Op: "accept", Net: l.s.ln.Addr().Network(), Addr: l.s.ln.Addr(), Err: net.ErrClosed}
	}
}

func (l *sideListener) Close() error   { return l.s.close() }
func (l *sideListener) Addr() net.Addr { return l.s.ln.Addr() }
