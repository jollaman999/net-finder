package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"net-finder/internal/tlscert"
)

func TestWebServerTimeouts(t *testing.T) {
	srv := newHTTPServer(":9090", http.NotFoundHandler())
	if srv.ReadTimeout != 30*time.Second {
		t.Errorf("ReadTimeout %v, want 30s", srv.ReadTimeout)
	}
	// A WriteTimeout would cut a long log download.
	if srv.WriteTimeout != 0 {
		t.Errorf("WriteTimeout %v, want none", srv.WriteTimeout)
	}
}

// serveWithReadTimeout serves h on the split HTTPS port the way
// StartWebServer does, with readTimeout set to d, and returns the port.
func serveWithReadTimeout(t *testing.T, d time.Duration, h http.Handler) int {
	t.Helper()
	certDir := t.TempDir()
	certs := tlscert.New(testDB(t, certDir), certDir)
	if _, err := certs.LoadOrCreate(time.Now()); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	old := readTimeout
	readTimeout = d
	srv := newHTTPServer(ln.Addr().String(), h)
	done := make(chan struct{})
	go func() {
		serveHTTPS(ln, srv, port, certs)
		close(done)
	}()
	t.Cleanup(func() {
		srv.Close()
		<-done
		readTimeout = old
	})
	return port
}

const (
	slowTimeout = 200 * time.Millisecond
	slowLimit   = 1500 * time.Millisecond // how long a probe waits for the server
)

// slowHandler reads /echo's body and answers /slow with six parts spread
// over about a second, longer than slowTimeout.
func slowHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			http.Error(w, "slow body", http.StatusRequestTimeout)
			return
		}
		io.WriteString(w, "ok")
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		for i := range 6 {
			fmt.Fprint(w, i)
			rc.Flush()
			time.Sleep(slowTimeout)
		}
	})
	return mux
}

// trickleBody writes a byte every 50ms to w until stop is closed or a
// write fails.
func trickleBody(w io.Writer, stop chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-time.After(50 * time.Millisecond):
		}
		if _, err := w.Write([]byte("x")); err != nil {
			return
		}
	}
}

// heldOpen sends a request on c whose body promises 100 bytes and then
// trickles in, and reports whether the server still had the connection
// open after slowLimit.
func heldOpen(t *testing.T, c net.Conn) bool {
	t.Helper()
	defer c.Close()
	fmt.Fprintf(c, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n")
	stop := make(chan struct{})
	defer close(stop)
	go trickleBody(c, stop)
	c.SetReadDeadline(time.Now().Add(slowLimit))
	_, err := io.Copy(io.Discard, c)
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// heldOpenH2 sends a trickling body over HTTP/2 and reports whether the
// server had still not answered after slowLimit.
func heldOpenH2(t *testing.T, port int) bool {
	t.Helper()
	pr, pw := io.Pipe()
	stop := make(chan struct{})
	defer close(stop)
	defer pw.Close()
	go trickleBody(pw, stop)
	req, _ := http.NewRequest("POST", fmt.Sprintf("https://127.0.0.1:%d/echo", port), pr)
	req.ContentLength = 100
	c := &http.Client{Timeout: slowLimit, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
	}}
	defer c.CloseIdleConnections()
	resp, err := c.Do(req)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return true
		}
		t.Fatalf("HTTP/2 slow body: %v", err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 {
		t.Fatalf("HTTP/2 slow body went over %s", resp.Proto)
	}
	return false
}

// slowBodyProbes runs the slow body probes one after the other. Each
// connection is opened just before its request, as a browser does: the
// read timeout counts from when the server starts reading the request.
func slowBodyProbes(t *testing.T, port int) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	plain, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	out["plain HTTP (redirect side)"] = heldOpen(t, plain)
	tc, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	out["HTTPS HTTP/1.1"] = heldOpen(t, tc)
	out["HTTPS HTTP/2"] = heldOpenH2(t, port)
	return out
}

func TestReadTimeoutDropsSlowBody(t *testing.T) {
	port := serveWithReadTimeout(t, slowTimeout, slowHandler())
	for name, held := range slowBodyProbes(t, port) {
		if held {
			t.Errorf("%s: a body sent a byte at a time held the connection past %v", name, slowLimit)
		}
	}
}

// TestNoReadTimeoutHoldsSlowBody shows the probes above do catch a server
// without a read timeout, so their passing means something.
func TestNoReadTimeoutHoldsSlowBody(t *testing.T) {
	port := serveWithReadTimeout(t, 0, slowHandler())
	for name, held := range slowBodyProbes(t, port) {
		if !held {
			t.Errorf("%s: closed without a read timeout; the probe does not detect a held connection", name)
		}
	}
}

func TestReadTimeoutKeepsSlowAnswer(t *testing.T) {
	port := serveWithReadTimeout(t, slowTimeout, slowHandler())
	for _, h2 := range []bool{false, true} {
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: h2}
		if !h2 {
			tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
		c := &http.Client{Transport: tr}
		start := time.Now()
		resp, err := c.Get(fmt.Sprintf("https://127.0.0.1:%d/slow", port))
		if err != nil {
			t.Fatalf("h2=%v: %v", h2, err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		took := time.Since(start)
		if err != nil || string(b) != "012345" {
			t.Errorf("%s: got %q, %v after %v, want all of 012345", resp.Proto, b, err, took)
		}
		if took < 3*slowTimeout {
			t.Errorf("%s: answer took %v, not longer than the read timeout; the test proves nothing", resp.Proto, took)
		}
		c.CloseIdleConnections()
	}
}
