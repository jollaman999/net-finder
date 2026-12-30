package server

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func pageServer(t *testing.T) *httptest.Server {
	t.Helper()
	h, err := pageHandler()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(gzipResponses(h))
	t.Cleanup(ts.Close)
	return ts
}

// The page is the same with and without gzip.
func TestPageServedGzippedAndPlain(t *testing.T) {
	want, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	ts := pageServer(t)
	for _, enc := range []string{"gzip", "identity"} {
		req, _ := http.NewRequest("GET", ts.URL+"/", nil)
		req.Header.Set("Accept-Encoding", enc)
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		var body io.Reader = resp.Body
		if enc == "gzip" {
			if resp.Header.Get("Content-Encoding") != "gzip" {
				t.Fatalf("not gzipped: %v", resp.Header)
			}
			if body, err = gzip.NewReader(resp.Body); err != nil {
				t.Fatal(err)
			}
		}
		got, err := io.ReadAll(body)
		resp.Body.Close()
		if err != nil || string(got) != string(want) {
			t.Fatalf("%s: %d bytes, %v; want the %d of the page", enc, len(got), err, len(want))
		}
		if ct, cc := resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"); ct != "text/html; charset=utf-8" || cc == "" {
			t.Fatalf("%s: Content-Type %q, Cache-Control %q", enc, ct, cc)
		}
	}
}

// A client that asks for the page over and over and reads nothing is let go
// once pageWriteTimeout is over.
func TestPageNotReadIsLetGo(t *testing.T) {
	old := pageWriteTimeout
	pageWriteTimeout = 200 * time.Millisecond
	t.Cleanup(func() { pageWriteTimeout = old })
	closed := make(chan struct{}, 1)
	h, err := pageHandler()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(h)
	ts.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed <- struct{}{}
		}
	}
	ts.Start()
	t.Cleanup(ts.Close)
	c, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.(*net.TCPConn).SetReadBuffer(4096)
	for range 40 { // more than the socket buffers hold
		fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection is still held 5 s after the client stopped reading")
	}
}

func BenchmarkPageGzip(b *testing.B) {
	h, err := pageHandler()
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		gzipResponses(h).ServeHTTP(httptest.NewRecorder(), r)
	}
}

// No request shape gets the page compressed anew: only the bytes made once
// go out gzipped, and a method other than GET and HEAD gets no page.
func TestPageIsNotCompressedPerRequest(t *testing.T) {
	h, err := pageHandler()
	if err != nil {
		t.Fatal(err)
	}
	h = gzipResponses(h)
	for _, c := range []struct {
		method, path string
		header       map[string]string
		status       int
	}{
		{"GET", "/", nil, 200},
		{"GET", "/", map[string]string{"Range": "bytes=0-"}, 200},
		{"GET", "/", map[string]string{"Range": "bytes=0-", "If-Range": `"x"`}, 200},
		{"GET", "//", nil, 200},
		{"HEAD", "/", nil, 200},
		{"POST", "/", nil, 405},
		{"PUT", "/", map[string]string{"Range": "bytes=0-"}, 405},
		{"FOO", "/", nil, 405},
	} {
		r := httptest.NewRequest(c.method, c.path, nil)
		r.URL.Path = c.path
		r.Header.Set("Accept-Encoding", "gzip")
		for k, v := range c.header {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.status {
			t.Fatalf("%s %s %v: status %d, want %d", c.method, c.path, c.header, w.Code, c.status)
		}
		if w.Header().Get("Content-Encoding") == "gzip" && !bytes.Equal(w.Body.Bytes(), gzippedPage()) {
			t.Fatalf("%s %s %v: compressed for this request", c.method, c.path, c.header)
		}
	}
}
