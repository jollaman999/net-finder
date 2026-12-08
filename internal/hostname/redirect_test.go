package hostname

import (
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// A server that redirects forever: tryHTTP gives up after three hops and must
// close the connection it opened for the next one.
func TestTryHTTPClosesConnAfterRedirectLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var open atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			open.Add(1)
			go func(c net.Conn) {
				defer open.Add(-1)
				defer c.Close()
				buf := make([]byte, 4096)
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				n, _ := c.Read(buf)
				if n == 0 {
					return // the TLS attempt, or a connection never used
				}
				if buf[0] == 0x16 { // TLS ClientHello: refuse, plain HTTP follows
					return
				}
				_, _ = c.Write([]byte("HTTP/1.0 302 Found\r\nLocation: /next\r\n\r\n"))
			}(c)
		}
	}()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if r := tryHTTP("127.0.0.1", port, nil); r != nil {
		t.Fatalf("tryHTTP = %+v, want nil", r)
	}
	deadline := time.Now().Add(2 * time.Second)
	for open.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Fatalf("%d connection(s) left open by tryHTTP", n)
	}
}
