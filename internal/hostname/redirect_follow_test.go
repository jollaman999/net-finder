package hostname

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// redirectServer listens on ip and answers a request for a target in to with
// a redirect to what it maps to, any other with a page titled after the
// target. "PORT" in a Location stands for the port listened on. reqs returns
// each request as it came in, the header lines after the Host one left out.
func redirectServer(t *testing.T, ip string, overTLS bool, to map[string]string) (port string, reqs func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("no %s here: %v", ip, err)
	}
	port = strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if overTLS {
		ts := httptest.NewUnstartedServer(nil)
		ts.StartTLS()
		cfg := &tls.Config{Certificates: ts.TLS.Certificates}
		ts.Close()
		ln = tls.NewListener(ln, cfg)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				r := bufio.NewReader(c)
				if b, err := r.Peek(1); err != nil || b[0] == 0x16 {
					return // a TLS handshake on the plain server, or nothing sent
				}
				var head []string
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
					head = append(head, strings.TrimSuffix(line, "\r\n"))
				}
				mu.Lock()
				got = append(got, strings.TrimSuffix(strings.Join(head, "|"), "|Connection: close"))
				mu.Unlock()
				target := strings.TrimSuffix(strings.TrimPrefix(head[0], "GET "), " HTTP/1.0")
				if loc, ok := to[target]; ok {
					fmt.Fprintf(c, "HTTP/1.0 302 Found\r\nLocation: %s\r\n\r\n", strings.ReplaceAll(loc, "PORT", port))
					return
				}
				fmt.Fprintf(c, "HTTP/1.0 200 OK\r\n\r\n<title>page %s</title>", target)
			}(c)
		}
	}()
	return port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// tryHTTP asks for what a Location leads to as a browser would, always at the
// address and port it was given, and not at all when the Location names
// another host.
func TestTryHTTPFollowsLocation(t *testing.T) {
	const v4, v6 = "127.0.0.1", "::1"
	for _, tc := range []struct {
		name string
		ip   string
		tls  bool
		to   map[string]string
		// want is the targets asked for; the last one gives the title,
		// unless the redirect there is not followed.
		want    []string
		dropped bool
	}{
		{name: "root path", ip: v4, to: map[string]string{"/": "/login"}, want: []string{"/", "/login"}},
		{name: "relative file", ip: v4, to: map[string]string{"/": "login.html"}, want: []string{"/", "/login.html"}},
		{name: "relative file with a query", ip: v4, to: map[string]string{"/": "login.html?next=/a"}, want: []string{"/", "/login.html?next=/a"}},
		{name: "query only", ip: v4, to: map[string]string{"/": "?lang=en"}, want: []string{"/", "/?lang=en"}},
		{name: "relative to the last page", ip: v4, to: map[string]string{"/": "/ui/start?x=1", "/ui/start?x=1": "main.html"}, want: []string{"/", "/ui/start?x=1", "/ui/main.html"}},
		{name: "query on the last page", ip: v4, to: map[string]string{"/": "/ui/start", "/ui/start": "?lang=en"}, want: []string{"/", "/ui/start", "/ui/start?lang=en"}},
		{name: "up a folder", ip: v4, to: map[string]string{"/": "/a/b/c", "/a/b/c": "../d"}, want: []string{"/", "/a/b/c", "/a/d"}},
		{name: "above the root", ip: v4, to: map[string]string{"/": "../../etc"}, want: []string{"/", "/etc"}},
		{name: "fragment", ip: v4, to: map[string]string{"/": "/app#/100%"}, want: []string{"/", "/app"}},
		{name: "escaped path kept", ip: v4, to: map[string]string{"/": "/a%2Fb%20c?d=%41+e"}, want: []string{"/", "/a%2Fb%20c?d=%41+e"}},
		{name: "spaces", ip: v4, to: map[string]string{"/": "/a b?c d"}, want: []string{"/", "/a%20b?c%20d"}},

		{name: "own address", ip: v4, to: map[string]string{"/": "http://127.0.0.1/x"}, want: []string{"/", "/x"}},
		{name: "own address and port", ip: v4, to: map[string]string{"/": "http://127.0.0.1:PORT/x"}, want: []string{"/", "/x"}},
		{name: "own address without a path", ip: v4, to: map[string]string{"/": "/x", "/x": "http://127.0.0.1"}, want: []string{"/", "/x", "/"}, dropped: true},
		{name: "own address with a query only", ip: v4, to: map[string]string{"/": "http://127.0.0.1?a=1"}, want: []string{"/", "/?a=1"}},
		{name: "own address, scheme in capitals", ip: v4, to: map[string]string{"/": "HTTP://127.0.0.1/x"}, want: []string{"/", "/x"}},
		{name: "own address without a scheme", ip: v4, to: map[string]string{"/": "//127.0.0.1/x"}, want: []string{"/", "/x"}},
		{name: "own name", ip: v4, to: map[string]string{"/": "http://localhost:PORT/x"}, want: []string{"/", "/x"}},
		{name: "another port", ip: v4, to: map[string]string{"/": "http://127.0.0.1:1/x"}, want: []string{"/", "/x"}},
		{name: "relative after another port", ip: v4, to: map[string]string{"/": "http://127.0.0.1:1/a/b", "/a/b": "c"}, want: []string{"/", "/a/b", "/a/c"}},

		{name: "IPv6 address", ip: v6, to: map[string]string{"/": "http://[::1]/x"}, want: []string{"/", "/x"}},
		{name: "IPv6 address and port", ip: v6, to: map[string]string{"/": "http://[::1]:PORT/x"}, want: []string{"/", "/x"}},
		{name: "IPv6 address written out", ip: v6, to: map[string]string{"/": "http://[0:0:0:0:0:0:0:1]/x"}, want: []string{"/", "/x"}},
		{name: "IPv6 relative", ip: v6, to: map[string]string{"/": "login.html"}, want: []string{"/", "/login.html"}},
		{name: "IPv6 over TLS", ip: v6, tls: true, to: map[string]string{"/": "https://[::1]:PORT/x"}, want: []string{"/", "/x"}},

		{name: "TLS to TLS", ip: v4, tls: true, to: map[string]string{"/": "https://127.0.0.1/x"}, want: []string{"/", "/x"}},
		{name: "TLS to plain stays on TLS", ip: v4, tls: true, to: map[string]string{"/": "http://127.0.0.1/x"}, want: []string{"/", "/x"}},
		{name: "TLS, relative", ip: v4, tls: true, to: map[string]string{"/": "login.html"}, want: []string{"/", "/login.html"}},
		{name: "plain to TLS on a port without it", ip: v4, to: map[string]string{"/": "https://127.0.0.1/x"}, want: []string{"/"}, dropped: true},

		{name: "another address", ip: v4, to: map[string]string{"/": "http://192.0.2.9/x"}, want: []string{"/"}, dropped: true},
		{name: "another address over TLS", ip: v4, tls: true, to: map[string]string{"/": "https://192.0.2.9:PORT/x"}, want: []string{"/"}, dropped: true},
		{name: "another address without a scheme", ip: v4, to: map[string]string{"/": "//192.0.2.9/x"}, want: []string{"/"}, dropped: true},
		{name: "another address after a user name", ip: v4, to: map[string]string{"/": "http://127.0.0.1@192.0.2.9/x"}, want: []string{"/"}, dropped: true},
		{name: "another IPv6 address", ip: v6, to: map[string]string{"/": "http://[2001:db8::9]/x"}, want: []string{"/"}, dropped: true},
		{name: "IPv4 to IPv6", ip: v4, to: map[string]string{"/": "http://[::1]/x"}, want: []string{"/"}, dropped: true},
		{name: "another scheme", ip: v4, to: map[string]string{"/": "ftp://127.0.0.1/x"}, want: []string{"/"}, dropped: true},
		{name: "no host", ip: v4, to: map[string]string{"/": "http:///x"}, want: []string{"/"}, dropped: true},

		{name: "bare LF", ip: v4, to: map[string]string{"/": "/a\nX-Injected: 1"}, want: []string{"/"}, dropped: true},
		{name: "bare CR", ip: v4, to: map[string]string{"/": "/a\rX-Injected: 1"}, want: []string{"/"}, dropped: true},
		{name: "bare LF in a query", ip: v4, to: map[string]string{"/": "?a\n\nGET /b HTTP/1.0"}, want: []string{"/"}, dropped: true},
		{name: "escaped line break", ip: v4, to: map[string]string{"/": "/a%0D%0AX-Injected:%201"}, want: []string{"/", "/a%0D%0AX-Injected:%201"}},

		{name: "three requests at most", ip: v4, to: map[string]string{"/": "1", "/1": "2", "/2": "3", "/3": "4"}, want: []string{"/", "/1", "/2"}, dropped: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port, reqs := redirectServer(t, tc.ip, tc.tls, tc.to)
			r := tryHTTP(tc.ip, port, nil)
			host := tc.ip
			if tc.ip == v6 {
				host = "[" + v6 + "]"
			}
			var want []string
			for _, target := range tc.want {
				want = append(want, "GET "+target+" HTTP/1.0|Host: "+host)
			}
			if got := reqs(); !slices.Equal(got, want) {
				t.Errorf("requests %q\n    want %q", got, want)
			}
			if tc.dropped {
				if r != nil {
					t.Errorf("result %+v, want none", *r)
				}
				return
			}
			if title := "page " + tc.want[len(tc.want)-1]; r == nil || r.title != title || r.isTLS != tc.tls {
				t.Errorf("result %+v, want title %q, TLS %v", r, title, tc.tls)
			}
		})
	}
}

// A link-local address is the same host with any zone or none, and its zone
// is never sent: it names an interface of this machine.
func TestRedirectTargetLinkLocal(t *testing.T) {
	for _, tc := range []struct{ ip, loc, want string }{
		{"fe80::1", "http://[fe80::1]/x", "http://[fe80::1]/x"},
		{"fe80::1%eth0", "http://[fe80::1]:8080/x", "http://[fe80::1]/x"},
		{"fe80::1", "http://[fe80::1%25eth9]/x", "http://[fe80::1]/x"},
		{"fe80::1%eth0", "https://[FE80:0::1%25eth9]/x", "https://[fe80::1]/x"},
		{"fe80::1%eth0", "login.html", "http://[fe80::1]/login.html"},
		{"fe80::1%eth0", "http://[fe80::2%25eth0]/x", ""},
		{"fe80::1%eth0", "//[fe80::2]/x", ""},
		{"2001:db8::1", "http://[2001:DB8:0::1]/x", "http://[2001:db8::1]/x"},
		{"2001:db8::1", "http://[2001:db8::10]/x", ""},
	} {
		at := &url.URL{Scheme: "http", Host: hostHeader(tc.ip), Path: "/"}
		got := ""
		if next := redirectTarget(at, tc.loc, tc.ip); next != nil {
			got = next.String()
		}
		if got != tc.want {
			t.Errorf("at %s to %q: %q, want %q", tc.ip, tc.loc, got, tc.want)
		}
	}
	old := scanZone
	scanZone = "eth0"
	defer func() { scanZone = old }()
	for ip, want := range map[string]string{
		"fe80::1":      "[fe80::1%eth0]:80",
		"fe80::1%eth1": "[fe80::1%eth1]:80",
		"2001:db8::1":  "[2001:db8::1]:80",
	} {
		if got := dialTarget(ip, "80"); got != want {
			t.Errorf("dialTarget(%s) = %s, want %s", ip, got, want)
		}
	}
}

// A redirect to a name of the host is followed whichever of the name's
// addresses is the one probed.
func TestSameHostByName(t *testing.T) {
	old := lookupIPFn
	t.Cleanup(func() { lookupIPFn = old })
	lookupIPFn = func(string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.0.2.7"), net.ParseIP("2001:db8::7")}, nil
	}
	for ip, want := range map[string]bool{"192.0.2.7": true, "2001:db8::7": true, "192.0.2.8": false, "2001:db8::8": false} {
		if got := sameHost("device.example", ip); got != want {
			t.Errorf("a name of 192.0.2.7 and 2001:db8::7 is %s: %v, want %v", ip, got, want)
		}
	}
	if sameHost("", "192.0.2.7") {
		t.Error("no host at all is taken for the host")
	}
}
