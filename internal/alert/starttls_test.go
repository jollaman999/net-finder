package alert

import (
	"bufio"
	"net"
	"strings"
	"sync"
	"testing"

	"net-finder/internal/models"
)

// fakeSMTP answers like a server that does not offer STARTTLS and records
// the commands it gets.
func fakeSMTP(t *testing.T) (addr string, cmds func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
				r := bufio.NewReader(c)
				c.Write([]byte("220 fake ESMTP\r\n"))
				data := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimSpace(line)
					if data {
						if line == "." {
							data = false
							c.Write([]byte("250 queued\r\n"))
						}
						continue
					}
					mu.Lock()
					got = append(got, strings.Fields(line + " x")[0])
					mu.Unlock()
					switch strings.ToUpper(strings.Fields(line + " x")[0]) {
					case "EHLO":
						c.Write([]byte("250-fake\r\n250 AUTH PLAIN\r\n"))
					case "DATA":
						data = true
						c.Write([]byte("354 go\r\n"))
					case "QUIT":
						c.Write([]byte("221 bye\r\n"))
						return
					default:
						c.Write([]byte("250 ok\r\n"))
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func TestStartTLSRequiredWithAuth(t *testing.T) {
	addr, cmds := fakeSMTP(t)
	host, _, _ := net.SplitHostPort(addr)
	cfg := models.AlertConfig{SmtpHost: host, SmtpAuth: true, SmtpUser: "u", SmtpPass: "p", SmtpTo: "a@example.com"}
	if err := sendEmailStartTLS(cfg, addr, "n@example.com", "Subject: x\r\n\r\nbody"); err == nil {
		t.Fatal("sent with authentication over a server without STARTTLS")
	}
	for _, c := range cmds() {
		if c == "MAIL" || c == "DATA" || c == "AUTH" {
			t.Fatalf("server got %s: %v", c, cmds())
		}
	}
}

func TestPlainRelayWithoutAuthStillWorks(t *testing.T) {
	addr, cmds := fakeSMTP(t)
	host, _, _ := net.SplitHostPort(addr)
	cfg := models.AlertConfig{SmtpHost: host, SmtpTo: "a@example.com"}
	if err := sendEmailStartTLS(cfg, addr, "n@example.com", "Subject: x\r\n\r\nbody"); err != nil {
		t.Fatalf("plain relay without auth failed: %v (%v)", err, cmds())
	}
}
