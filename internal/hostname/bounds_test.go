package hostname

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// endless gives "220 aaaa..." without end and counts what was read.
type endless struct{ n int }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	if e.n == 0 {
		copy(p, "220 ")
	}
	e.n += len(p)
	return len(p), nil
}

// A mail server that never ends its greeting line is not read past the bound,
// and a name longer than a host name can be is not taken.
func TestSMTPGreetingIsBounded(t *testing.T) {
	var e endless
	if name := smtpHostName(&e, "192.0.2.1"); name != "" {
		t.Fatalf("name of %d bytes taken", len(name))
	}
	if e.n > 64<<10 {
		t.Fatalf("read %d bytes of an endless greeting", e.n)
	}
	if name := smtpHostName(strings.NewReader("220 "+strings.Repeat("a", 300)+" ESMTP\r\n"), "192.0.2.1"); name != "" {
		t.Fatalf("name of %d bytes taken", len(name))
	}
	if name := smtpHostName(strings.NewReader("220 mail.example.com ESMTP ready\r\n"), "192.0.2.1"); name != "mail.example.com" {
		t.Fatalf("name = %q", name)
	}
}

func TestCertNameIsBounded(t *testing.T) {
	if certHostName(strings.Repeat("a", 60000), "192.0.2.1") {
		t.Fatal("a 60000-byte certificate name taken as a host name")
	}
	if !certHostName("www.example.com", "192.0.2.1") {
		t.Fatal("a normal name refused")
	}
}

func TestServiceNamesAndNoteAreBounded(t *testing.T) {
	long := strings.Repeat("한", 2000)
	name := identifyService("HTTP/1.1 200 OK\r\n\r\n<title>"+long+"</title>", "192.0.2.1")
	if len(name) > maxServiceName || !utf8.ValidString(name) || !strings.HasSuffix(name, "...") {
		t.Fatalf("title kept as %d bytes, valid %v", len(name), utf8.ValidString(name))
	}
	if got := identifyService("HTTP/1.1 200 OK\r\n\r\n<title>Printer</title>", "192.0.2.1"); got != "Printer" {
		t.Fatalf("title = %q", got)
	}
	var web []webProbeResult
	for i := 0; i < 5000; i++ {
		web = append(web, webProbeResult{port: "80", title: name})
	}
	if note := buildServiceNote(web, nil, []dbProbeResult{{port: "3306", name: long}}); len(note) > maxNote || !utf8.ValidString(note) {
		t.Fatalf("note of %d bytes", len(note))
	}
}
