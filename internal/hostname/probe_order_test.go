package hostname

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

// fakeServer listens on a loopback port and runs serve on every connection.
// It records everything clients sent, connection by connection.
type fakeServer struct {
	port string
	mu   sync.Mutex
	got  [][]byte
}

func startFake(t *testing.T, serve func(conn net.Conn, rec io.Writer)) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeServer{port: ln.Addr().(*net.TCPAddr).AddrPort().String()[len("127.0.0.1:"):]}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				var rec bytes.Buffer
				serve(conn, &rec)
				// Whatever else the client sends before it hangs up.
				conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				io.Copy(&rec, conn)
				f.mu.Lock()
				f.got = append(f.got, rec.Bytes())
				f.mu.Unlock()
			}()
		}
	}()
	return f
}

// sent returns all the client sent over all connections, once they are done.
func (f *fakeServer) sent() []byte {
	time.Sleep(500 * time.Millisecond)
	f.mu.Lock()
	defer f.mu.Unlock()
	return bytes.Join(f.got, nil)
}

func readN(conn net.Conn, rec io.Writer, n int) []byte {
	b := make([]byte, n)
	got, _ := io.ReadFull(conn, b)
	rec.Write(b[:got])
	return b[:got]
}

// challenge builds an NTLM CHALLENGE message naming a computer.
func challenge(nb, dns string) []byte {
	av := func(id uint16, s string) []byte {
		u := utf16.Encode([]rune(s))
		b := binary.LittleEndian.AppendUint16(nil, id)
		b = binary.LittleEndian.AppendUint16(b, uint16(2*len(u)))
		for _, c := range u {
			b = binary.LittleEndian.AppendUint16(b, c)
		}
		return b
	}
	info := append(append(av(2, "CORP"), av(1, nb)...), av(3, dns)...)
	info = append(info, 0, 0, 0, 0)
	m := make([]byte, 48)
	copy(m, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(m[8:], 2)
	binary.LittleEndian.PutUint16(m[40:], uint16(len(info)))
	binary.LittleEndian.PutUint16(m[42:], uint16(len(info)))
	binary.LittleEndian.PutUint32(m[44:], 48)
	return append(m, info...)
}

func TestNTLMChallengeName(t *testing.T) {
	if got := ntlmChallengeName(append([]byte("junk"), challenge("PC01", "pc01.corp.local")...)); got != "pc01.corp.local" {
		t.Fatalf("name = %q, want the DNS name", got)
	}
	if got := ntlmChallengeName(challenge("PC01", "")); got != "PC01" {
		t.Fatalf("name = %q, want the NetBIOS name when there is no DNS name", got)
	}
	bad := challenge("PC01", "x")
	binary.LittleEndian.PutUint32(bad[44:], 4000)
	if got := ntlmChallengeName(bad); got != "" {
		t.Fatalf("name from a message whose target info lies outside it = %q", got)
	}
	if got := ntlmChallengeName([]byte("NTLMSSP\x00\x01")); got != "" {
		t.Fatalf("name from a short message = %q", got)
	}
}

func smbServer(nb, dns string) func(net.Conn, io.Writer) {
	frame := func(status uint32, body []byte) []byte {
		h := make([]byte, 64)
		copy(h, "\xfeSMB")
		binary.LittleEndian.PutUint32(h[8:], status)
		return nbss(append(h, body...))
	}
	return func(conn net.Conn, rec io.Writer) {
		hdr := readN(conn, rec, 4)
		if len(hdr) < 4 {
			return
		}
		readN(conn, rec, int(hdr[1])<<16|int(hdr[2])<<8|int(hdr[3]))
		conn.Write(frame(0, make([]byte, 64)))
		hdr = readN(conn, rec, 4)
		if len(hdr) < 4 {
			return
		}
		readN(conn, rec, int(hdr[1])<<16|int(hdr[2])<<8|int(hdr[3]))
		conn.Write(frame(0xc0000016, append(make([]byte, 8), challenge(nb, dns)...)))
	}
}

func TestSMBName(t *testing.T) {
	f := startFake(t, smbServer("FILESRV", "filesrv.corp.local"))
	if got := smbName("127.0.0.1", f.port); got != "filesrv.corp.local" {
		t.Fatalf("smbName = %q", got)
	}
}

func selfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// rdpServer confirms the connection with CredSSP and answers the NTLM
// NEGOTIATE with a CHALLENGE, as Windows with NLA does.
func rdpServer(t *testing.T, nb, dns string) func(net.Conn, io.Writer) {
	cfg := selfSignedTLS(t)
	return func(conn net.Conn, rec io.Writer) {
		readN(conn, rec, len(rdpConnectionRequest))
		conn.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0, 0x02, 0x00, 0x08, 0x00, 0x02, 0, 0, 0})
		tlsConn := tls.Server(conn, cfg)
		if tlsConn.Handshake() != nil {
			return
		}
		buf := make([]byte, 512)
		n, _ := tlsConn.Read(buf)
		rec.Write(buf[:n])
		resp, _ := asn1.Marshal(tsRequest{Version: 6, NegoTokens: []tsNegoItem{{Token: challenge(nb, dns)}}})
		tlsConn.Write(resp)
	}
}

func TestRDPName(t *testing.T) {
	f := startFake(t, rdpServer(t, "DESKTOP-7", ""))
	if got := rdpName("127.0.0.1", f.port); got != "DESKTOP-7" {
		t.Fatalf("rdpName = %q", got)
	}
}

// A server that greets first is told by its greeting and sent nothing.
func TestProbeSendsNothingToAServerThatGreets(t *testing.T) {
	f := startFake(t, func(conn net.Conn, rec io.Writer) {
		conn.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	})
	hs := &hostServices{probed: map[int]bool{}}
	probeService("127.0.0.1", f.port, 443, hs)
	if got := f.sent(); len(got) != 0 {
		t.Fatalf("sent to an SSH server on a port numbered for HTTPS: %q", got)
	}
	if hs.note() != "" {
		t.Fatalf("note = %q, want none", hs.note())
	}
}

func TestProbeReadsMySQLFromItsGreeting(t *testing.T) {
	f := startFake(t, func(conn net.Conn, rec io.Writer) {
		v := "8.0.36\x00"
		pkt := append([]byte{byte(len(v) + 1), 0, 0, 0, 0x0a}, v...)
		conn.Write(pkt)
	})
	hs := &hostServices{probed: map[int]bool{}}
	probeService("127.0.0.1", f.port, 0, hs)
	if len(hs.db) != 1 || hs.db[0].name != "MySQL 8.0.36" {
		t.Fatalf("db = %+v, want MySQL 8.0.36", hs.db)
	}
	if got := f.sent(); len(got) != 0 {
		t.Fatalf("sent to a MySQL server: %q", got)
	}
}

// On 3389 an RDP server gets the RDP Connection Request and nothing else: no
// TLS ClientHello and no HTTP request before it.
func TestProbeSpeaksRDPToRDP(t *testing.T) {
	f := startFake(t, func(conn net.Conn, rec io.Writer) {
		readN(conn, rec, len(rdpConnectionRequest))
		conn.Write([]byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0, 0x02, 0x00, 0x08, 0x00, 0x02, 0, 0, 0})
	})
	hs := &hostServices{probed: map[int]bool{}}
	probeService("127.0.0.1", f.port, 3389, hs)
	if got := f.sent(); !bytes.Equal(got, rdpConnectionRequest) {
		t.Fatalf("sent to the RDP server = %x, want only the Connection Request %x", got, rdpConnectionRequest)
	}
}

func TestProbeSpeaksSMBToSMB(t *testing.T) {
	f := startFake(t, smbServer("X", ""))
	hs := &hostServices{probed: map[int]bool{}}
	probeService("127.0.0.1", f.port, 445, hs)
	got := f.sent()
	if want := nbss(smb2Negotiate()); !bytes.Equal(got, want) {
		t.Fatalf("sent to the SMB server = %x, want only the NEGOTIATE", got)
	}
}

// A port numbered for RDP may serve something else: when RDP does not
// answer, the probe goes on and finds the web server there.
func TestProbeFindsHTTPOnAPortNumberedForRDP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><title>Printer</title></html>"))
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	hs := &hostServices{probed: map[int]bool{}}
	probeService("127.0.0.1", port, 3389, hs)
	if len(hs.http) != 1 {
		t.Fatalf("http = %+v, want the web server found", hs.http)
	}
}

// The certificate name of a TLS port names the host even when no web server
// answers inside the TLS (LDAPS, a TLS-wrapped database, an agent).
func TestProbeServicesTakesTheCertificateNameOfAnyTLSPort(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"ldap01.corp.local"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	f := startFake(t, func(conn net.Conn, rec io.Writer) {
		tlsConn := tls.Server(conn, cfg)
		if tlsConn.Handshake() == nil {
			io.Copy(io.Discard, tlsConn) // never answers HTTP
		}
	})
	hs := &hostServices{probed: map[int]bool{}}
	probeService("127.0.0.1", f.port, 0, hs)
	if hs.name != "ldap01.corp.local" {
		t.Fatalf("name = %q, want the certificate's", hs.name)
	}
}
