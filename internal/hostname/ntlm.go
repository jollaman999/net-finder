package hostname

import (
	"bytes"
	"crypto/tls"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"
	"unicode/utf16"
)

// Windows and Samba name themselves in the first answer of an NTLM login: the
// CHALLENGE message carries the computer's NetBIOS and DNS names. Asking for it
// sends no account and is not a failed logon; the connection is closed before
// any credentials would be due. SMB (445) and RDP (3389) both carry NTLM, and
// either is reachable where NetBIOS name queries (UDP 137) are not, such as
// across a router.

// ntlmNegotiate is an NTLM NEGOTIATE message asking for Unicode, NTLM, the
// target's name and its target info.
var ntlmNegotiate = []byte{
	'N', 'T', 'L', 'M', 'S', 'S', 'P', 0,
	1, 0, 0, 0, // NEGOTIATE
	0x97, 0x82, 0x08, 0xe2, // flags
	0, 0, 0, 0, 0, 0, 0, 0, // domain
	0, 0, 0, 0, 0, 0, 0, 0, // workstation
}

// ntlmChallengeName finds the NTLM CHALLENGE message in data and returns the
// computer name it gives: the DNS name when there is one, else the NetBIOS
// name. It returns "" when there is no CHALLENGE or no name in it.
func ntlmChallengeName(data []byte) string {
	at := bytes.Index(data, []byte("NTLMSSP\x00"))
	if at < 0 {
		return ""
	}
	m := data[at:]
	if len(m) < 48 || binary.LittleEndian.Uint32(m[8:]) != 2 {
		return ""
	}
	infoLen := int(binary.LittleEndian.Uint16(m[40:]))
	infoOff := int(binary.LittleEndian.Uint32(m[44:]))
	if infoOff < 48 || infoOff+infoLen > len(m) {
		return ""
	}
	info := m[infoOff : infoOff+infoLen]
	var nb, dns string
	for len(info) >= 4 {
		id := binary.LittleEndian.Uint16(info)
		n := int(binary.LittleEndian.Uint16(info[2:]))
		if id == 0 || 4+n > len(info) {
			break
		}
		switch id {
		case 1:
			nb = utf16le(info[4 : 4+n])
		case 3:
			dns = utf16le(info[4 : 4+n])
		}
		info = info[4+n:]
	}
	for _, name := range []string{dns, nb} {
		if name = strings.TrimSpace(name); name != "" && isPrintableASCII(name) {
			return name
		}
	}
	return ""
}

func utf16le(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// der builds one DER element: tag, length, content.
func der(tag byte, content ...[]byte) []byte {
	body := bytes.Join(content, nil)
	n := len(body)
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, body...)
}

var (
	oidSPNEGO = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	oidNTLM   = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
)

// spnegoNTLM wraps an NTLM message in the SPNEGO NegTokenInit SMB expects.
func spnegoNTLM(ntlm []byte) []byte {
	return der(0x60, oidSPNEGO,
		der(0xa0, der(0x30,
			der(0xa0, der(0x30, oidNTLM)),
			der(0xa2, der(0x04, ntlm)))))
}

// smb2Header is the 64-byte SMB2 header of a request.
func smb2Header(command uint16, messageID uint64) []byte {
	h := make([]byte, 64)
	copy(h, "\xfeSMB")
	binary.LittleEndian.PutUint16(h[4:], 64)
	binary.LittleEndian.PutUint16(h[12:], command)
	binary.LittleEndian.PutUint16(h[14:], 1) // credits asked
	binary.LittleEndian.PutUint64(h[24:], messageID)
	return h
}

// smb2Negotiate is an SMB2 NEGOTIATE request offering 2.0.2 to 3.0.2. 3.1.1
// is left out: it needs negotiate contexts, and the older dialects get the
// same NTLM answer.
func smb2Negotiate() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	body := make([]byte, 36, 36+2*len(dialects))
	binary.LittleEndian.PutUint16(body[0:], 36)
	binary.LittleEndian.PutUint16(body[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(body[4:], 1) // signing enabled
	copy(body[12:28], "net-finder-probe")
	for _, d := range dialects {
		body = binary.LittleEndian.AppendUint16(body, d)
	}
	return append(smb2Header(0, 0), body...)
}

// smb2SessionSetup is an SMB2 SESSION_SETUP request carrying security.
func smb2SessionSetup(security []byte) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:], 25)
	body[3] = 1 // signing enabled
	binary.LittleEndian.PutUint16(body[12:], 64+24)
	binary.LittleEndian.PutUint16(body[14:], uint16(len(security)))
	return append(append(smb2Header(1, 1), body...), security...)
}

// nbss frames an SMB message for direct TCP (port 445).
func nbss(msg []byte) []byte {
	n := len(msg)
	return append([]byte{0, byte(n >> 16), byte(n >> 8), byte(n)}, msg...)
}

// readNBSS reads one direct-TCP SMB frame.
func readNBSS(conn net.Conn) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if hdr[0] != 0 || n > 1<<16 {
		return nil, io.ErrUnexpectedEOF
	}
	msg := make([]byte, n)
	_, err := io.ReadFull(conn, msg)
	return msg, err
}

func isSMB2(msg []byte) bool { return len(msg) >= 64 && bytes.HasPrefix(msg, []byte("\xfeSMB")) }

// smbNegotiated sends an SMB2 NEGOTIATE on conn and reports whether an SMB2
// server answered it.
func smbNegotiated(conn net.Conn) bool {
	if _, err := conn.Write(nbss(smb2Negotiate())); err != nil {
		return false
	}
	msg, err := readNBSS(conn)
	return err == nil && isSMB2(msg) && binary.LittleEndian.Uint32(msg[8:]) == 0
}

// dialProbe connects to ip:port for one exchange that ends by deadline.
func dialProbe(ip, port string, deadline time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", dialTarget(ip, port), 1*time.Second)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(deadline))
	return conn, nil
}

// isSMB reports whether an SMB2 server listens on ip:port.
func isSMB(ip, port string) bool {
	conn, err := dialProbe(ip, port, 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	return smbNegotiated(conn)
}

// smbName asks the SMB server at ip:port for its name.
func smbName(ip, port string) string {
	conn, err := dialProbe(ip, port, 3*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	if !smbNegotiated(conn) {
		return ""
	}
	if _, err := conn.Write(nbss(smb2SessionSetup(spnegoNTLM(ntlmNegotiate)))); err != nil {
		return ""
	}
	msg, err := readNBSS(conn)
	if err != nil || !isSMB2(msg) {
		return ""
	}
	return ntlmChallengeName(msg[64:])
}

// isNetBIOSSession reports whether a NetBIOS session service (SMB over port
// 139) listens on ip:port: it answers a session request with a positive or a
// negative session response.
func isNetBIOSSession(ip, port string) bool {
	conn, err := dialProbe(ip, port, 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	name := func(s string) []byte {
		b := []byte{32}
		padded := []byte(s + strings.Repeat(" ", 16-len(s)))
		for _, c := range padded {
			b = append(b, 'A'+c>>4, 'A'+c&0x0f)
		}
		return append(b, 0)
	}
	body := append(name("*SMBSERVER"), name("NETFINDER")...)
	req := append([]byte{0x81, 0, byte(len(body) >> 8), byte(len(body))}, body...)
	if _, err := conn.Write(req); err != nil {
		return false
	}
	var resp [4]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return false
	}
	return resp[0] == 0x82 || resp[0] == 0x83
}

// rdpConnectionRequest is an X.224 Connection Request with an RDP negotiation
// request asking for TLS or CredSSP (NLA).
var rdpConnectionRequest = []byte{
	0x03, 0x00, 0x00, 0x13, // TPKT, 19 bytes
	0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR
	0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP_NEG_REQ: TLS | HYBRID
}

// rdpConnect sends the X.224 Connection Request on conn and returns the
// protocol the server chose (0 standard RDP, 1 TLS, 2 CredSSP, 8 CredSSP
// with early user authorization), or -1 when it is not an RDP server.
func rdpConnect(conn net.Conn) int {
	if _, err := conn.Write(rdpConnectionRequest); err != nil {
		return -1
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 3 || hdr[1] != 0 {
		return -1
	}
	n := int(binary.BigEndian.Uint16(hdr[2:]))
	if n < 11 || n > 1024 {
		return -1
	}
	rest := make([]byte, n-4)
	if _, err := io.ReadFull(conn, rest); err != nil || rest[1] != 0xd0 {
		return -1
	}
	// An RDP_NEG_RSP (type 2) follows the 7-byte X.224 Connection Confirm;
	// an old server sends none and speaks standard RDP.
	if len(rest) >= 15 && rest[7] == 0x02 {
		return int(binary.LittleEndian.Uint32(rest[11:]))
	}
	return 0
}

// isRDP reports whether an RDP server listens on ip:port.
func isRDP(ip, port string) bool {
	conn, err := dialProbe(ip, port, 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	return rdpConnect(conn) >= 0
}

type tsNegoItem struct {
	Token []byte `asn1:"explicit,tag:0"`
}

type tsRequest struct {
	Version    int          `asn1:"explicit,tag:0"`
	NegoTokens []tsNegoItem `asn1:"explicit,tag:1"`
}

// rdpName asks the RDP server at ip:port for its name: a server that takes
// CredSSP answers an NTLM NEGOTIATE with the CHALLENGE inside TLS.
func rdpName(ip, port string) string {
	conn, err := dialProbe(ip, port, 3*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	if p := rdpConnect(conn); p != 2 && p != 8 {
		return ""
	}
	tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	if err := tlsConn.Handshake(); err != nil {
		return ""
	}
	req, err := asn1.Marshal(tsRequest{Version: 2, NegoTokens: []tsNegoItem{{Token: ntlmNegotiate}}})
	if err != nil {
		return ""
	}
	if _, err := tlsConn.Write(req); err != nil {
		return ""
	}
	buf := make([]byte, 4096)
	n, _ := io.ReadAtLeast(tlsConn, buf, 64)
	return ntlmChallengeName(buf[:n])
}
