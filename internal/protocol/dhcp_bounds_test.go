package protocol

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// offerFrame is a DHCP offer that names n DNS servers.
func offerFrame(t *testing.T, xid uint32, n int) []byte {
	t.Helper()
	eth := layers.Ethernet{SrcMAC: forgedMAC(1), DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}
	ip := layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4bcast, Protocol: layers.IPProtocolUDP}
	udp := layers.UDP{SrcPort: 67, DstPort: 68}
	udp.SetNetworkLayerForChecksum(&ip)
	opts := layers.DHCPOptions{
		layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeOffer)}),
		layers.NewDHCPOption(layers.DHCPOptServerID, []byte{192, 0, 2, 1}),
	}
	// An option holds 63 addresses; more of them come in further options.
	for i := 0; i < n; {
		var data []byte
		for ; i < n && len(data) < 63*4; i++ {
			data = append(data, 198, 51, 100, byte(i))
		}
		opts = append(opts, layers.NewDHCPOption(layers.DHCPOptDNS, data))
	}
	dhcp := layers.DHCPv4{Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: xid,
		YourClientIP: net.IPv4(192, 0, 2, 50), ClientHWAddr: forgedMAC(2), Options: opts}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &udp, &dhcp); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// One offer names as many DNS servers as fit in a frame, and each one was
// kept: the DNS check then compared every pair of them.
func TestDHCPOfferDNSBounded(t *testing.T) {
	for _, c := range []struct{ named, want int }{{2, 2}, {maxDNSPerServer, maxDNSPerServer}, {250, maxDNSPerServer}} {
		s, ok := parseDHCPOffer(offerFrame(t, 7, c.named), 7)
		if !ok {
			t.Fatalf("an offer with %d DNS servers is not read", c.named)
		}
		if len(s.DNS) != c.want || s.ServerIP.String() != "192.0.2.1" || s.OfferedIP.String() != "192.0.2.50" {
			t.Fatalf("%d DNS servers named: kept %d (%+v), want %d", c.named, len(s.DNS), s, c.want)
		}
	}
	if _, ok := parseDHCPOffer(offerFrame(t, 7, 1), 8); ok {
		t.Fatal("an offer to another transaction is taken")
	}
}

func TestDHCPv6DNSBounded(t *testing.T) {
	opt := appendDHCPv6Option(nil, 23, make([]byte, 16*80))
	if n := len(parseDHCPv6Options(append(opt, opt...)).DNSServers); n != maxDNSPerServer {
		t.Fatalf("%d DNS servers kept, want %d", n, maxDNSPerServer)
	}
}

func fakeDNS(t *testing.T, answers int) {
	t.Helper()
	old := lookupDNSFn
	t.Cleanup(func() { lookupDNSFn = old })
	lookupDNSFn = func(srv, domain string) ([]string, error) {
		var ips []string
		for i := range answers {
			ips = append(ips, fmt.Sprintf("%s-%d", srv, i)) // shared with no other server
		}
		return ips, nil
	}
}

// Hundreds of DNS servers that all disagree made one alert per pair and
// domain, hundreds of thousands of them, each naming both whole answers.
func TestDNSCheckBounded(t *testing.T) {
	fakeDNS(t, 70)
	var servers []string
	for i := range 300 {
		servers = append(servers, fmt.Sprintf("s%d", i))
	}
	alerts := CheckDNSSpoofing(servers)
	size := 0
	for _, a := range alerts {
		size += len(a.Message) + len(a.Response1) + len(a.Response2)
	}
	// Each server may also answer suspiciously fast.
	if most := 4 * (maxDNSMismatches + MaxDNSCompared); len(alerts) < 4*maxDNSMismatches || len(alerts) > most {
		t.Fatalf("%d alerts, want %d to %d", len(alerts), 4*maxDNSMismatches, most)
	}
	if size > 1<<20 {
		t.Fatalf("the alerts hold %d bytes of text", size)
	}
}

// DHCP servers that name DNS servers agreeing among themselves, and answer
// first, do not keep the one that differs from them out of the check.
func TestDNSCheckFindsTheOneThatDiffers(t *testing.T) {
	fakeDNS(t, 1)
	ask := lookupDNSFn
	lookupDNSFn = func(srv, domain string) ([]string, error) {
		if srv != "real" {
			srv = "forged"
		}
		return ask(srv, domain)
	}
	var servers []string
	for i := range MaxDNSCompared - 1 {
		servers = append(servers, fmt.Sprintf("s%d", i))
	}
	mismatch := 0
	for _, a := range CheckDNSSpoofing(append(servers, "real")) {
		if a.AlertType == "mismatch" {
			mismatch++
		}
	}
	if want := 4 * (MaxDNSCompared - 1); mismatch != want {
		t.Fatalf("%d mismatch alerts, want %d", mismatch, want)
	}
}

// A few servers are compared as before, with their whole answers.
func TestDNSCheckFewServers(t *testing.T) {
	fakeDNS(t, 2)
	var got []string
	for _, a := range CheckDNSSpoofing([]string{"a", "b", "c", "a"}) {
		if a.AlertType == "mismatch" && a.Domain == "google.com" {
			got = append(got, a.Server1+a.Server2+" "+a.Response1+" "+a.Response2)
		}
	}
	want := "ab a-0, a-1 b-0, b-1|ac a-0, a-1 c-0, c-1|bc b-0, b-1 c-0, c-1"
	if strings.Join(got, "|") != want {
		t.Fatalf("got %q, want %q", strings.Join(got, "|"), want)
	}
}
