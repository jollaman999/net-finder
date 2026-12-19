package protocol

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

var testSrcMAC = net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}

// feedFrames returns a read function handing out frames one by one and a
// stop channel it closes once they are all read.
func feedFrames(frames [][]byte) (func() ([]byte, error), chan struct{}) {
	stop := make(chan struct{})
	i := 0
	return func() ([]byte, error) {
		if i == len(frames) {
			close(stop)
			return nil, nil
		}
		f := frames[i]
		i++
		return f, nil
	}, stop
}

func cdpFrame(id, platform string) []byte {
	b := []byte{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}
	b = append(b, testSrcMAC...)
	b = append(b, 0, 0)
	b = append(b, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00)
	b = append(b, 2, 180, 0, 0)
	tlv := func(t uint16, v []byte) {
		b = binary.BigEndian.AppendUint16(b, t)
		b = binary.BigEndian.AppendUint16(b, uint16(4+len(v)))
		b = append(b, v...)
	}
	tlv(0x0001, []byte(id))
	tlv(0x0003, []byte("Gi0/1"))
	tlv(0x0006, []byte(platform))
	binary.BigEndian.PutUint16(b[12:14], uint16(len(b)-14))
	return b
}

func lldpFrame(chassis, sysName string) []byte {
	b := []byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}
	b = append(b, testSrcMAC...)
	b = append(b, 0x88, 0xcc)
	tlv := func(t int, v []byte) {
		b = binary.BigEndian.AppendUint16(b, uint16(t<<9|len(v)))
		b = append(b, v...)
	}
	tlv(1, append([]byte{7}, chassis...))
	tlv(2, append([]byte{7}, "1"...))
	tlv(3, []byte{0, 120})
	tlv(5, []byte(sysName))
	tlv(0, nil)
	return b
}

func mcastFrame(t *testing.T, src, dst net.IP, proto layers.IPProtocol, l4 []gopacket.SerializableLayer) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: testSrcMAC, DstMAC: net.HardwareAddr{0x01, 0x00, 0x5e, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 255, Protocol: proto, SrcIP: src, DstIP: dst}
	buf := gopacket.NewSerializeBuffer()
	ls := append([]gopacket.SerializableLayer{eth, ip}, l4...)
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func hsrpFrame(t *testing.T, src net.IP, group, priority byte) []byte {
	payload := []byte{0, 0, 16, 3, 10, priority, group, 0, 'c', 'i', 's', 'c', 'o', 0, 0, 0, 192, 0, 2, 1}
	udp := &layers.UDP{SrcPort: 1985, DstPort: 1985}
	ip := net.IPv4(224, 0, 0, 2).To4()
	udp.SetNetworkLayerForChecksum(&layers.IPv4{SrcIP: src, DstIP: ip, Protocol: layers.IPProtocolUDP})
	return mcastFrame(t, src, ip, layers.IPProtocolUDP, []gopacket.SerializableLayer{udp, gopacket.Payload(payload)})
}

func vrrpFrame(t *testing.T, src net.IP, vrid, priority byte) []byte {
	payload := []byte{0x21, vrid, priority, 1, 0, 1, 0, 0, 192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0}
	return mcastFrame(t, src, net.IPv4(224, 0, 0, 18).To4(), layers.IPProtocolVRRP, []gopacket.SerializableLayer{gopacket.Payload(payload)})
}

// srcIP spreads n over the 192.0.2.0/24 documentation range.
func srcIP(n int) net.IP { return net.IPv4(192, 0, 2, byte(n)).To4() }

const flood = maxProtoEntries + 500

// A sender using a new key in each CDP, LLDP, HSRP or VRRP frame no longer
// grows one listen window past maxProtoEntries, and an entry already kept is
// still updated by a later frame once the window is full.
func TestReceiveEntriesBounded(t *testing.T) {
	cases := []struct {
		name   string
		frames [][]byte
		run    func(read func() ([]byte, error), stop chan struct{}) (n int, first string)
		want   string
	}{
		{
			name: "CDP",
			frames: func() [][]byte {
				var f [][]byte
				for i := 0; i < flood; i++ {
					f = append(f, cdpFrame(fmt.Sprintf("dev%d", i), "old"))
				}
				return append(f, cdpFrame("dev0", "new"))
			}(),
			run: func(read func() ([]byte, error), stop chan struct{}) (int, string) {
				e := receiveEntries(read, time.Now().Add(time.Minute), stop, parseCDPPacket, cdpKey)
				return len(e), e[0].DeviceID + "/" + e[0].Platform
			},
			want: "dev0/new",
		},
		{
			name: "LLDP",
			frames: func() [][]byte {
				var f [][]byte
				for i := 0; i < flood; i++ {
					f = append(f, lldpFrame(fmt.Sprintf("chassis%d", i), "old"))
				}
				return append(f, lldpFrame("chassis0", "new"))
			}(),
			run: func(read func() ([]byte, error), stop chan struct{}) (int, string) {
				e := receiveEntries(read, time.Now().Add(time.Minute), stop, parseLLDPPacket, lldpKey)
				return len(e), e[0].ChassisID + "/" + e[0].SysName
			},
			want: "chassis0/new",
		},
		{
			name: "HSRP",
			frames: func() [][]byte {
				var f [][]byte
				for i := 0; i < flood; i++ {
					f = append(f, hsrpFrame(t, srcIP(i%256), byte(i/256), 100))
				}
				return append(f, hsrpFrame(t, srcIP(0), 0, 200))
			}(),
			run: func(read func() ([]byte, error), stop chan struct{}) (int, string) {
				e := receiveEntries(read, time.Now().Add(time.Minute), stop, parseHSRPPacket, hsrpKey)
				return len(e), fmt.Sprintf("%s/%d", hsrpKey(e[0]), e[0].Priority)
			},
			want: "1-0-" + srcIP(0).String() + "/200",
		},
		{
			name: "VRRP",
			frames: func() [][]byte {
				var f [][]byte
				for i := 0; i < flood; i++ {
					f = append(f, vrrpFrame(t, srcIP(i/255), byte(1+i%255), 100))
				}
				return append(f, vrrpFrame(t, srcIP(0), 1, 200))
			}(),
			run: func(read func() ([]byte, error), stop chan struct{}) (int, string) {
				e := receiveEntries(read, time.Now().Add(time.Minute), stop, parseVRRPPacket, vrrpKey)
				return len(e), fmt.Sprintf("%s/%d", vrrpKey(e[0]), e[0].Priority)
			},
			want: "1-" + srcIP(0).String() + "/200",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			read, stop := feedFrames(c.frames)
			n, first := c.run(read, stop)
			if n != maxProtoEntries {
				t.Errorf("%d entries kept from %d distinct keys, want %d", n, flood, maxProtoEntries)
			}
			if first != c.want {
				t.Errorf("first entry %q, want %q (a known key not updated)", first, c.want)
			}
		})
	}
}

// Below the bound every distinct key is kept once and a repeat updates it.
func TestReceiveEntriesKeepsDistinctKeys(t *testing.T) {
	frames := [][]byte{cdpFrame("a", "old"), cdpFrame("b", "x"), cdpFrame("a", "new"), []byte{1, 2, 3}}
	read, stop := feedFrames(frames)
	e := receiveEntries(read, time.Now().Add(time.Minute), stop, parseCDPPacket, cdpKey)
	var got []string
	for _, x := range e {
		got = append(got, x.DeviceID+"/"+x.Platform)
	}
	if fmt.Sprint(got) != "[a/new b/x]" {
		t.Fatalf("entries %v, want [a/new b/x]", got)
	}
}
