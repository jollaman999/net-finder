package protocol

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/netutil"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/net/bpf"
)

// HSRP v1 state names
var hsrpStateNames = map[byte]string{
	0:  "Initial",
	1:  "Learn",
	2:  "Listen",
	4:  "Speak",
	8:  "Standby",
	16: "Active",
}

// HSRP v2 numbers the states one by one instead of using bits.
var hsrp2StateNames = map[byte]string{
	1: "Initial",
	2: "Learn",
	3: "Listen",
	4: "Speak",
	5: "Standby",
	6: "Active",
}

func hsrpStateName(names map[byte]string, state byte) string {
	if name, ok := names[state]; ok {
		return name
	}
	return fmt.Sprintf("Unknown(%d)", state)
}

// The HSRP v2 group state TLV: its type and the length of its value.
const (
	hsrp2GroupState    = 1
	hsrp2GroupStateLen = 40
)

// ListenHSRP listens for HSRP packets on the given interface
func ListenHSRP(ifaceName string, duration time.Duration, stopCh <-chan struct{}, mode ...models.IPMode) ([]models.HSRPEntry, error) {
	sock, err := netutil.NewRawSocket(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("failed to open HSRP socket: %v", err)
	}
	defer sock.Close()

	ipMode := models.IPModeBoth
	if len(mode) > 0 {
		ipMode = mode[0]
	}
	var bpfFilter []bpf.RawInstruction
	switch ipMode {
	case models.IPModeIPv4:
		bpfFilter = netutil.BPFFilterHSRP()
	case models.IPModeIPv6:
		bpfFilter = netutil.BPFFilterHSRPv6()
	default:
		bpfFilter = netutil.BPFFilterHSRPDual()
	}
	if err := sock.SetBPFFilter(bpfFilter); err != nil {
		return nil, fmt.Errorf("failed to set HSRP BPF filter: %v", err)
	}

	entries := receiveEntries(sock.ReadPacket, time.Now().Add(duration), stopCh, parseHSRPPacket, hsrpKey)
	return entries, nil
}

// hsrpKey is the key under which an HSRP entry is kept once per window.
func hsrpKey(entry models.HSRPEntry) string {
	return fmt.Sprintf("%d-%d-%s", entry.Version, entry.Group, entry.SourceIP)
}

func parseHSRPPacket(packet gopacket.Packet) (models.HSRPEntry, bool) {
	var entry models.HSRPEntry

	// Get source IP and validate destination is HSRP multicast
	ipLayer := packet.Layer(layers.LayerTypeIPv4)
	if ipLayer != nil {
		ip := ipLayer.(*layers.IPv4)
		entry.SourceIP = ip.SrcIP.String()
		dst := ip.DstIP.String()
		// HSRP v1 uses 224.0.0.2, v2 uses 224.0.0.102
		if dst != "224.0.0.2" && dst != "224.0.0.102" {
			return entry, false
		}
	} else {
		ip6Layer := packet.Layer(layers.LayerTypeIPv6)
		if ip6Layer == nil {
			return entry, false
		}
		ip6 := ip6Layer.(*layers.IPv6)
		entry.SourceIP = ip6.SrcIP.String()
		// HSRP v2 over IPv6 uses ff02::66
		if ip6.DstIP.String() != "ff02::66" {
			return entry, false
		}
	}

	// Get source MAC
	ethLayer := packet.Layer(layers.LayerTypeEthernet)
	if ethLayer != nil {
		eth := ethLayer.(*layers.Ethernet)
		entry.SourceMAC = eth.SrcMAC.String()
	}

	// Get UDP payload
	udpLayer := packet.Layer(layers.LayerTypeUDP)
	if udpLayer == nil {
		return entry, false
	}
	payload := udpLayer.(*layers.UDP).Payload
	if len(payload) < 1 {
		return entry, false
	}

	entry.Timestamp = time.Now().Format("2006-01-02 15:04:05")

	// Determine HSRP version
	if payload[0] == 0x00 {
		// HSRP v1 - fixed 20-byte format
		return parseHSRPv1(payload, entry)
	}
	// HSRP v2 - TLV format, the first byte is the type of the first TLV
	return parseHSRPv2(payload, entry)
}

func parseHSRPv1(data []byte, entry models.HSRPEntry) (models.HSRPEntry, bool) {
	if len(data) < 20 {
		return entry, false
	}

	entry.Version = 1
	// byte 0: version (0x00)
	// byte 1: opcode (0=Hello, 1=Coup, 2=Resign)
	opcode := data[1]
	if opcode > 2 {
		return entry, false
	}
	// byte 2: state
	entry.State = hsrpStateName(hsrpStateNames, data[2])

	// byte 3: hello time
	entry.HelloTime = int(data[3])
	// byte 4: hold time
	entry.HoldTime = int(data[4])
	entry.HelloTimeMs = int64(entry.HelloTime) * 1000
	entry.HoldTimeMs = int64(entry.HoldTime) * 1000
	// byte 5: priority
	entry.Priority = int(data[5])
	// byte 6: group
	entry.Group = int(data[6])

	// bytes 8-11: auth (skip)
	// bytes 12-15: virtual IP
	if len(data) >= 20 {
		entry.VirtualIP = net.IP(data[16:20]).String()
	}

	return entry, true
}

// parseHSRPv2 reads the first group state TLV of an HSRP v2 message. Each TLV
// is a type byte, a length byte and that many bytes of value. The interface
// state and authentication TLVs are skipped.
func parseHSRPv2(data []byte, entry models.HSRPEntry) (models.HSRPEntry, bool) {
	for len(data) >= 2 {
		tlvType, tlvLen := data[0], int(data[1])
		if 2+tlvLen > len(data) {
			break
		}
		value := data[2 : 2+tlvLen]
		data = data[2+tlvLen:]
		if tlvType == hsrp2GroupState && fillHSRPv2(value, &entry) {
			return entry, true
		}
	}
	return entry, false
}

// fillHSRPv2 fills entry from the value of a group state TLV and reports
// whether the value is one:
//
//	byte 0: version (2)
//	byte 1: opcode (0=Hello, 1=Coup, 2=Resign)
//	byte 2: state
//	byte 3: IP version of the virtual IP (4 or 6)
//	bytes 4-5: group
//	bytes 6-11: identifier (a MAC of the sender)
//	bytes 12-15: priority
//	bytes 16-19: hello time in milliseconds
//	bytes 20-23: hold time in milliseconds
//	bytes 24-39: virtual IP, an IPv4 one in the first 4 bytes
func fillHSRPv2(v []byte, entry *models.HSRPEntry) bool {
	if len(v) < hsrp2GroupStateLen || v[0] != 2 || v[1] > 2 {
		return false
	}
	switch v[3] {
	case 4:
		entry.VirtualIP = net.IP(v[24:28]).String()
	case 6:
		entry.VirtualIP = net.IP(v[24:40]).String()
	default:
		return false
	}
	entry.Version = 2
	entry.State = hsrpStateName(hsrp2StateNames, v[2])
	entry.Group = int(binary.BigEndian.Uint16(v[4:6]))
	entry.Priority = int(min(binary.BigEndian.Uint32(v[12:16]), math.MaxInt32))
	entry.HelloTimeMs = int64(binary.BigEndian.Uint32(v[16:20]))
	entry.HoldTimeMs = int64(binary.BigEndian.Uint32(v[20:24]))
	entry.HelloTime = int(entry.HelloTimeMs / 1000)
	entry.HoldTime = int(entry.HoldTimeMs / 1000)
	return true
}
