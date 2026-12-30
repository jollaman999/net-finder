package protocol

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/netutil"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"golang.org/x/net/bpf"
)

// ListenVRRP listens for VRRP packets on the given interface
func ListenVRRP(ifaceName string, duration time.Duration, stopCh <-chan struct{}, mode ...models.IPMode) ([]models.VRRPEntry, error) {
	sock, err := netutil.NewRawSocket(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("failed to open VRRP socket: %v", err)
	}
	defer sock.Close()

	ipMode := models.IPModeBoth
	if len(mode) > 0 {
		ipMode = mode[0]
	}
	var bpfFilter []bpf.RawInstruction
	switch ipMode {
	case models.IPModeIPv4:
		bpfFilter = netutil.BPFFilterVRRP()
	case models.IPModeIPv6:
		bpfFilter = netutil.BPFFilterVRRPv6()
	default:
		bpfFilter = netutil.BPFFilterVRRPDual()
	}
	if err := sock.SetBPFFilter(bpfFilter); err != nil {
		return nil, fmt.Errorf("failed to set VRRP BPF filter: %v", err)
	}

	entries := receiveEntries(sock.ReadPacket, time.Now().Add(duration), stopCh, parseVRRPPacket, vrrpKey)
	return entries, nil
}

// vrrpKey is the key under which a VRRP entry is kept once per window.
func vrrpKey(entry models.VRRPEntry) string {
	return fmt.Sprintf("%d-%s", entry.RouterID, entry.SourceIP)
}

// parseVRRPPacket reads a VRRP v2 (RFC 3768) or v3 (RFC 5798) advertisement
// from the IP payload. The VRRP layer of gopacket is not used: it reads v2
// only, so it splits IPv6 addresses into groups of 4 bytes and takes half of
// the v3 interval.
func parseVRRPPacket(packet gopacket.Packet) (models.VRRPEntry, bool) {
	var entry models.VRRPEntry
	var payload []byte
	ipSize := net.IPv4len

	if ip, ok := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok {
		payload = ip.Payload
		entry.SourceIP = ip.SrcIP.String()
	} else if ip6, ok := packet.Layer(layers.LayerTypeIPv6).(*layers.IPv6); ok {
		payload = ip6.Payload
		entry.SourceIP = ip6.SrcIP.String()
		ipSize = net.IPv6len
	} else {
		return entry, false
	}

	if len(payload) < 8 {
		return entry, false
	}

	entry.Version = int(payload[0] >> 4)
	vrrpType := int(payload[0] & 0x0f)

	// VRRP version must be 2 or 3, type must be 1 (Advertisement)
	if (entry.Version != 2 && entry.Version != 3) || vrrpType != 1 {
		return entry, false
	}

	entry.RouterID = int(payload[1])
	entry.Priority = int(payload[2])
	countIPs := int(payload[3])

	if countIPs == 0 || 8+countIPs*ipSize > len(payload) {
		return entry, false
	}

	if entry.Version == 3 {
		// 4 reserved bits, then 12 bits of hundredths of a second
		entry.AdverIntMs = int64(binary.BigEndian.Uint16(payload[4:6])&0x0fff) * 10
	} else {
		// authentication type, then the interval in seconds
		entry.AdverIntMs = int64(payload[5]) * 1000
	}
	entry.AdverInt = int(entry.AdverIntMs / 1000)

	for i := range countIPs {
		offset := 8 + i*ipSize
		entry.IPAddresses = append(entry.IPAddresses, net.IP(payload[offset:offset+ipSize]).String())
	}

	ethLayer := packet.Layer(layers.LayerTypeEthernet)
	if ethLayer != nil {
		eth := ethLayer.(*layers.Ethernet)
		entry.SourceMAC = eth.SrcMAC.String()
	}

	entry.Timestamp = time.Now().Format("2006-01-02 15:04:05")
	return entry, entry.RouterID > 0
}
