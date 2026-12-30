package protocol

import (
	"fmt"
	"net"
	"strings"
	"time"

	"net-finder/internal/models"
	"net-finder/internal/netutil"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ListenLLDP listens for LLDP frames on the given interface
func ListenLLDP(ifaceName string, duration time.Duration, stopCh <-chan struct{}) ([]models.LLDPNeighbor, error) {
	sock, err := netutil.NewRawSocket(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("failed to open LLDP socket: %v", err)
	}
	defer sock.Close()

	if err := sock.SetBPFFilter(netutil.BPFFilterLLDP()); err != nil {
		return nil, fmt.Errorf("failed to set LLDP BPF filter: %v", err)
	}

	entries := receiveEntries(sock.ReadPacket, time.Now().Add(duration), stopCh, parseLLDPPacket, lldpKey)
	return entries, nil
}

// lldpKey is the key under which an LLDP entry is kept once per window.
func lldpKey(entry models.LLDPNeighbor) string {
	return entry.ChassisID + "-" + entry.PortID
}

func parseLLDPPacket(packet gopacket.Packet) (models.LLDPNeighbor, bool) {
	var entry models.LLDPNeighbor

	// Get source MAC
	ethLayer := packet.Layer(layers.LayerTypeEthernet)
	if ethLayer != nil {
		eth := ethLayer.(*layers.Ethernet)
		entry.SourceMAC = eth.SrcMAC.String()
	}

	entry.Timestamp = time.Now().Format("2006-01-02 15:04:05")

	// Parse LLDP base layer
	lldpLayer := packet.Layer(layers.LayerTypeLinkLayerDiscovery)
	if lldpLayer == nil {
		return entry, false
	}
	lldp := lldpLayer.(*layers.LinkLayerDiscovery)

	entry.ChassisID = formatLLDPChassisID(lldp.ChassisID)
	entry.PortID = formatLLDPPortID(lldp.PortID)
	entry.TTL = int(lldp.TTL)

	// Parse LLDP info layer for additional TLVs
	lldpInfoLayer := packet.Layer(layers.LayerTypeLinkLayerDiscoveryInfo)
	if lldpInfoLayer != nil {
		info := lldpInfoLayer.(*layers.LinkLayerDiscoveryInfo)
		entry.SysName = info.SysName
		entry.SysDesc = info.SysDescription

		if len(info.MgmtAddress.Address) > 0 {
			switch info.MgmtAddress.Subtype {
			case layers.IANAAddressFamilyIPV4:
				entry.MgmtAddr = net.IP(info.MgmtAddress.Address).String()
			case layers.IANAAddressFamilyIPV6:
				entry.MgmtAddr = net.IP(info.MgmtAddress.Address).String()
			default:
				entry.MgmtAddr = fmt.Sprintf("%x", info.MgmtAddress.Address)
			}
		}
	}

	return entry, entry.ChassisID != ""
}

// formatLLDPNetworkAddr formats a chassis or port ID of the network address
// subtype: a byte with the IANA address family, then the address. Four bytes
// without a family are read as IPv4, and what is no known address is shown as
// text or, when it is not printable, as hex.
func formatLLDPNetworkAddr(id []byte) string {
	if len(id) == net.IPv4len {
		return net.IP(id).String()
	}
	if len(id) > 1 {
		family, addr := layers.IANAAddressFamily(id[0]), id[1:]
		switch {
		case family == layers.IANAAddressFamilyIPV4 && len(addr) == net.IPv4len,
			family == layers.IANAAddressFamilyIPV6 && len(addr) == net.IPv6len:
			return net.IP(addr).String()
		case family == layers.IANAAddressFamily802 && len(addr) == 6:
			return net.HardwareAddr(addr).String()
		}
	}
	for _, c := range id {
		if c < 0x20 || c > 0x7e {
			return fmt.Sprintf("%x", id)
		}
	}
	return strings.TrimSpace(string(id))
}

func formatLLDPChassisID(id layers.LLDPChassisID) string {
	switch id.Subtype {
	case layers.LLDPChassisIDSubTypeMACAddr:
		if len(id.ID) == 6 {
			return net.HardwareAddr(id.ID).String()
		}
	case layers.LLDPChassisIDSubTypeNetworkAddr:
		return formatLLDPNetworkAddr(id.ID)
	case layers.LLDPChassisIDSubTypeLocal, layers.LLDPChassisIDSubTypeChassisComp:
		return strings.TrimSpace(string(id.ID))
	}
	if len(id.ID) > 0 {
		return strings.TrimSpace(string(id.ID))
	}
	return ""
}

func formatLLDPPortID(id layers.LLDPPortID) string {
	switch id.Subtype {
	case layers.LLDPPortIDSubtypeMACAddr:
		if len(id.ID) == 6 {
			return net.HardwareAddr(id.ID).String()
		}
	case layers.LLDPPortIDSubtypeNetworkAddr:
		return formatLLDPNetworkAddr(id.ID)
	case layers.LLDPPortIDSubtypeIfaceName, layers.LLDPPortIDSubtypeLocal:
		return strings.TrimSpace(string(id.ID))
	}
	if len(id.ID) > 0 {
		return strings.TrimSpace(string(id.ID))
	}
	return ""
}
