package netutil

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// neighborIdle is how long an entry stays after its last holder let go of it.
// The other end of a connection closed just before may still send to us, and
// the kernel would have to ask for it to answer.
const neighborIdle = 2 * time.Second

// ownNeighbor is an entry FillNeighbors has added.
type ownNeighbor struct {
	mac     net.HardwareAddr
	ifindex int
}

var (
	neighborMu sync.Mutex
	// By address: the entries added, the number of holders, and when the
	// entry was added or the last holder let go.
	ownNeighbors  = make(map[string]ownNeighbor)
	neighborHolds = make(map[string]int)
	neighborFreed = make(map[string]time.Time)
)

// HoldNeighbors keeps DropIdleNeighbors from dropping the entries of ips
// until the returned function is called.
func HoldNeighbors(ips ...net.IP) (release func()) {
	keys := make([]string, len(ips))
	neighborMu.Lock()
	defer neighborMu.Unlock()
	for i, ip := range ips {
		keys[i] = ip.String()
		neighborHolds[keys[i]]++
	}
	return sync.OnceFunc(func() {
		neighborMu.Lock()
		defer neighborMu.Unlock()
		for _, key := range keys {
			if neighborHolds[key]--; neighborHolds[key] > 0 {
				continue
			}
			delete(neighborHolds, key)
			if _, own := ownNeighbors[key]; own {
				neighborFreed[key] = timeNow()
			}
		}
	})
}

func noteOwnNeighbor(ip net.IP, mac net.HardwareAddr, ifindex int) {
	neighborMu.Lock()
	defer neighborMu.Unlock()
	ownNeighbors[ip.String()] = ownNeighbor{mac, ifindex}
	neighborFreed[ip.String()] = timeNow()
}

func forgetOwnNeighbors() {
	neighborMu.Lock()
	defer neighborMu.Unlock()
	clear(ownNeighbors)
	clear(neighborFreed)
}

// DropIdleNeighbors takes the entries FillNeighbors has added and nothing
// holds any more, those of keep aside, out of the kernel's neighbour table
// and returns how many there were. They would not lapse: the re-check asks
// every host over ARP, and the kernel takes each answer as a reason to keep
// the entry for up to 45 seconds more. An entry that is not as it was added,
// at another MAC or made permanent, is somebody else's by now and stays.
func DropIdleNeighbors(keep []net.IP) int {
	kept := make(map[string]bool, len(keep))
	for _, ip := range keep {
		kept[ip.String()] = true
	}
	neighborMu.Lock()
	defer neighborMu.Unlock()
	idle := make(map[int][]string) // by interface
	now := timeNow()
	for key, own := range ownNeighbors {
		if !kept[key] && neighborHolds[key] == 0 && now.Sub(neighborFreed[key]) >= neighborIdle {
			idle[own.ifindex] = append(idle[own.ifindex], key)
		}
	}
	dropped := 0
	for ifindex, keys := range idle {
		table, err := neighborTable(ifindex)
		if err != nil {
			continue
		}
		for _, key := range keys {
			e, own := table[key], ownNeighbors[key]
			delete(ownNeighbors, key)
			delete(neighborFreed, key)
			if e.state&(unix.NUD_REACHABLE|unix.NUD_STALE|unix.NUD_DELAY|unix.NUD_PROBE) == 0 || !bytes.Equal(e.mac, own.mac) {
				continue
			}
			if dropNeighbor(net.ParseIP(key), ifindex) == nil {
				dropped++
			}
		}
	}
	return dropped
}

// deleteNeighbor takes the entry of ip out of the neighbour table.
func deleteNeighbor(ip net.IP, ifindex int) error {
	return neighborChange(neighborRequest(unix.RTM_DELNEIGH, 0, ip, nil, ifindex))
}

// lastingNeighbors returns those of held, of a neighbour dump, that do not
// lapse by themselves: the kernel has had answers from them well after it
// last had something to send to them that it had to look the entry up for.
// The re-check does that to every host it asks, and so does a connection in
// steady use.
func lastingNeighbors(msgs []syscall.NetlinkMessage, held map[string]bool) map[string]bool {
	lasting := make(map[string]bool)
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWNEIGH || len(m.Data) < unix.SizeofNdMsg ||
			binary.NativeEndian.Uint16(m.Data[8:])&unix.NUD_REACHABLE == 0 {
			continue
		}
		var ip string
		var confirmed, used uint32
		for _, a := range parseAttrs(m.Data[unix.SizeofNdMsg:]) {
			switch {
			case a.typ == unix.NDA_DST:
				ip = gatewayIP(a.val)
			case a.typ == unix.NDA_CACHEINFO && len(a.val) >= 16:
				confirmed = binary.NativeEndian.Uint32(a.val)
				used = binary.NativeEndian.Uint32(a.val[4:])
			}
		}
		if held[ip] && used > confirmed && used-confirmed > neighborRevived {
			lasting[ip] = true
		}
	}
	return lasting
}
