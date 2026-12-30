package netutil

import (
	"bytes"
	"net"
	"sync"
	"time"
)

// heardFor is how long a MAC heard over ARP may stand in for an ARP request
// of the kernel. The re-check asks every host of the list again well within
// it, at the default -arp-rate up to about 1,000 of them.
const heardFor = 3 * time.Minute

// maxHeard bounds the addresses kept. Frames may carry any sender address.
const maxHeard = 1 << 17

type heardMAC struct {
	mac   net.HardwareAddr
	at    time.Time
	other time.Time // when the MAC last changed
}

var (
	heardMu sync.Mutex
	heard   = make(map[[4]byte]heardMAC)
	timeNow = time.Now // replaced in tests
)

// HeardMAC records that ip was heard at mac over ARP on the scan interface.
func HeardMAC(ip net.IP, mac net.HardwareAddr) {
	ip4 := ip.To4()
	if ip4 == nil || len(mac) != 6 || mac[0]&1 != 0 || bytes.Equal(mac, make([]byte, 6)) {
		return
	}
	now := timeNow()
	key := [4]byte(ip4)
	heardMu.Lock()
	defer heardMu.Unlock()
	h, known := heard[key]
	if !known && len(heard) >= maxHeard {
		for k, old := range heard {
			if now.Sub(old.at) >= heardFor {
				delete(heard, k)
			}
		}
		if len(heard) >= maxHeard {
			return
		}
	}
	h.at = now
	if !bytes.Equal(h.mac, mac) {
		if known {
			h.other = now
		}
		h.mac = bytes.Clone(mac)
	}
	heard[key] = h
}

// Heard reports whether ip was heard within heardFor, at any MAC.
func Heard(ip net.IP) bool {
	h, ok := heardAt(ip)
	return ok && timeNow().Sub(h.at) < heardFor
}

// soleMAC returns the MAC ip was heard at within heardFor, or nil when it was
// not, or at more than one: which device the kernel reaches there is for the
// kernel to find out.
func soleMAC(ip net.IP) net.HardwareAddr {
	h, ok := heardAt(ip)
	now := timeNow()
	if !ok || now.Sub(h.at) >= heardFor || !h.other.IsZero() && now.Sub(h.other) < heardFor {
		return nil
	}
	return h.mac
}

func heardAt(ip net.IP) (heardMAC, bool) {
	ip4 := ip.To4()
	if ip4 == nil {
		return heardMAC{}, false
	}
	heardMu.Lock()
	defer heardMu.Unlock()
	h, ok := heard[[4]byte(ip4)]
	return h, ok
}

// forgetHeard drops all of it: the interface may be on another link now.
func forgetHeard() {
	heardMu.Lock()
	defer heardMu.Unlock()
	clear(heard)
}
