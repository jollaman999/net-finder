package protocol

import (
	"syscall"
	"testing"
)

// Without IP_RECVERR a SYN the interface's queue dropped counts as sent.
func TestIPv4SendSocketReportsDrops(t *testing.T) {
	fd, err := openRawSend(syscall.AF_INET, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}})
	if err != nil {
		t.Skipf("no raw socket: %v", err)
	}
	defer syscall.Close(fd)
	if v, err := syscall.GetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_RECVERR); err != nil || v != 1 {
		t.Errorf("IP_RECVERR = %d, %v, want 1", v, err)
	}
}
