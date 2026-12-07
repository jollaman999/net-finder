package scanner

import (
	"bytes"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"net-finder/internal/logx"
	"net-finder/internal/models"
	"net-finder/internal/protocol"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) lines() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), "\n")
}

// With an interface that cannot be opened (gone, or no CAP_NET_RAW) every
// capture fails at once. The loops must back off instead of spinning and
// logging the same error thousands of times a second.
func TestBackgroundLoopsBackOffOnCaptureFailure(t *testing.T) {
	var buf lockedBuf
	logx.SetOutput(&buf)
	defer logx.SetOutput(os.Stderr)

	iface := &net.Interface{Name: "nf-gone0", Index: 999999}
	s := NewScanner(iface, net.IPv4(192, 0, 2, 2), nil, nil, net.HardwareAddr{2, 0, 0, 0, 0, 1}, nil, nil, models.IPModeIPv4, nil)
	s.arpResult = protocol.NewARPResult()
	bg := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); s.backgroundProtocolListeners(0, bg) }()
	go func() { defer wg.Done(); s.backgroundARPMonitor(0, bg) }()
	time.Sleep(2 * time.Second)
	close(bg)
	wg.Wait()

	if n := buf.lines(); n > 20 {
		t.Fatalf("%d log lines in 2s, want a handful:\n%.600s", n, buf.b.String())
	}
}
