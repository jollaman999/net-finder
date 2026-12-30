package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"net-finder/internal/sshtarget"
)

// stallProxy passes connections on to a host. Once stalled reports true it
// reads nothing more from the client of the first connection and closes
// nothing, as a server that hangs, until release is closed. The other
// direction and later connections keep passing.
type stallProxy struct {
	port    int
	conns   atomic.Int32
	release chan struct{}
}

func newStallProxy(t *testing.T, addr string, stalled func() bool) *stallProxy {
	t.Helper()
	// The segment size of an Ethernet link instead of loopback's 64K, so
	// that the send buffer of the client starts as small as towards a real
	// server.
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		err := rc.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, 1460)
		})
		return errors.Join(err, serr)
	}}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &stallProxy{port: ln.Addr().(*net.TCPAddr).Port, release: make(chan struct{})}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			down, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", addr)
			if err != nil {
				down.Close()
				continue
			}
			first := p.conns.Add(1) == 1
			go func() {
				_, _ = io.Copy(down, up)
				down.Close()
			}()
			go func() {
				defer up.Close()
				b := make([]byte, 4096)
				for {
					n, err := down.Read(b)
					if err != nil {
						return
					}
					if first && stalled() {
						<-p.release
					}
					if _, err := up.Write(b[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return p
}

// addVia stores a target for h that is reached through p.
func (r *rig) addVia(p *stallProxy, h *fakeHost) uint {
	r.t.Helper()
	tg, err := r.st.Create(sshtarget.Input{Name: "stalling", Address: "127.0.0.1", Port: p.port, User: "ops",
		Password: testPassword, Kind: sshtarget.KindLinux, Enabled: true})
	if err != nil {
		r.t.Fatal(err)
	}
	r.approve(tg.ID, h)
	return tg.ID
}

// wantOneLive lets the stalled connection of p go on and checks that the
// client had closed it, with the new one still up.
func wantOneLive(t *testing.T, p *stallProxy, h *fakeHost) {
	t.Helper()
	if n := h.snapshot().live; n != 2 {
		t.Errorf("%d connections before the stalled one goes on, want 2", n)
	}
	close(p.release)
	eventually(t, "the stalled connection to end", func() bool { return h.snapshot().live == 1 }, nil)
	if n := p.conns.Load(); n != 2 {
		t.Errorf("%d connections were made, want 2", n)
	}
}

// A target that stops reading while nf-agent is copied to it is given up on
// at the upload timeout, and connected to again.
func TestStalledUploadIsReconnected(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	h.root = true
	program := bytes.Repeat([]byte("nf-agent"), 3<<17) // 3 MiB
	p := newStallProxy(t, h.addr, func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		for _, cmd := range h.execs {
			if strings.HasPrefix(cmd, "umask 077; cat > ") {
				return true
			}
		}
		return false
	})
	r := newRig(t)
	r.m.timing.upload = 2 * time.Second
	r.m.agentFor = func(string) ([]byte, string, bool) { return program, "amd64", true }
	id := r.addVia(p, h)
	r.run()
	r.waitState(id, StateCollecting)

	s := h.snapshot()
	if len(s.agentCmds) != 1 {
		t.Fatalf("nf-agent was started %d times, want once", len(s.agentCmds))
	}
	path := strings.Trim(s.agentCmds[0], "'")
	if !bytes.Equal(s.uploads[path], program) {
		t.Errorf("nf-agent ran from a copy of %d bytes that differs from the %d sent", len(s.uploads[path]), len(program))
	}
	wantOneLive(t, p, h)
}

// A target that stops reading what it is sent while nf-agent still says it
// is alive is connected to again.
func TestStalledSettingsAreReconnected(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	h.root, h.aliveOnly = true, true
	var stall atomic.Bool
	p := newStallProxy(t, h.addr, stall.Load)
	r := newRig(t)
	r.m.timing.command = time.Second
	id := r.addVia(p, h)
	r.run()
	r.waitState(id, StateCollecting)
	eventually(t, "the first settings", func() bool { return len(h.snapshot().configs) == 1 }, nil)
	stall.Store(true)

	// Each list is close to the longest line the protocol takes.
	n := 0
	eventually(t, "the collector to be started again", func() bool {
		n++
		r.setExclude([]string{fmt.Sprintf("# %d %s", n, strings.Repeat("x", 900<<10))})
		time.Sleep(50 * time.Millisecond)
		return len(h.snapshot().agentCmds) == 2
	}, nil)
	r.setExclude(nil)
	r.waitState(id, StateCollecting)
	wantOneLive(t, p, h)
}

// An nf-agent whose output ends while its session never does is given up on,
// and the target connected to again.
func TestSessionThatNeverEndsIsReconnected(t *testing.T) {
	h := newFakeHost(t, fakeLinux)
	h.root, h.neverEnds = true, 1
	r := newRig(t)
	r.m.timing.command = time.Second
	id := r.add("lin", h, sshtarget.KindLinux, true)
	r.run()
	eventually(t, "the collector to be started again", func() bool { return len(h.snapshot().agentCmds) == 2 }, nil)
	r.waitState(id, StateCollecting)
	eventually(t, "the first connection to end", func() bool { return h.snapshot().live == 1 }, nil)
}
