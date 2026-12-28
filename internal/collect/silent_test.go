package collect

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"net-finder/internal/sshtarget"
)

// freezeProxy passes connections on to addr. After freeze the connections
// open then carry nothing and are not closed, as with a target that lost
// power; connections made later pass as before (the target is back).
type freezeProxy struct {
	ln    net.Listener
	mu    sync.Mutex
	stops []*atomic.Bool
	conns atomic.Int32
}

func newFreezeProxy(t *testing.T, addr string) *freezeProxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &freezeProxy{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", addr)
			if err != nil {
				a.Close()
				continue
			}
			p.conns.Add(1)
			st := &atomic.Bool{}
			p.mu.Lock()
			p.stops = append(p.stops, st)
			p.mu.Unlock()
			cp := func(dst, src net.Conn) {
				buf := make([]byte, 32768)
				for {
					n, err := src.Read(buf)
					if st.Load() {
						if err != nil {
							return
						}
						continue
					}
					if n > 0 {
						dst.Write(buf[:n])
					}
					if err != nil {
						if err == io.EOF {
							dst.Close()
						}
						return
					}
				}
			}
			go cp(a, b)
			go cp(b, a)
		}
	}()
	return p
}

func (p *freezeProxy) freeze() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.stops {
		s.Store(true)
	}
}

// A target behind a jump host that goes silent without closing anything is
// connected to again, and not shown collecting for good.
func TestSilentTargetBehindJumpIsReconnected(t *testing.T) {
	jump, inner := newFakeHost(t, fakeLinux), newFakeHost(t, fakeLinux)
	inner.root, inner.aliveOnly = true, true
	p := newFreezeProxy(t, inner.addr)
	r := newRig(t)
	r.m.timing.silent = time.Second
	id := jumpRig(t, r, jump, inner, "127.0.0.1")
	port := p.ln.Addr().(*net.TCPAddr).Port
	jumps, _ := r.st.Jumps(id)
	if _, err := r.st.Update(id, sshtarget.Input{Name: "inner", Address: "127.0.0.1", Port: port, User: "ops", Password: testPassword, Kind: sshtarget.KindLinux, Enabled: true, Jumps: &jumps}); err != nil {
		t.Fatal(err)
	}
	if tg, _ := r.st.Get(id); tg.HostKey == "" {
		if err := r.st.SetPendingHostKey(id, inner.hostKey()); err != nil {
			t.Fatal(err)
		}
		r.approve(id, inner)
	}
	r.run()
	r.waitState(id, StateCollecting)
	// One that says it is alive is left alone past the limit.
	time.Sleep(1500 * time.Millisecond)
	if n := len(inner.snapshot().agentCmds); n != 1 {
		t.Fatalf("the collector of a live target was started %d times", n)
	}
	p.freeze()
	eventually(t, "the collector to be started again", func() bool { return len(inner.snapshot().agentCmds) == 2 }, nil)
	r.waitState(id, StateCollecting)
}
