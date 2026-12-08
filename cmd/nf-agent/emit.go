package main

import (
	"fmt"
	"io"
	"sync"
	"time"

	"net-finder/internal/agentproto"
)

// resendAfter is how long a host already reported goes before it is
// reported again. net-finder drops a host it has not heard of from a
// target for a while, so one still there has to be told of again.
const resendAfter = 10 * time.Minute

// maxHeld is how many error events are kept while no Config has come.
const maxHeld = 16

// emitter writes events, one line each. Until start is called it writes
// only the hello and keeps errors back. A host already reported with the
// same address, MAC, name and interface is not reported again within
// resendAfter.
type emitter struct {
	mu    sync.Mutex
	w     io.Writer
	ready bool
	ended bool
	held  []agentproto.Event
	seen  map[string]time.Time
	now   func() time.Time
}

func newEmitter(w io.Writer) *emitter {
	return &emitter{w: w, seen: map[string]time.Time{}, now: time.Now}
}

func (e *emitter) write(ev agentproto.Event) {
	// A write that fails means net-finder is gone; the program ends when
	// its standard input closes.
	_ = agentproto.Write(e.w, ev)
}

// send writes ev, or keeps it back when it is an error and no Config has
// come. Anything else before the Config but the hello is dropped.
func (e *emitter) send(ev agentproto.Event) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ended {
		return
	}
	if !e.ready && ev.Type != agentproto.TypeHello {
		if ev.Type == agentproto.TypeError && len(e.held) < maxHeld {
			e.held = append(e.held, ev)
		}
		return
	}
	e.write(ev)
}

// start lets events out and writes the errors kept back.
func (e *emitter) start() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ready {
		return
	}
	e.ready = true
	for _, ev := range e.held {
		e.write(ev)
	}
	e.held = nil
}

func (e *emitter) errorf(format string, args ...any) {
	e.send(agentproto.Event{Type: agentproto.TypeError, Message: fmt.Sprintf(format, args...)})
}

// host writes h unless it went out within resendAfter. It reports whether
// it wrote it.
func (e *emitter) host(h agentproto.Host) bool {
	key := h.IP + "|" + h.MAC + "|" + h.Name + "|" + h.Iface
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.ready || e.ended {
		return false
	}
	now := e.now()
	if t, ok := e.seen[key]; ok && now.Sub(t) < resendAfter {
		return false
	}
	e.seen[key] = now
	e.write(agentproto.Event{Type: agentproto.TypeHost, Host: &h})
	return true
}

// alive writes an alive event, which says the program is still there when
// it has no new host to tell. Like everything but the hello it waits for
// the Config, and nothing goes after done.
func (e *emitter) alive() {
	e.send(agentproto.Event{Type: agentproto.TypeAlive})
}

// finish writes the done event; nothing is written after it.
func (e *emitter) finish() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ended {
		return
	}
	e.ended = true
	e.write(agentproto.Event{Type: agentproto.TypeDone})
}

// prune forgets hosts reported longer than resendAfter ago.
func (e *emitter) prune() {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for k, t := range e.seen {
		if now.Sub(t) >= resendAfter {
			delete(e.seen, k)
		}
	}
}
