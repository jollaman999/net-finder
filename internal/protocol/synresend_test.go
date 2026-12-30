package protocol

import (
	"syscall"
	"testing"
	"time"
)

// refuseSYNs makes the first n sends of every SYN fail with err (all of them
// when n < 0) and returns the counts of sends and of time waited.
func refuseSYNs(t *testing.T, n int, err error) (sends *int, waited *time.Duration) {
	t.Helper()
	oldSend, oldSleep := sendtoFn, synSleep
	t.Cleanup(func() { sendtoFn, synSleep = oldSend, oldSleep })
	sends, waited = new(int), new(time.Duration)
	tries := map[byte]int{}
	sendtoFn = func(_ int, seg []byte, _ int, _ syscall.Sockaddr) error {
		*sends++
		tries[seg[0]]++
		if n < 0 || tries[seg[0]] <= n {
			return err
		}
		return nil
	}
	synSleep = func(d time.Duration) { *waited += d }
	return sends, waited
}

// A SYN the kernel had no buffer for is sent again; one refused for another
// reason is not.
func TestSYNSentAgainWithoutBuffer(t *testing.T) {
	refuseSYNs(t, 2, syscall.ENOBUFS)
	var tally synSendTally
	for i := range 10 {
		tally.send(0, []byte{byte(i)}, nil)
	}
	if tally.sent != 10 || tally.failed != 0 {
		t.Errorf("%d of %d failed, want all sent", tally.failed, tally.sent)
	}

	sends, waited := refuseSYNs(t, -1, syscall.EPERM)
	tally = synSendTally{}
	tally.send(0, []byte{1}, nil)
	if tally.failed != 1 || *sends != 1 || *waited != 0 {
		t.Errorf("a SYN refused with EPERM: failed %d, sends %d, waited %v", tally.failed, *sends, *waited)
	}
}

// An interface that never has a buffer holds a pass up for a bounded time.
func TestSYNResendIsBounded(t *testing.T) {
	sends, waited := refuseSYNs(t, -1, syscall.ENOBUFS)
	var tally synSendTally
	const n = 100000
	for range n {
		tally.send(0, []byte{1}, nil)
	}
	if tally.failed != n || *waited > maxSynResendWait || *sends > n+n/2 {
		t.Errorf("failed %d of %d, sends %d, waited %v", tally.failed, n, *sends, *waited)
	}
}

// synLink stands in for the kernel's side of a send socket: SYNs of 768
// bytes, held for good when the host does not answer (up to 212992 bytes for
// each) and sent out at perMs a millisecond otherwise.
type synLink struct {
	buffer, held, queued int
	silent               map[byte]int
	perMs                int
	grown, most          int
}

func newSYNLink(t *testing.T, perMs, silent int) *synLink {
	t.Helper()
	l := &synLink{buffer: 2 * synBufferStep, perMs: perMs, silent: map[byte]int{}}
	for i := range silent {
		l.silent[byte(i)] = 0
	}
	oldSend, oldSleep, oldQueued, oldGrow := sendtoFn, synSleep, synQueuedFn, synGrowFn
	t.Cleanup(func() { sendtoFn, synSleep, synQueuedFn, synGrowFn = oldSend, oldSleep, oldQueued, oldGrow })
	sendtoFn = func(_ int, seg []byte, _ int, _ syscall.Sockaddr) error {
		const size = 768
		if l.held+l.queued+size > l.buffer {
			return syscall.ENOBUFS
		}
		if n, ok := l.silent[seg[0]]; !ok {
			l.queued += size
			l.most = max(l.most, l.queued)
		} else if n+size <= 212992 {
			l.silent[seg[0]] += size
			l.held += size
		}
		return nil
	}
	synSleep = func(d time.Duration) { l.queued = max(0, l.queued-int(d/time.Millisecond)*l.perMs*768) }
	synQueuedFn = func(int) (int, error) { return l.held + l.queued, nil }
	synGrowFn = func(int) { l.grown++; l.buffer += 2 * synBufferStep }
	return l
}

// Hosts that do not answer take no more of the send buffer than it grows by,
// and on a slow link it stays as it is, so the link's queue stays short.
func TestSendBufferGrowsOnlyForSilentHosts(t *testing.T) {
	for _, c := range []struct {
		name                 string
		perMs, silent        int
		fewestGrow, mostGrow int
	}{
		{"slow link", 2, 0, 0, 0},
		{"three silent hosts", 100, 3, 1, 2},
		{"all but one silent", 100, 127, 63, 64},
		{"silent hosts on a slow link", 2, 5, 2, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newSYNLink(t, c.perMs, c.silent)
			var tally synSendTally
			for range 1000 {
				for h := range 128 {
					tally.send(0, []byte{byte(h)}, nil)
				}
			}
			if tally.failed != 0 {
				t.Errorf("%d of %d SYNs refused, want 0", tally.failed, tally.sent)
			}
			if l.grown < c.fewestGrow || l.grown > c.mostGrow {
				t.Errorf("the send buffer grew %d times, want %d to %d", l.grown, c.fewestGrow, c.mostGrow)
			}
			if limit := 4 * synBufferStep; l.most > limit {
				t.Errorf("%d bytes queued on the link, want %d at most", l.most, limit)
			}
			if limit := time.Duration(c.mostGrow) * 2 * synStallWait; tally.waited > limit {
				t.Errorf("waited %v while nothing went out, want %v at most", tally.waited, limit)
			}
		})
	}
}
