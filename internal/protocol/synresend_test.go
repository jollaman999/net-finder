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
