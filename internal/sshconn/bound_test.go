package sshconn

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// floodHeap is how far the heap may grow over its size at the start of a
// flood test.
const floodHeap = 4 * maxOutput

// floodTimeout is the time Output is given in the flood tests.
const floodTimeout = 10 * time.Second

// watchHeap runs fn and reports its error, how long it took and how far
// the heap grew meanwhile. A run that outgrows floodHeap is stopped by
// closing c and fails the test.
func watchHeap(t *testing.T, c *ssh.Client, fn func() error) (error, time.Duration, uint64) {
	t.Helper()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	base := ms.HeapAlloc
	var peak uint64
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- fn() }()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			return err, time.Since(start), peak
		case <-tick.C:
		}
		runtime.ReadMemStats(&ms)
		if ms.HeapAlloc > base {
			peak = max(peak, ms.HeapAlloc-base)
		}
		if peak > floodHeap {
			_ = c.Close()
			<-done
			t.Fatalf("the heap grew %d MiB over its start in %s; the output has no bound",
				peak>>20, time.Since(start).Round(time.Millisecond))
		}
	}
}

// A command that writes without end fails once its output passes
// maxOutput, well before the timeout, with the heap kept near that size.
func TestOutputStopsAnEndlessOutput(t *testing.T) {
	_, c := connect(t)

	var out []byte
	err, took, peak := watchHeap(t, c, func() error {
		var err error
		out, err = Output(c, "flood", floodTimeout)
		return err
	})
	t.Logf("gave up after %s, heap peak %d MiB over start: %v", took.Round(time.Millisecond), peak>>20, err)
	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("got %v, want an error about too much output", err)
	}
	if out != nil {
		t.Errorf("got %d bytes of output with the error, want none", len(out))
	}
	if took > floodTimeout/2 {
		t.Errorf("gave up after %s, want well before the %s timeout", took, floodTimeout)
	}

	// The connection still works after a command was cut off.
	if out, err := Output(c, "uname -m", testTimeout); err != nil || string(out) != "x86_64\n" {
		t.Errorf("then got %q, %v, want x86_64", out, err)
	}
}

// Endless standard error is dropped past its first part, so the heap stays
// small until the timeout ends the command.
func TestOutputDropsAnEndlessStderr(t *testing.T) {
	_, c := connect(t)

	err, took, peak := watchHeap(t, c, func() error {
		_, err := Output(c, "flood-stderr", 2*time.Second)
		return err
	})
	t.Logf("gave up after %s, heap peak %d MiB over start: %v", took.Round(time.Millisecond), peak>>20, err)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("got %v, want os.ErrDeadlineExceeded", err)
	}
}

// Upload holds only the start of an endless standard error as well.
func TestUploadDropsAnEndlessStderr(t *testing.T) {
	_, c := connect(t)

	err, took, peak := watchHeap(t, c, func() error {
		return Upload(c, "/tmp/flood-stderr", 0o600, []byte("data"), 2*time.Second)
	})
	t.Logf("gave up after %s, heap peak %d MiB over start: %v", took.Round(time.Millisecond), peak>>20, err)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("got %v, want os.ErrDeadlineExceeded", err)
	}
}

// An output just under maxOutput comes back whole.
func TestOutputKeepsALargeOutput(t *testing.T) {
	_, c := connect(t)

	n := maxOutput - 1<<20
	out, err := Output(c, "big "+strconv.Itoa(n), floodTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, bigOutput(n)) {
		t.Errorf("got %d bytes that differ from the %d sent", len(out), n)
	}
}
