package netdev

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// floodTimeout is the quiet time the flood tests give a session. It is kept
// well above the pauses a loaded machine puts between reads so that the
// size bound is what ends a flood. A flood ended by the quiet time fails
// the test.
const floodTimeout = 10 * time.Second

// dripTimeout is the quiet time the drip tests give a session. Their
// devices send something more often than that, so only the total time
// bound can end a wait.
const dripTimeout = 200 * time.Millisecond

// floodWall is how long a flood test waits for the session to give up
// before it calls the session stuck. The floods end in under 2 seconds and
// the drips at their 2 second bound, with 16 busy processes on 8 cores.
const floodWall = 60 * time.Second

// floodHeap is how far the heap may grow over its size at the start of a
// flood test: the output held, up to twice maxOutput while appending to it
// doubles its array, what is read but not yet taken, and garbage the
// collector has not yet freed. Ten runs of these tests with 16 busy
// processes on 8 cores peaked at 63 MiB, under 4 times maxOutput.
const floodHeap = 6 * maxOutput

const arpLines = "Internet  192.0.2.1   -   0200.0000.0001  ARPA   Vlan10\r\n"

// flooder is a device that writes head and then chunk for ever, pause apart,
// until the test ends.
type flooder struct {
	head  string
	chunk string
	pause time.Duration
	// start, when set, holds the flood back until the test closes it.
	start chan struct{}
	// onCommand holds the flood back until a command comes in.
	onCommand bool
}

// connect starts f and returns the session side of its pipes and a stop
// function that closes them, which ends the session's reads.
func (f *flooder) connect(t *testing.T) (io.ReadWriter, func()) {
	t.Helper()
	outR, outW := io.Pipe() // device -> session
	inR, inW := io.Pipe()   // session -> device
	stopped := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(stopped)
			outR.Close()
			inW.Close()
		})
	}
	command := make(chan struct{})
	go func() {
		br := bufio.NewReader(inR)
		closed := false
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if !closed && strings.TrimSpace(line) != "" {
				closed = true
				close(command)
			}
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer outW.Close()
		if _, err := io.WriteString(outW, f.head); err != nil {
			return
		}
		if f.start != nil {
			select {
			case <-f.start:
			case <-stopped:
				return
			}
		}
		if f.onCommand {
			select {
			case <-command:
			case <-stopped:
				return
			}
		}
		chunk := []byte(f.chunk)
		for {
			if f.pause > 0 {
				select {
				case <-time.After(f.pause):
				case <-stopped:
					return
				}
			}
			if _, err := outW.Write(chunk); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { stop(); <-done })
	return struct {
		io.Reader
		io.Writer
	}{outR, inW}, stop
}

// bounded runs fn, which should give up by itself, and reports how long it
// took, how far the heap grew meanwhile and its error. A run that outgrows
// floodHeap or floodWall is stopped by stop and fails the test.
func bounded(t *testing.T, stop func(), fn func() error) (time.Duration, uint64, error) {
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
			return time.Since(start), peak, err
		case <-tick.C:
		}
		runtime.ReadMemStats(&ms)
		if ms.HeapAlloc > base {
			peak = max(peak, ms.HeapAlloc-base)
		}
		took := time.Since(start)
		if peak > floodHeap || took > floodWall {
			stop()
			<-done
			t.Fatalf("still reading after %s with the heap %d MiB over its start; the session has no bound",
				took.Round(time.Millisecond), peak>>20)
		}
	}
}

// checkGaveUp checks that err holds one of want.
func checkGaveUp(t *testing.T, err error, took time.Duration, peak uint64, want ...string) {
	t.Helper()
	t.Logf("gave up after %s, heap peak %d MiB over start: %v", took.Round(time.Millisecond), peak>>20, err)
	for _, w := range want {
		if err != nil && strings.Contains(err.Error(), w) {
			return
		}
	}
	t.Errorf("error = %v, want one containing one of %q", err, want)
}

// Endless output without a prompt ends NewSession once it passes
// maxOutput, with the heap kept near that size.
func TestNewSessionFlood(t *testing.T) {
	for name, c := range map[string]struct {
		chunk string
		want  []string
	}{
		"one line": {strings.Repeat("x", 4096), []string{"more than"}},
		"lines":    {strings.Repeat(arpLines, 64), []string{"more than"}},
		"prompts":  {strings.Repeat("\r\nsw1#", 512), []string{"more than"}},
		"pagers":   {strings.Repeat(" --More-- ", 256), []string{"more than"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := &flooder{chunk: c.chunk}
			rw, stop := f.connect(t)
			took, peak, err := bounded(t, stop, func() error {
				_, err := NewSession(rw, floodTimeout)
				return err
			})
			checkGaveUp(t, err, took, peak, c.want...)
		})
	}
}

// Output that trickles in faster than the quiet timeout but never brings a
// prompt ends NewSession at its total time bound.
func TestNewSessionDrip(t *testing.T) {
	f := &flooder{chunk: "x", pause: dripTimeout / 4}
	rw, stop := f.connect(t)
	took, peak, err := bounded(t, stop, func() error {
		_, err := NewSession(rw, dripTimeout)
		return err
	})
	checkGaveUp(t, err, took, peak, "no prompt within")
	if took < deadlineFactor*dripTimeout {
		t.Errorf("gave up after %s, before the total bound %s", took, deadlineFactor*dripTimeout)
	}
}

// A command whose output never ends fails once the output passes
// maxOutput.
func TestRunFlood(t *testing.T) {
	f := &flooder{head: "sw1#", chunk: strings.Repeat(arpLines, 64), onCommand: true}
	rw, stop := f.connect(t)
	s, err := NewSession(rw, floodTimeout)
	if err != nil {
		t.Fatal(err)
	}
	took, peak, err := bounded(t, stop, func() error {
		_, err := s.Run("show ip arp")
		return err
	})
	checkGaveUp(t, err, took, peak, "more than")
}

// A command whose output trickles in for ever fails at the total time
// bound of one command.
func TestRunDrip(t *testing.T) {
	f := &flooder{head: "sw1#", chunk: arpLines, pause: dripTimeout / 4, onCommand: true}
	rw, stop := f.connect(t)
	s, err := NewSession(rw, dripTimeout)
	if err != nil {
		t.Fatal(err)
	}
	took, peak, err := bounded(t, stop, func() error {
		_, err := s.Run("show ip arp")
		return err
	})
	checkGaveUp(t, err, took, peak, "no prompt within")
	if took < deadlineFactor*dripTimeout {
		t.Errorf("gave up after %s, before the total bound %s", took, deadlineFactor*dripTimeout)
	}
}

// Output the device sends between commands, while nothing waits on it, is
// held to maxOutput as well, and the next command fails.
func TestFloodBetweenCommands(t *testing.T) {
	f := &flooder{head: "sw1#", chunk: strings.Repeat("x", 4096), start: make(chan struct{})}
	rw, stop := f.connect(t)
	s, err := NewSession(rw, floodTimeout)
	if err != nil {
		t.Fatal(err)
	}
	close(f.start)
	took, peak, err := bounded(t, stop, func() error {
		// Give the device time to send many times maxOutput before the
		// next command.
		time.Sleep(2 * time.Second)
		_, err := s.Run("show ip arp")
		return err
	})
	checkGaveUp(t, err, took, peak, "more than")
}

// A neighbor table of 120,000 long lines, just under maxOutput, still comes
// back whole. It takes over ten seconds under the race detector, so -short
// sends a small table instead.
func TestRunLargeOutput(t *testing.T) {
	entries := 120000
	if testing.Short() {
		entries = 1000
	}
	reply := neighborTable(entries)
	if sent := len(reply) + entries; !testing.Short() && (sent <= maxOutput*9/10 || sent >= maxOutput) {
		t.Fatalf("the device would send %d bytes, want just under maxOutput %d", sent, maxOutput)
	}
	d := &fakeDevice{prompt: "sw1#", replies: map[string]string{"show ipv6 neighbors": reply}}
	s, err := NewSession(connect(t, d), testTimeout)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Run("show ipv6 neighbors")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(out, "\n") + 1; got != entries {
		t.Errorf("Run returned %d lines, want %d", got, entries)
	}
	if out != reply {
		t.Errorf("Run output differs from what the device sent")
	}
}

// neighborTable is a neighbor table of entries lines of 128 bytes.
func neighborTable(entries int) string {
	lines := make([]string, entries)
	for i := range lines {
		l := fmt.Sprintf("2001:DB8::%X  0 0200.%04x.%04x  REACH Vl10", i, i>>16, i&0xffff)
		lines[i] = l + strings.Repeat(" ", 127-len(l)) + "x"
	}
	return strings.Join(lines, "\n")
}

// output allocates a small multiple of the output it returns, so that a
// command's output just under maxOutput does not take ten times that.
func TestOutputAllocation(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector drops sync.Pool items, so regexp allocates for each line")
	}
	reply := neighborTable(120000)
	raw := []byte("show ipv6 neighbors\r\n" + strings.ReplaceAll(reply, "\n", "\r\n") + "\r\nsw1#")
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	before, mallocs := ms.TotalAlloc, ms.Mallocs
	start := time.Now()
	out, err := output(raw, "show ipv6 neighbors")
	took := time.Since(start)
	runtime.ReadMemStats(&ms)
	alloc, n := ms.TotalAlloc-before, ms.Mallocs-mallocs
	t.Logf("output of %d bytes from %d: %d bytes (%.2f times) in %d allocations, %s",
		len(out), len(raw), alloc, float64(alloc)/float64(len(out)), n, took.Round(time.Millisecond))
	if err != nil || out != reply {
		t.Fatalf("output differs from what the device sent: %v", err)
	}
	if alloc > 3*uint64(len(out)) {
		t.Errorf("output allocated %d bytes for %d bytes of output, want at most 3 times", alloc, len(out))
	}
}

// Cursor moves far to the right do not make clean pad a line out to that
// column, which a few bytes from the device could otherwise turn into
// gigabytes.
func TestCleanBoundsCursorMoves(t *testing.T) {
	for _, in := range []string{
		"\x1b[50000000Cx",
		"\x1b[50000000Gx",
		"\x1b[1;50000000Hx",
	} {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		before := ms.TotalAlloc
		out, err := clean(in)
		runtime.ReadMemStats(&ms)
		alloc := ms.TotalAlloc - before
		if len(out) > maxColumn+1 || alloc > 1<<20 {
			t.Errorf("clean(%q) gave %d bytes after allocating %d KiB, want at most %d bytes",
				in, len(out), alloc>>10, maxColumn+1)
		}
		if err != nil || !strings.HasSuffix(out, "x") {
			t.Errorf("clean(%q) lost the text after the move", in)
		}
	}
	for in, want := range map[string]string{
		"ab\x1b[3Cc":     "ab   c",
		"ab\x1b[6Gc":     "ab   c",
		"\x1b[1;4Habc":   "   abc",
		"abcdef\x1b[2Gz": "azcdef",
		"abc\x1b[9999Dz": "zbc",
	} {
		if got, err := clean(in); err != nil || got != want {
			t.Errorf("clean(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
}

// fullTailLine is tailLine without the window: the cleaned text after the
// last line break of all of raw.
func fullTailLine(raw []byte) string {
	nl := bytes.LastIndexByte(raw, '\n')
	line, err := clean(string(raw[nl+1:]))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(line)
}

// Only the end of the output is cleaned to find the prompt. Where the window
// starts inside an escape sequence or a multi-byte character on an earlier
// line the last line still comes out whole, a last line of promptWindow
// bytes still counts, and a longer one is not a prompt.
func TestTailLineWindow(t *testing.T) {
	last := "\r\n\x1b[1msw1#\x1b[0m "
	for _, cut := range []string{"\x1b[38;5;196m", "\x1b]0;sw1: ~\x07", "가나"} {
		for at := 0; at <= len(cut); at++ {
			// The window starts at byte at of cut.
			tail := strings.Repeat("y", promptWindow+1-(len(cut)-at)-len(last))
			raw := []byte(strings.Repeat("x", 100) + cut + tail + last)
			if got := len(raw) - (promptWindow + 1); got != 100+at {
				t.Fatalf("window starts at %d, want %d", got, 100+at)
			}
			if got, want := tailLine(raw), fullTailLine(raw); got != "sw1#" || got != want {
				t.Errorf("cut %q at %d: tailLine = %q, want %q and the unwindowed %q", cut, at, got, "sw1#", want)
			}
		}
	}

	s := &Session{prompt: "sw1#"}
	// A last line of promptWindow bytes that the device wipes before
	// printing the prompt.
	wipe := "\r\x1b[2Ksw1#"
	fits := []byte("show ip arp\r\n" + strings.Repeat("z", promptWindow-len(wipe)) + wipe)
	if got := len(fits) - bytes.LastIndexByte(fits, '\n') - 1; got != promptWindow {
		t.Fatalf("last line is %d bytes, want %d", got, promptWindow)
	}
	if got, want := tailLine(fits), fullTailLine(fits); got != "sw1#" || got != want {
		t.Errorf("last line of promptWindow bytes: tailLine = %q, want %q and the unwindowed %q", got, "sw1#", want)
	}
	if !s.atPrompt(fits) {
		t.Errorf("atPrompt = false on a last line of promptWindow bytes ending in the prompt")
	}
	// The same line as all the output, as NewSession sees it from a device
	// with no banner, and with one byte more.
	if got := tailLine(fits[13:]); got != "sw1#" {
		t.Errorf("output of promptWindow bytes without a line break: tailLine = %q, want %q", got, "sw1#")
	}
	if got := tailLine(append([]byte("z"), fits[13:]...)); got != "" {
		t.Errorf("output of promptWindow+1 bytes without a line break: tailLine = %q, want \"\"", got)
	}
	// One byte more, and a longer last line with an escape sequence across
	// the window start.
	color := "\x1b[38;5;196m"
	across := []byte("show ip arp\r\n" + strings.Repeat("z", 10) + color +
		strings.Repeat("z", promptWindow+14-10-len(color)-len(wipe)) + wipe)
	if at, esc := len(across)-promptWindow-1, bytes.Index(across, []byte(color)); at <= esc || at >= esc+len(color) {
		t.Fatalf("window starts at %d, want inside the escape sequence at %d", at, esc)
	}
	for _, raw := range [][]byte{
		[]byte("show ip arp\r\nz" + string(fits[13:])),
		across,
	} {
		if got := len(raw) - bytes.LastIndexByte(raw, '\n') - 1; got <= promptWindow {
			t.Fatalf("last line is %d bytes, want over %d", got, promptWindow)
		}
		if fullTailLine(raw) != "sw1#" {
			t.Fatalf("unwindowed tail line = %q, want the prompt", fullTailLine(raw))
		}
		if got := tailLine(raw); got != "" {
			t.Errorf("last line over promptWindow: tailLine = %q, want \"\"", got)
		}
		if s.atPrompt(raw) {
			t.Errorf("atPrompt = true on a last line over promptWindow")
		}
	}

	for raw, want := range map[string]string{
		"":     "",
		"sw1#": "sw1#",
		"show ip arp\r\nInternet 192.0.2.1\r\nsw1#": "sw1#",
		"\r\n<HUAWEI>": "<HUAWEI>",
		" --More-- \b\b\b\b\b\b\b\b\b\b          \b\b\b\b\b\b\b\b\b\bsw1#": "sw1#",
		"line\r\n": "",
	} {
		if got := tailLine([]byte(raw)); got != want {
			t.Errorf("tailLine(%q) = %q, want %q", raw, got, want)
		}
	}
	if s.atPrompt([]byte("sw1#")) {
		t.Errorf("atPrompt = true without a line break")
	}
	if !s.atPrompt([]byte("show ip arp\r\nsw1#")) {
		t.Errorf("atPrompt = false on output ending in the prompt")
	}
}

// fullPagerAt is the pager search before the window: the whole last line
// after from.
func fullPagerAt(raw []byte, from int) (int, bool) {
	start := max(bytes.LastIndexByte(raw, '\n')+1, from)
	loc := pagerRe.FindIndex(raw[start:])
	if loc == nil {
		return 0, false
	}
	return start + loc[1], true
}

// A pager split between reads at any byte is answered where the search over
// all of the output answers it, and only once. Read a byte at a time, both
// pagers are answered.
func TestPagerScanSplitReads(t *testing.T) {
	pagers := []string{
		"--More--",
		"---- More ----",
		"---(more 50%)---",
		"-- MORE --, next page: Space, next line: Enter, quit: Control-C",
		"<--- More --->",
		"Press any key to continue",
	}
	for _, p := range pagers {
		for _, lead := range []string{"", "Vlan10  192.0.2.1\r\n", strings.Repeat("x", 3*pagerOverlap)} {
			out := lead + p + "\b\b\b\b\b\b\b\b        \b\b\b\b\b\b\b\bnext\r\n" + lead + p
			for size := 1; size <= len(out); size++ {
				var raw []byte
				var scan pagerScan
				answered := 0
				var got, want []int
				for i := 0; i < len(out); i += size {
					raw = append(raw, out[i:min(i+size, len(out))]...)
					if scan.next(raw) {
						got = append(got, scan.answered)
					}
					if end, ok := fullPagerAt(raw, answered); ok {
						answered = end
						want = append(want, end)
					}
				}
				if !slices.Equal(got, want) || len(want) == 0 || size == 1 && len(want) != 2 {
					t.Fatalf("%q after %d bytes in reads of %d: answered at %v, want %v",
						p, len(lead), size, got, want)
				}
			}
		}
	}

	// Pagers in one read are answered one a read, as before.
	var scan pagerScan
	raw := []byte(strings.Repeat(" --More-- ", 3))
	var got []int
	for range 4 {
		if scan.next(raw) {
			got = append(got, scan.answered)
		}
	}
	if want := []int{9, 19, 29}; !slices.Equal(got, want) {
		t.Errorf("three pagers in one read answered at %v, want %v", got, want)
	}

	// Only the last promptWindow bytes are looked at: a pager the device
	// wrote past is not answered, one at the end of a long line is.
	scan = pagerScan{}
	if scan.next([]byte("--More--" + strings.Repeat("x", promptWindow))) {
		t.Errorf("answered a pager followed by promptWindow bytes")
	}
	long := []byte(strings.Repeat("x", 2*promptWindow) + "--More--")
	scan = pagerScan{}
	if !scan.next(long) || scan.answered != len(long) {
		t.Errorf("pager at the end of a long line: answered at %d, want %d", scan.answered, len(long))
	}
}

// cursorFlood is n lines that each move the cursor to clean's right edge
// before one character: 11 bytes a line that clean would pad out to over
// 4 KiB.
func cursorFlood(n int) string {
	return strings.Repeat("\x1b[4096Cx\n", n)
}

// allocated reports the bytes allocated while fn runs.
func allocated(fn func()) uint64 {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	before := ms.TotalAlloc
	fn()
	runtime.ReadMemStats(&ms)
	return ms.TotalAlloc - before
}

// Output that cursor moves would blow up past maxOutput fails the command
// instead, without allocating much more than maxOutput on the way.
func TestRunCursorFlood(t *testing.T) {
	reply := cursorFlood(10000)
	d := &fakeDevice{prompt: "sw1#", replies: map[string]string{"show ip arp": reply}}
	s, err := NewSession(connect(t, d), floodTimeout)
	if err != nil {
		t.Fatal(err)
	}
	var out string
	start := time.Now()
	alloc := allocated(func() { out, err = s.Run("show ip arp") })
	t.Logf("%d bytes sent, %d bytes returned, %d MiB allocated in %s: %v",
		len(reply), len(out), alloc>>20, time.Since(start).Round(time.Millisecond), err)
	if !errors.Is(err, errCleanTooMuch) {
		t.Errorf("Run returned %d bytes and error %v, want %v", len(out), err, errCleanTooMuch)
	}
	if alloc > 4*maxOutput {
		t.Errorf("Run allocated %d MiB, want at most %d", alloc>>20, 4*maxOutput>>20)
	}
}

// The same for the text before the first prompt.
func TestNewSessionCursorFlood(t *testing.T) {
	d := &fakeDevice{banner: cursorFlood(10000), prompt: "sw1#"}
	rw := connect(t, d)
	var err error
	start := time.Now()
	alloc := allocated(func() { _, err = NewSession(rw, floodTimeout) })
	t.Logf("%d MiB allocated in %s: %v", alloc>>20, time.Since(start).Round(time.Millisecond), err)
	if !errors.Is(err, errCleanTooMuch) {
		t.Errorf("NewSession error = %v, want %v", err, errCleanTooMuch)
	}
	if alloc > 4*maxOutput {
		t.Errorf("NewSession allocated %d MiB, want at most %d", alloc>>20, 4*maxOutput>>20)
	}
}

// clean takes output of exactly maxOutput bytes and fails at one byte more,
// whether the last line is ASCII or not.
func TestCleanBound(t *testing.T) {
	// A line of 4096 columns and its line break, from 9 bytes.
	const line, lineOut = "\x1b[4095Cx\n", 4097
	full := strings.Repeat(line, maxOutput/lineOut)
	rest := maxOutput % lineOut
	for name, last := range map[string]string{
		"ascii": strings.Repeat("y", rest),
		"wide":  strings.Repeat("€", rest/3) + strings.Repeat("y", rest%3),
	} {
		out, err := clean(full + last)
		if err != nil || len(out) != maxOutput || !strings.HasSuffix(out, "x\n"+last) {
			t.Errorf("%s: clean gave %d bytes, %v, want %d bytes ending in the last line", name, len(out), err, maxOutput)
		}
		if out, err := clean(full + last + "y"); !errors.Is(err, errCleanTooMuch) || out != "" {
			t.Errorf("%s: one byte over: clean gave %d bytes, %v, want %v", name, len(out), err, errCleanTooMuch)
		}
	}
}

// A line with no line break in it, all of maxOutput, allocates little more
// than itself: the line is kept in the output as it is written, and an
// ASCII line is overwritten there too.
func TestCleanOneLongLine(t *testing.T) {
	euros := strings.Repeat("€", maxOutput/3-3)
	for name, c := range map[string]struct{ in, want string }{
		"ascii": {
			strings.Repeat("x", maxOutput-1) + "\r\x1b[2Cy",
			"xxy" + strings.Repeat("x", maxOutput-4),
		},
		"not ascii": {
			"\x1b[1C" + euros + "\xff  z \t ",
			" " + euros + "\ufffd  z",
		},
	} {
		var out string
		var err error
		alloc := allocated(func() { out, err = clean(c.in) })
		t.Logf("%s: one line of %d bytes: %d bytes allocated (%.2f times)",
			name, len(c.in), alloc, float64(alloc)/float64(len(out)))
		if err != nil || out != c.want {
			t.Errorf("%s: clean gave %d bytes, %v, want %d bytes", name, len(out), err, len(c.want))
			continue
		}
		if alloc > 3*uint64(len(out)) {
			t.Errorf("%s: clean allocated %d bytes for %d bytes of output, want at most 3 times", name, alloc, len(out))
		}
	}
}

// Output that fits in maxOutput once the blanks at the ends of its lines
// are trimmed is not refused for what those blanks would have taken, even
// when cursor moves put them out past maxOutput.
func TestCleanBoundTrailingBlanks(t *testing.T) {
	line := strings.Repeat("x", 9999)
	n := maxOutput / (len(line) + 1)
	head := strings.Repeat(line+"\n", n)
	head += strings.Repeat("y", maxOutput-8-len(head))
	for _, tail := range []string{
		"\n\x1b[300C \n",
		"\nab\x1b[300C\t\n",
		"\n€\x1b[300C \n",
		"\nab\x1b[4096C\t\t\x1b[1D\x1b[K",
		"\n€" + strings.Repeat(" ", 3*maxColumn) + "\n",
		"\nabc\x1b[4096Cz\x1b[1D\x1b[K\r\x1b[1C\x1b[K",
	} {
		name := fmt.Sprintf("%.40q", tail)
		want, err := clean(tail)
		if err != nil {
			t.Fatal(err)
		}
		want = head + want
		if len(want) > maxOutput {
			t.Fatalf("tail %s: want %d bytes, over maxOutput", name, len(want))
		}
		got, err := clean(head + tail)
		if err != nil || got != want {
			t.Errorf("tail %s: clean gave %d bytes, %v, want %d bytes", name, len(got), err, len(want))
		}
	}
}

// A command whose output fits in maxOutput once a last line of blanks is
// trimmed comes back whole.
func TestRunNearBoundTrailingBlanks(t *testing.T) {
	want := strings.Repeat(strings.Repeat("x", 9999)+"\n", 1677) + strings.Repeat("y", 5000)
	d := &fakeDevice{prompt: "sw1#", replies: map[string]string{"show ip arp": want + "\n\x1b[4096C "}}
	s, err := NewSession(connect(t, d), floodTimeout)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Run("show ip arp")
	if err != nil || out != want {
		t.Errorf("Run gave %d bytes, %v, want %d bytes", len(out), err, len(want))
	}
}
