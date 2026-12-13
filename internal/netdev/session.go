package netdev

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

// defaultTimeout is used when NewSession is given no timeout.
const defaultTimeout = 30 * time.Second

// promptSettle is how long the output must stay quiet after a prompt-like
// last line before NewSession takes it as the prompt. A banner cut in the
// middle of a line by a read boundary can look like a prompt for a moment;
// a real prompt is followed by silence because the device waits for input.
const promptSettle = 200 * time.Millisecond

// maxOutput bounds the bytes a session holds for one wait: the text before
// the first prompt, the output of one command, or what arrives between two
// commands. The largest output netdev asks for is a neighbor table, some
// 60 to 130 bytes a line, so 16 MiB still holds over 120,000 entries, the
// same bound sshconn puts on a command's output. A device that sends more
// without a prompt is not answering as a CLI does and is given up on.
const maxOutput = 16 << 20

// deadlineFactor times the quiet timeout bounds the whole of one wait, so
// that output trickling in just faster than the timeout cannot hold a
// session for ever. At the 20 second timeout the collector uses that is
// over three minutes per command.
const deadlineFactor = 10

// promptWindow is how much of the end of the output is looked at for the
// prompt and for pagers. The line a prompt sits on holds at most a screen
// line of 512 columns, the pty width sshconn asks for, and the escape
// sequences and overwrites that drew it, such as a wiped pager; 64 KiB is
// over a hundred times that. A last line longer than this is not taken for
// a prompt. Looking only this far back keeps one look at the output from
// costing more as the output grows towards maxOutput.
const promptWindow = 64 << 10

// pagerOverlap is how far before the end of the last look the next look for
// a pager starts, so that a pager split between two reads is still found.
// It is four times the longest pager pagerRe matches, the 63 bytes of the
// ArubaOS-Switch one with its key help.
const pagerOverlap = 256

// errTooMuch ends a wait that received more than maxOutput bytes.
var errTooMuch = fmt.Errorf("netdev: more than %d MiB of output without a prompt", maxOutput>>20)

// errCleanTooMuch ends a wait whose output comes to more than maxOutput
// bytes once clean has applied cursor moves and the like to it. A few bytes
// that move the cursor far to the right become thousands of spaces.
var errCleanTooMuch = fmt.Errorf("netdev: more than %d MiB of output once terminal escapes are applied", maxOutput>>20)

// pagerRe matches the "more" prompts devices print when output fills a
// screen: Cisco and Arista "--More--", Huawei and H3C "---- More ----",
// Junos "---(more)---" and "---(more 50%)---", ArubaOS-Switch
// "-- MORE --, next page: Space, ...", Cisco ASA "<--- More --->", and the
// ArubaOS-Switch login "Press any key to continue". A space answers all of
// them.
var pagerRe = regexp.MustCompile(`(?i)-{2,} ?\(?more(?: \d+%)?\)? ?-{2,}(?:, next page: space, next line: enter, quit: control-c)?|<--- more --->|press any key to continue`)

// Session is an interactive shell on a device. It is not safe for
// concurrent use.
type Session struct {
	w       io.Writer
	timeout time.Duration

	mu     sync.Mutex
	buf    []byte // received and not yet taken
	err    error  // read error, kept once set
	notify chan struct{}

	prompt   string
	banner   string
	setupFor Vendor
}

// NewSession starts reading rw and waits for the device's first prompt. A
// pager or "Press any key" on the way is answered with a space, and if no
// prompt has come by half of timeout a newline is sent once, since some
// devices print the prompt only after a key press. timeout bounds each wait
// for output, here and in Run; it counts from the last byte received. Each
// wait also ends after deadlineFactor times timeout in all, and once more
// than maxOutput bytes have come.
//
// The session reads rw from a goroutine that ends when a read fails, so the
// caller closes rw to release it.
func NewSession(rw io.ReadWriter, timeout time.Duration) (*Session, error) {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	s := &Session{w: rw, timeout: timeout, notify: make(chan struct{}, 1)}
	go s.readLoop(rw)
	if err := s.waitPrompt(); err != nil {
		return nil, err
	}
	return s, nil
}

// Prompt is the device's prompt with surrounding spaces removed, such as
// "Router#", "user@host>", "<HUAWEI>" or "[admin@MikroTik] >".
func (s *Session) Prompt() string { return s.prompt }

// Banner is the cleaned text the device printed before its first prompt.
func (s *Session) Banner() string { return s.banner }

func (s *Session) readLoop(r io.Reader) {
	b := make([]byte, 4096)
	for {
		n, err := r.Read(b)
		s.mu.Lock()
		if len(s.buf)+n > maxOutput {
			err = errTooMuch
		} else {
			s.buf = append(s.buf, b[:n]...)
		}
		if err != nil {
			s.err = err
		}
		s.mu.Unlock()
		select {
		case s.notify <- struct{}{}:
		default:
		}
		if err != nil {
			return
		}
	}
}

// take returns what has arrived since the last take, and the read error if
// the reader has stopped.
func (s *Session) take() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buf
	s.buf = nil
	return b, s.err
}

func (s *Session) write(str string) error {
	_, err := io.WriteString(s.w, str)
	return err
}

func (s *Session) waitPrompt() error {
	var raw []byte
	var pagers pagerScan
	nudged := false
	idle := time.NewTimer(s.timeout)
	defer idle.Stop()
	total := time.NewTimer(deadlineFactor * s.timeout)
	defer total.Stop()
	nudge := time.NewTimer(s.timeout / 2)
	defer nudge.Stop()
	settleFor := min(promptSettle, s.timeout/2)
	var settle <-chan time.Time
	for {
		if expired(total) {
			return fmt.Errorf("netdev: no prompt within %s", deadlineFactor*s.timeout)
		}
		chunk, rerr := s.take()
		if len(raw)+len(chunk) > maxOutput {
			return errTooMuch
		}
		if len(chunk) > 0 {
			raw = append(raw, chunk...)
			idle.Reset(s.timeout)
			settle = nil
			if pagers.next(raw) {
				if err := s.write(" "); err != nil {
					return fmt.Errorf("netdev: answer pager: %w", err)
				}
				continue
			}
			if looksLikePrompt(tailLine(raw)) {
				settle = time.After(settleFor)
			}
		}
		if errors.Is(rerr, errTooMuch) {
			return rerr
		}
		if rerr != nil {
			return fmt.Errorf("netdev: connection closed before a prompt: %w", rerr)
		}
		select {
		case <-s.notify:
		case <-settle:
			s.prompt = tailLine(raw)
			if nl := bytes.LastIndexByte(raw, '\n'); nl >= 0 {
				banner, err := clean(raw[:nl])
				if err != nil {
					return err
				}
				s.banner = strings.TrimSpace(banner)
			}
			return nil
		case <-nudge.C:
			if !nudged {
				nudged = true
				if err := s.write("\n"); err != nil {
					return fmt.Errorf("netdev: send newline: %w", err)
				}
			}
		case <-idle.C:
			return fmt.Errorf("netdev: no prompt within %s", s.timeout)
		case <-total.C:
			return fmt.Errorf("netdev: no prompt within %s", deadlineFactor*s.timeout)
		}
	}
}

// Run sends cmd and reads until the prompt comes back, answering pagers with
// a space. It returns the output without the echoed command, the prompt line
// and terminal control sequences.
func (s *Session) Run(cmd string) (string, error) {
	// Drop stray output, such as a second prompt after the nudge newline.
	if _, rerr := s.take(); errors.Is(rerr, errTooMuch) {
		return "", fmt.Errorf("netdev: before %q: %w", cmd, rerr)
	} else if rerr != nil {
		return "", fmt.Errorf("netdev: connection closed before %q: %w", cmd, rerr)
	}
	if err := s.write(cmd + "\n"); err != nil {
		return "", fmt.Errorf("netdev: send %q: %w", cmd, err)
	}
	var raw []byte
	var pagers pagerScan
	idle := time.NewTimer(s.timeout)
	defer idle.Stop()
	total := time.NewTimer(deadlineFactor * s.timeout)
	defer total.Stop()
	for {
		if expired(total) {
			return "", fmt.Errorf("netdev: no prompt within %s after %q", deadlineFactor*s.timeout, cmd)
		}
		chunk, rerr := s.take()
		if len(raw)+len(chunk) > maxOutput {
			return "", fmt.Errorf("netdev: running %q: %w", cmd, errTooMuch)
		}
		if len(chunk) > 0 {
			raw = append(raw, chunk...)
			idle.Reset(s.timeout)
			if pagers.next(raw) {
				if err := s.write(" "); err != nil {
					return "", fmt.Errorf("netdev: answer pager for %q: %w", cmd, err)
				}
				continue
			}
			if s.atPrompt(raw) {
				out, err := output(raw, cmd)
				if err != nil {
					return "", fmt.Errorf("netdev: running %q: %w", cmd, err)
				}
				return out, nil
			}
		}
		if errors.Is(rerr, errTooMuch) {
			return "", fmt.Errorf("netdev: running %q: %w", cmd, rerr)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				rerr = io.ErrUnexpectedEOF
			}
			return "", fmt.Errorf("netdev: connection closed while running %q: %w", cmd, rerr)
		}
		select {
		case <-s.notify:
		case <-idle.C:
			return "", fmt.Errorf("netdev: no prompt within %s after %q", s.timeout, cmd)
		case <-total.C:
			return "", fmt.Errorf("netdev: no prompt within %s after %q", deadlineFactor*s.timeout, cmd)
		}
	}
}

// expired reports whether t has fired, for loops that can go round many
// times without reaching their select, such as while answering pagers.
func expired(t *time.Timer) bool {
	select {
	case <-t.C:
		return true
	default:
		return false
	}
}

// atPrompt reports whether raw ends with the session's prompt on a line of
// its own. At least one line break is required so that a prompt left over
// from before the command does not end it.
func (s *Session) atPrompt(raw []byte) bool {
	return lastLine(raw) > 0 && tailLine(raw) == s.prompt
}

// tailLine is the cleaned text after the last line break, the line the
// device is still writing or waiting on. It is empty when that line is
// longer than promptWindow or cleans to more than maxOutput bytes.
func tailLine(raw []byte) string {
	start := lastLine(raw)
	if start < 0 {
		return ""
	}
	line, err := clean(raw[start:])
	if err != nil {
		return ""
	}
	return strings.TrimSpace(line)
}

// lastLine returns where the last line of raw starts, just after its last
// line break, or -1 when that line is longer than promptWindow. It looks at
// no more than the last promptWindow+1 bytes. A line that fits is the same
// line a search over all of raw finds, so the window never cuts an escape
// sequence or a multi-byte character in it.
func lastLine(raw []byte) int {
	from := max(len(raw)-promptWindow-1, 0)
	nl := bytes.LastIndexByte(raw[from:], '\n')
	if nl < 0 && len(raw) > promptWindow {
		return -1
	}
	return from + nl + 1
}

// pagerScan finds pager prompts on the last line of output that grows
// between looks. A look covers what came since the last one and the
// pagerOverlap bytes before that, and no more than the last promptWindow
// bytes, so its cost does not grow with the output. A pager followed by
// more than promptWindow bytes is one the device did not stop at, and is
// not answered.
type pagerScan struct {
	answered int // end of the pager found last
	scanned  int // the output before this holds no pager not yet found
}

// next reports whether the last line of raw holds a pager after the one
// found last, and if so moves past it.
func (p *pagerScan) next(raw []byte) bool {
	from := max(p.answered, p.scanned-pagerOverlap, len(raw)-promptWindow)
	start := from + bytes.LastIndexByte(raw[from:], '\n') + 1
	loc := pagerRe.FindIndex(raw[start:])
	if loc == nil {
		p.scanned = len(raw)
		return false
	}
	p.answered = start + loc[1]
	p.scanned = p.answered
	return true
}

// looksLikePrompt reports whether a line could be a CLI prompt: short, ends
// in one of > # ] $, and has a letter or digit in it.
func looksLikePrompt(line string) bool {
	if line == "" || len(line) > 128 {
		return false
	}
	if !strings.ContainsRune(">#]$", rune(line[len(line)-1])) {
		return false
	}
	if pagerRe.MatchString(line) {
		return false
	}
	return strings.IndexFunc(line, func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r)
	}) >= 0
}

// braceLineRe matches the "{master:0}" style line Junos prints above its
// prompt on chassis clusters and virtual chassis.
var braceLineRe = regexp.MustCompile(`^\{[^{}]*\}$`)

// output turns the raw bytes of one command into its output lines. When no
// pager is removed from a line the result is a slice of the cleaned text,
// so the output is copied once, by clean. It fails as clean does.
func output(raw []byte, cmd string) (string, error) {
	text, err := clean(raw)
	if err != nil {
		return "", err
	}
	lines := strings.Split(text, "\n")
	lines = lines[:len(lines)-1] // the prompt
	first := 0                   // where lines[0] starts in text
	if len(lines) > 0 && strings.Contains(lines[0], strings.TrimSpace(cmd)) {
		first += len(lines[0]) + 1
		lines = lines[1:] // the echo
	}
	for len(lines) > 0 && braceLineRe.MatchString(strings.TrimSpace(lines[len(lines)-1])) {
		lines = lines[:len(lines)-1]
	}
	paged := false
	for i, l := range lines {
		if pagerRe.MatchString(l) {
			lines[i] = strings.TrimRight(pagerRe.ReplaceAllString(l, ""), " \t")
			paged = true
		}
	}
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		first += len(lines[0]) + 1
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if paged || len(lines) == 0 {
		return strings.Join(lines, "\n"), nil
	}
	n := len(lines) - 1
	for _, l := range lines {
		n += len(l)
	}
	return text[first : first+n], nil
}

// clean renders terminal output as plain text. It keeps a one-line model of
// the screen so that carriage returns, backspaces and cursor moves overwrite
// text the way they do on a terminal; this is how pagers wipe themselves
// ("--More--" then backspaces and spaces, "---- More ----" then ESC[42D and
// spaces). Other escape sequences and control characters are dropped and
// trailing blanks are trimmed from every line. Bytes that are not UTF-8
// become U+FFFD, one for each byte. It fails with errCleanTooMuch when the
// text would come to more than maxOutput bytes, and then holds no more than
// that and one line's lineSlack.
func clean[T ~string | ~[]byte](raw T) (string, error) {
	sc := screen{out: make([]byte, 0, min(len(raw), maxOutput)), ascii: true, limit: maxOutput}
	for i := 0; i < len(raw); {
		r, size := decodeRune(raw, i)
		switch {
		case r == '\n':
			if err := sc.newline(); err != nil {
				return "", err
			}
		case r == '\r':
			sc.col = 0
		case r == '\b':
			if sc.col > 0 {
				sc.col--
			}
		case r == 0x1b:
			i = escape(raw, i, &sc)
			continue
		case r == '\t':
			if err := sc.put(r); err != nil {
				return "", err
			}
		case r < 0x20 || r == 0x7f:
		default:
			if err := sc.put(r); err != nil {
				return "", err
			}
		}
		i += size
	}
	if err := sc.flush(); err != nil {
		return "", err
	}
	return unsafe.String(unsafe.SliceData(sc.out), len(sc.out)), nil
}

// lineSlack is how far past its limit clean lets the line the cursor is on
// reach before that line is done and its trailing blanks are trimmed: a
// cursor move to maxColumn and one character there. Spaces written past the
// end of a line are not kept, since they come out the same as the padding
// a later character gets or are trimmed, so only cursor moves and tabs put
// blanks at the end of a line. A line that reaches further than this past
// the limit is refused, even when trailing tabs or text cut back later
// would have brought it within the limit once done.
const lineSlack = maxColumn + utf8.UTFMax

// screen is clean's model of the terminal: the text of the lines done and
// the line the cursor is on. That line is kept at the end of out, as UTF-8,
// while it is only written to at its end or is all ASCII, so that output
// such as a long line or a table is written once and never copied. A line
// with other characters in it that the cursor goes back into is moved to
// wide, a rune a column, and written to out when it is done.
type screen struct {
	out    []byte
	start  int  // where the cursor's line starts in out
	cols   int  // columns on the cursor's line while it is in out
	ascii  bool // the cursor's line in out is all ASCII, a byte a column
	wide   []rune
	isWide bool // the cursor's line is in wide
	col    int
	limit  int // most bytes the lines done may take
}

// lineLen is the number of columns on the cursor's line.
func (sc *screen) lineLen() int {
	if sc.isWide {
		return len(sc.wide)
	}
	return sc.cols
}

// reserve makes room in out for n more bytes, so that appending them does
// not move out, or fails when out would hold more than limit and lineSlack
// bytes. out grows no further than that.
func (sc *screen) reserve(n int) error {
	need := len(sc.out) + n
	if need > sc.limit+lineSlack {
		return errCleanTooMuch
	}
	if need > cap(sc.out) {
		b := make([]byte, len(sc.out), min(max(2*cap(sc.out), need), sc.limit+lineSlack))
		copy(b, sc.out)
		sc.out = b
	}
	return nil
}

// toWide moves the cursor's line from out to wide.
func (sc *screen) toWide() {
	line := sc.out[sc.start:]
	if cap(sc.wide) < sc.cols {
		sc.wide = make([]rune, 0, sc.cols)
	}
	sc.wide = sc.wide[:0]
	for len(line) > 0 {
		r, size := utf8.DecodeRune(line)
		sc.wide = append(sc.wide, r)
		line = line[size:]
	}
	sc.out = sc.out[:sc.start]
	sc.isWide = true
}

// put writes r at the cursor and moves the cursor right, padding the line
// with spaces up to the cursor first. A space past the end of the line only
// moves the cursor.
func (sc *screen) put(r rune) error {
	if r == ' ' && sc.col >= sc.lineLen() {
		sc.col++
		return nil
	}
	if !sc.isWide && sc.col < sc.cols && !(sc.ascii && r < utf8.RuneSelf) {
		sc.toWide()
	}
	if sc.isWide {
		// Every rune takes at least a byte of out once the line is done.
		if sc.col >= len(sc.wide) && sc.start+sc.col+1 > sc.limit+lineSlack {
			return errCleanTooMuch
		}
		for len(sc.wide) < sc.col {
			sc.wide = append(sc.wide, ' ')
		}
		if sc.col < len(sc.wide) {
			sc.wide[sc.col] = r
		} else {
			sc.wide = append(sc.wide, r)
		}
		sc.col++
		return nil
	}
	if sc.col < sc.cols {
		sc.out[sc.start+sc.col] = byte(r)
		sc.col++
		return nil
	}
	if err := sc.reserve(sc.col - sc.cols + utf8.RuneLen(r)); err != nil {
		return err
	}
	for ; sc.cols < sc.col; sc.cols++ {
		sc.out = append(sc.out, ' ')
	}
	sc.out = utf8.AppendRune(sc.out, r)
	if r >= utf8.RuneSelf {
		sc.ascii = false
	}
	sc.cols++
	sc.col++
	return nil
}

// flush finishes the cursor's line: it trims the blanks at its end and
// leaves it in out, or fails when the lines done come to more than limit
// bytes.
func (sc *screen) flush() error {
	if !sc.isWide {
		end := len(sc.out)
		for end > sc.start && (sc.out[end-1] == ' ' || sc.out[end-1] == '\t') {
			end--
		}
		sc.out = sc.out[:end]
		if end > sc.limit {
			return errCleanTooMuch
		}
		return nil
	}
	end := len(sc.wide)
	for end > 0 && (sc.wide[end-1] == ' ' || sc.wide[end-1] == '\t') {
		end--
	}
	n := 0
	for _, r := range sc.wide[:end] {
		n += utf8.RuneLen(r)
	}
	if len(sc.out)+n > sc.limit {
		return errCleanTooMuch
	}
	if err := sc.reserve(n); err != nil {
		return err
	}
	for _, r := range sc.wide[:end] {
		sc.out = utf8.AppendRune(sc.out, r)
	}
	sc.wide = sc.wide[:0]
	sc.isWide = false
	return nil
}

// newline finishes the cursor's line and starts the next one.
func (sc *screen) newline() error {
	if err := sc.flush(); err != nil {
		return err
	}
	if len(sc.out)+1 > sc.limit {
		return errCleanTooMuch
	}
	if err := sc.reserve(1); err != nil {
		return err
	}
	sc.out = append(sc.out, '\n')
	sc.start = len(sc.out)
	sc.cols = 0
	sc.ascii = true
	sc.col = 0
	return nil
}

// erase blanks the columns of the cursor's line from from up to to, as far
// as the line goes.
func (sc *screen) erase(from, to int) {
	to = min(to, sc.lineLen())
	if from >= to {
		return
	}
	if !sc.isWide && !sc.ascii {
		sc.toWide()
	}
	for k := from; k < to; k++ {
		if sc.isWide {
			sc.wide[k] = ' '
		} else {
			sc.out[sc.start+k] = ' '
		}
	}
}

// truncate drops the columns of the cursor's line from the cursor on.
func (sc *screen) truncate() {
	if sc.col >= sc.lineLen() {
		return
	}
	if !sc.isWide && !sc.ascii {
		sc.toWide()
	}
	if sc.isWide {
		sc.wide = sc.wide[:sc.col]
	} else {
		sc.out = sc.out[:sc.start+sc.col]
		sc.cols = sc.col
	}
}

// decodeRune decodes the rune at s[i] and reports its length in bytes, 1
// for a byte that does not start a UTF-8 sequence.
func decodeRune[T ~string | ~[]byte](s T, i int) (rune, int) {
	if s[i] < utf8.RuneSelf {
		return rune(s[i]), 1
	}
	var b [utf8.UTFMax]byte
	n := copy(b[:], s[i:])
	return utf8.DecodeRune(b[:n])
}

// runeEnd is the index just after the rune that starts at s[i], or len(s)
// when i is past the end.
func runeEnd[T ~string | ~[]byte](s T, i int) int {
	if i >= len(s) {
		return len(s)
	}
	_, size := decodeRune(s, i)
	return i + size
}

// maxColumn is as far right as an escape sequence can move the cursor in
// clean, well past the 512 columns of the pty sshconn asks for. Without it
// a few bytes such as ESC[2000000000C would pad a line out to that column.
const maxColumn = 4096

// escape applies the escape sequence starting at s[i] to the line model
// and returns the index just after it. Only cursor moves along the line
// (a cursor position sets the column and keeps the line) and line erases
// matter; everything else is skipped.
func escape[T ~string | ~[]byte](s T, i int, sc *screen) int {
	if i+1 >= len(s) {
		return len(s)
	}
	switch s[i+1] {
	case '[':
		j := i + 2
		for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
			j++
		}
		params := s[i+2 : j]
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
			j++
		}
		if j >= len(s) {
			return len(s)
		}
		n, set := param(params, 0)
		switch s[j] {
		case 'D':
			sc.col = max(sc.col-max(n, 1), 0)
		case 'C':
			sc.col = max(sc.col, min(sc.col+max(n, 1), maxColumn))
		case 'G':
			sc.col = min(max(n-1, 0), maxColumn)
		case 'H', 'f':
			c, _ := param(params, 1)
			sc.col = min(max(c-1, 0), maxColumn)
		case 'K':
			switch {
			case !set || n == 0:
				sc.truncate()
			case n == 1:
				sc.erase(0, sc.col)
			case n == 2:
				sc.erase(0, sc.lineLen())
			}
		}
		return runeEnd(s, j)
	case ']':
		for j := i + 2; j < len(s); j++ {
			if s[j] == 0x07 {
				return j + 1
			}
			if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
				return j + 2
			}
		}
		return len(s)
	case '(', ')', '#', '%':
		return runeEnd(s, i+2)
	}
	return runeEnd(s, i+1)
}

// param reads the i-th number of a CSI parameter string such as "24;1".
// It reports false when that number is not given.
func param[T ~string | ~[]byte](p T, i int) (int, bool) {
	k := 0
	for ; i > 0; i-- {
		for k < len(p) && p[k] != ';' {
			k++
		}
		if k == len(p) {
			return 0, false
		}
		k++
	}
	n, set := 0, false
	for ; k < len(p) && p[k] != ';'; k++ {
		if p[k] < '0' || p[k] > '9' {
			return 0, false
		}
		n = min(n*10+int(p[k]-'0'), math.MaxInt32)
		set = true
	}
	return n, set
}
