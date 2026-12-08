package netdev

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

// defaultTimeout is used when NewSession is given no timeout.
const defaultTimeout = 30 * time.Second

// promptSettle is how long the output must stay quiet after a prompt-like
// last line before NewSession takes it as the prompt. A banner cut in the
// middle of a line by a read boundary can look like a prompt for a moment;
// a real prompt is followed by silence because the device waits for input.
const promptSettle = 200 * time.Millisecond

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
// for output, here and in Run; it counts from the last byte received.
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
		s.buf = append(s.buf, b[:n]...)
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
	answered := 0
	nudged := false
	idle := time.NewTimer(s.timeout)
	defer idle.Stop()
	nudge := time.NewTimer(s.timeout / 2)
	defer nudge.Stop()
	settleFor := min(promptSettle, s.timeout/2)
	var settle <-chan time.Time
	for {
		chunk, rerr := s.take()
		if len(chunk) > 0 {
			raw = append(raw, chunk...)
			idle.Reset(s.timeout)
			settle = nil
			if end, ok := pagerAt(raw, answered); ok {
				answered = end
				if err := s.write(" "); err != nil {
					return fmt.Errorf("netdev: answer pager: %w", err)
				}
				continue
			}
			if looksLikePrompt(tailLine(raw)) {
				settle = time.After(settleFor)
			}
		}
		if rerr != nil {
			return fmt.Errorf("netdev: connection closed before a prompt: %w", rerr)
		}
		select {
		case <-s.notify:
		case <-settle:
			s.prompt = tailLine(raw)
			if nl := bytes.LastIndexByte(raw, '\n'); nl >= 0 {
				s.banner = strings.TrimSpace(clean(string(raw[:nl])))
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
		}
	}
}

// Run sends cmd and reads until the prompt comes back, answering pagers with
// a space. It returns the output without the echoed command, the prompt line
// and terminal control sequences.
func (s *Session) Run(cmd string) (string, error) {
	// Drop stray output, such as a second prompt after the nudge newline.
	if _, rerr := s.take(); rerr != nil {
		return "", fmt.Errorf("netdev: connection closed before %q: %w", cmd, rerr)
	}
	if err := s.write(cmd + "\n"); err != nil {
		return "", fmt.Errorf("netdev: send %q: %w", cmd, err)
	}
	var raw []byte
	answered := 0
	idle := time.NewTimer(s.timeout)
	defer idle.Stop()
	for {
		chunk, rerr := s.take()
		if len(chunk) > 0 {
			raw = append(raw, chunk...)
			idle.Reset(s.timeout)
			if end, ok := pagerAt(raw, answered); ok {
				answered = end
				if err := s.write(" "); err != nil {
					return "", fmt.Errorf("netdev: answer pager for %q: %w", cmd, err)
				}
				continue
			}
			if s.atPrompt(raw) {
				return output(raw, cmd), nil
			}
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
		}
	}
}

// atPrompt reports whether raw ends with the session's prompt on a line of
// its own. At least one line break is required so that a prompt left over
// from before the command does not end it.
func (s *Session) atPrompt(raw []byte) bool {
	if bytes.IndexByte(raw, '\n') < 0 {
		return false
	}
	return tailLine(raw) == s.prompt
}

// tailLine is the cleaned text after the last line break, the line the
// device is still writing or waiting on.
func tailLine(raw []byte) string {
	nl := bytes.LastIndexByte(raw, '\n')
	return strings.TrimSpace(clean(string(raw[nl+1:])))
}

// pagerAt finds a pager prompt on the last line of raw that starts at or
// after from, the end of the pager answered last. It returns the end of the
// match.
func pagerAt(raw []byte, from int) (int, bool) {
	start := max(bytes.LastIndexByte(raw, '\n')+1, from)
	loc := pagerRe.FindIndex(raw[start:])
	if loc == nil {
		return 0, false
	}
	return start + loc[1], true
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

// output turns the raw bytes of one command into its output lines.
func output(raw []byte, cmd string) string {
	lines := strings.Split(clean(string(raw)), "\n")
	lines = lines[:len(lines)-1] // the prompt
	if len(lines) > 0 && strings.Contains(lines[0], strings.TrimSpace(cmd)) {
		lines = lines[1:] // the echo
	}
	for len(lines) > 0 && braceLineRe.MatchString(strings.TrimSpace(lines[len(lines)-1])) {
		lines = lines[:len(lines)-1]
	}
	for i, l := range lines {
		if pagerRe.MatchString(l) {
			lines[i] = strings.TrimRight(pagerRe.ReplaceAllString(l, ""), " \t")
		}
	}
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return strings.Join(lines, "\n")
}

// clean renders terminal output as plain text. It keeps a one-line model of
// the screen so that carriage returns, backspaces and cursor moves overwrite
// text the way they do on a terminal; this is how pagers wipe themselves
// ("--More--" then backspaces and spaces, "---- More ----" then ESC[42D and
// spaces). Other escape sequences and control characters are dropped and
// trailing blanks are trimmed from every line.
func clean(raw string) string {
	var out strings.Builder
	var line []rune
	col := 0
	put := func(r rune) {
		for len(line) < col {
			line = append(line, ' ')
		}
		if col < len(line) {
			line[col] = r
		} else {
			line = append(line, r)
		}
		col++
	}
	rs := []rune(raw)
	for i := 0; i < len(rs); i++ {
		switch r := rs[i]; {
		case r == '\n':
			out.WriteString(strings.TrimRight(string(line), " \t"))
			out.WriteByte('\n')
			line = line[:0]
			col = 0
		case r == '\r':
			col = 0
		case r == '\b':
			if col > 0 {
				col--
			}
		case r == 0x1b:
			i = escape(rs, i, &line, &col)
		case r == '\t':
			put(r)
		case r < 0x20 || r == 0x7f:
		default:
			put(r)
		}
	}
	out.WriteString(strings.TrimRight(string(line), " \t"))
	return out.String()
}

// escape applies the escape sequence starting at rs[i] to the line model
// and returns the index of its last rune. Only cursor moves along the line
// (a cursor position sets the column and keeps the line) and line erases
// matter; everything else is skipped.
func escape(rs []rune, i int, line *[]rune, col *int) int {
	if i+1 >= len(rs) {
		return i
	}
	switch rs[i+1] {
	case '[':
		j := i + 2
		for j < len(rs) && rs[j] >= 0x30 && rs[j] <= 0x3f {
			j++
		}
		params := string(rs[i+2 : j])
		for j < len(rs) && rs[j] >= 0x20 && rs[j] <= 0x2f {
			j++
		}
		if j >= len(rs) {
			return len(rs) - 1
		}
		n, set := param(params, 0)
		switch rs[j] {
		case 'D':
			*col = max(*col-max(n, 1), 0)
		case 'C':
			*col += max(n, 1)
		case 'G':
			*col = max(n-1, 0)
		case 'H', 'f':
			c, _ := param(params, 1)
			*col = max(c-1, 0)
		case 'K':
			switch {
			case !set || n == 0:
				if *col < len(*line) {
					*line = (*line)[:*col]
				}
			case n == 1:
				for k := 0; k < *col && k < len(*line); k++ {
					(*line)[k] = ' '
				}
			case n == 2:
				for k := range *line {
					(*line)[k] = ' '
				}
			}
		}
		return j
	case ']':
		for j := i + 2; j < len(rs); j++ {
			if rs[j] == 0x07 {
				return j
			}
			if rs[j] == 0x1b && j+1 < len(rs) && rs[j+1] == '\\' {
				return j + 1
			}
		}
		return len(rs) - 1
	case '(', ')', '#', '%':
		return min(i+2, len(rs)-1)
	}
	return i + 1
}

// param reads the i-th number of a CSI parameter string such as "24;1".
// It reports false when that number is not given.
func param(p string, i int) (int, bool) {
	parts := strings.Split(p, ";")
	if i >= len(parts) {
		return 0, false
	}
	n, set := 0, false
	for _, r := range parts[i] {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int(r-'0')
		set = true
	}
	return n, set
}
