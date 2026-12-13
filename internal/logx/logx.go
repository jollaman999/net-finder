// Package logx is the program's logger. Each line carries a level
// (debug < info < warn < error) and goes to stderr in the standard log
// package's layout, to an in-memory ring of the last lines for the web UI,
// and to a rotated file when one is set. Lines below the current level are
// dropped everywhere.
package logx

import (
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Level is how serious a line is.
type Level int32

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

var levelNames = [...]string{"debug", "info", "warn", "error"}

func (l Level) String() string {
	if l < LevelDebug || l > LevelError {
		return fmt.Sprintf("level(%d)", int32(l))
	}
	return levelNames[l]
}

// ParseLevel takes one of "debug", "info", "warn" or "error".
func ParseLevel(s string) (Level, error) {
	for i, n := range levelNames {
		if s == n {
			return Level(i), nil
		}
	}
	return LevelInfo, fmt.Errorf("unknown log level %q (want debug, info, warn or error)", s)
}

// BufferLines is how many lines the in-memory ring keeps.
const BufferLines = 2000

// TimeLayout is the time stamp at the start of a line, the same as the
// standard log package's default.
const TimeLayout = "2006/01/02 15:04:05"

// Entry is one line in the ring.
type Entry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// Line formats e the way it is written to stderr and the file.
func (e Entry) Line() string {
	return e.Time + " [" + strings.ToUpper(e.Level) + "] " + e.Message + "\n"
}

// Logger writes leveled lines. The package functions use a shared one.
type Logger struct {
	level atomic.Int32
	now   func() time.Time

	mu       sync.Mutex
	out      io.Writer
	ring     []Entry
	next     int
	full     bool
	file     *FileWriter
	fileFail bool
}

// New returns a logger at info that writes to out and keeps the last
// BufferLines lines.
func New(out io.Writer) *Logger {
	l := &Logger{now: time.Now, out: out, ring: make([]Entry, BufferLines)}
	l.level.Store(int32(LevelInfo))
	return l
}

// SetLevel changes the level from the next line on.
func (l *Logger) SetLevel(lv Level) { l.level.Store(int32(lv)) }

// Level is the current level.
func (l *Logger) Level() Level { return Level(l.level.Load()) }

// SetOutput replaces the stderr destination.
func (l *Logger) SetOutput(w io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.out = w
}

// SetFile adds a file destination, or removes it when w is nil. The
// previous file, if any, is closed.
func (l *Logger) SetFile(w *FileWriter) {
	l.mu.Lock()
	old := l.file
	l.file = w
	l.fileFail = false
	l.mu.Unlock()
	if old != nil && old != w {
		old.Close()
	}
}

// File is the file destination, nil when there is none.
func (l *Logger) File() *FileWriter {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file
}

func (l *Logger) logf(lv Level, format string, args ...any) {
	if lv < l.Level() {
		return
	}
	l.write(lv, fmt.Sprintf(format, args...))
}

// escapeControl writes the control characters in msg (other than tab) as
// Go escapes, \n, \r, \x1b, \u2028 and so on, so a message holding text
// from the network or a remote host stays on one line and cannot pass
// itself off as a line of its own or drive the terminal.
func escapeControl(msg string) string {
	clean := true
	for _, r := range msg {
		if isControl(r) {
			clean = false
			break
		}
	}
	if clean {
		return msg
	}
	var b strings.Builder
	b.Grow(len(msg) + 16)
	for i := 0; i < len(msg); {
		r, n := utf8.DecodeRuneInString(msg[i:])
		raw := msg[i : i+n]
		i += n
		if !isControl(r) {
			b.WriteString(raw)
			continue
		}
		switch r {
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x80 {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		}
	}
	return b.String()
}

func isControl(r rune) bool {
	return (r < 0x20 && r != '\t') || (r >= 0x7f && r <= 0x9f) || r == '\u2028' || r == '\u2029'
}

func (l *Logger) write(lv Level, msg string) {
	msg = escapeControl(strings.TrimSuffix(msg, "\n"))
	l.mu.Lock()
	defer l.mu.Unlock()
	e := Entry{Time: l.now().Format(TimeLayout), Level: lv.String(), Message: msg}
	l.ring[l.next] = e
	l.next++
	if l.next == len(l.ring) {
		l.next = 0
		l.full = true
	}
	line := []byte(e.Line())
	if l.out != nil {
		l.out.Write(line)
	}
	if l.file != nil {
		if _, err := l.file.Write(line); err != nil && !l.fileFail {
			l.fileFail = true
			if l.out != nil {
				fmt.Fprintf(l.out, "%s [ERROR] Writing the log file: %v\n", l.now().Format(TimeLayout), err)
			}
		} else if err == nil {
			l.fileFail = false
		}
	}
}

// Lines returns up to the last n lines in the ring, oldest first.
func (l *Logger) Lines(n int) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	count := l.next
	if l.full {
		count = len(l.ring)
	}
	if n > count {
		n = count
	}
	if n < 0 {
		n = 0
	}
	out := make([]Entry, n)
	start := l.next - n
	for i := range out {
		out[i] = l.ring[(start+i+len(l.ring))%len(l.ring)]
	}
	return out
}

func (l *Logger) Debugf(format string, args ...any) { l.logf(LevelDebug, format, args...) }
func (l *Logger) Infof(format string, args ...any)  { l.logf(LevelInfo, format, args...) }
func (l *Logger) Warnf(format string, args ...any)  { l.logf(LevelWarn, format, args...) }
func (l *Logger) Errorf(format string, args ...any) { l.logf(LevelError, format, args...) }

// stdlibWriter feeds lines written through the standard log package into
// the logger at info.
type stdlibWriter struct{ l *Logger }

func (w stdlibWriter) Write(p []byte) (int, error) {
	if w.l.Level() <= LevelInfo {
		w.l.write(LevelInfo, string(p))
	}
	return len(p), nil
}

var std = New(os.Stderr)

// CaptureStdlib routes the standard log package (used by libraries such as
// net/http) through the shared logger at info.
func CaptureStdlib() {
	log.SetFlags(0)
	log.SetPrefix("")
	log.SetOutput(stdlibWriter{std})
}

// SetLevel changes the shared logger's level from the next line on.
func SetLevel(lv Level) { std.SetLevel(lv) }

// GetLevel is the shared logger's level.
func GetLevel() Level { return std.Level() }

// SetOutput replaces the shared logger's stderr destination.
func SetOutput(w io.Writer) { std.SetOutput(w) }

// SetFile adds a file to the shared logger, or removes it when w is nil.
func SetFile(w *FileWriter) { std.SetFile(w) }

// File is the shared logger's file, nil when there is none.
func File() *FileWriter { return std.File() }

// Lines returns up to the last n lines the shared logger kept.
func Lines(n int) []Entry { return std.Lines(n) }

func Debugf(format string, args ...any) { std.logf(LevelDebug, format, args...) }
func Infof(format string, args ...any)  { std.logf(LevelInfo, format, args...) }
func Warnf(format string, args ...any)  { std.logf(LevelWarn, format, args...) }
func Errorf(format string, args ...any) { std.logf(LevelError, format, args...) }

// Fatalf logs at error and exits with status 1.
func Fatalf(format string, args ...any) {
	std.logf(LevelError, format, args...)
	os.Exit(1)
}
