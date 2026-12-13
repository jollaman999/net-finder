package logx

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixedClock() func() time.Time {
	t := time.Date(2026, 12, 6, 11, 52, 16, 0, time.Local)
	return func() time.Time { return t }
}

func TestLineFormatAndLevels(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	l.now = fixedClock()

	l.Debugf("hidden %d", 1)
	l.Infof("Mode: %s", "both")
	l.Warnf("retrying")
	l.Errorf("failed: %v", "boom")
	want := "2026/12/06 11:52:16 [INFO] Mode: both\n" +
		"2026/12/06 11:52:16 [WARN] retrying\n" +
		"2026/12/06 11:52:16 [ERROR] failed: boom\n"
	if buf.String() != want {
		t.Fatalf("output\n%q\nwant\n%q", buf.String(), want)
	}

	// The new level applies to the very next line, on every destination.
	buf.Reset()
	l.SetLevel(LevelDebug)
	l.Debugf("now shown")
	l.SetLevel(LevelWarn)
	l.Infof("dropped")
	l.Warnf("kept")
	if buf.String() != "2026/12/06 11:52:16 [DEBUG] now shown\n2026/12/06 11:52:16 [WARN] kept\n" {
		t.Fatalf("after SetLevel: %q", buf.String())
	}
	got := l.Lines(10)
	var msgs []string
	for _, e := range got {
		msgs = append(msgs, e.Level+":"+e.Message)
	}
	if strings.Join(msgs, ",") != "info:Mode: both,warn:retrying,error:failed: boom,debug:now shown,warn:kept" {
		t.Fatalf("ring %v", msgs)
	}
	if got[0].Time != "2026/12/06 11:52:16" {
		t.Fatalf("time %q", got[0].Time)
	}
}

func TestParseLevel(t *testing.T) {
	for i, n := range []string{"debug", "info", "warn", "error"} {
		lv, err := ParseLevel(n)
		if err != nil || lv != Level(i) || lv.String() != n {
			t.Errorf("%s: %v %v", n, lv, err)
		}
	}
	for _, n := range []string{"", "INFO", "warning", "fatal"} {
		if _, err := ParseLevel(n); err == nil {
			t.Errorf("%q accepted", n)
		}
	}
	if !(LevelDebug < LevelInfo && LevelInfo < LevelWarn && LevelWarn < LevelError) {
		t.Fatal("levels out of order")
	}
}

func TestRingKeepsLastLines(t *testing.T) {
	l := New(nil)
	for i := 0; i < BufferLines+500; i++ {
		l.Infof("line %d", i)
	}
	all := l.Lines(BufferLines + 100)
	if len(all) != BufferLines {
		t.Fatalf("%d lines kept, want %d", len(all), BufferLines)
	}
	if all[0].Message != "line 500" || all[len(all)-1].Message != fmt.Sprintf("line %d", BufferLines+499) {
		t.Fatalf("first %q last %q", all[0].Message, all[len(all)-1].Message)
	}
	last := l.Lines(3)
	if len(last) != 3 || last[0].Message != fmt.Sprintf("line %d", BufferLines+497) {
		t.Fatalf("last 3: %v", last)
	}
	if n := len(New(nil).Lines(5)); n != 0 {
		t.Fatalf("empty ring gave %d lines", n)
	}
	small := New(nil)
	small.Infof("a")
	small.Infof("b")
	if got := small.Lines(200); len(got) != 2 || got[0].Message != "a" || got[1].Message != "b" {
		t.Fatalf("partly filled ring: %v", got)
	}
}

func TestConcurrentUseAndLevelChange(t *testing.T) {
	l := New(nil)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				if i%50 == 0 {
					l.SetLevel(Level(i / 50 % 4))
				}
				l.Errorf("g%d %d", g, i)
				l.Lines(10)
			}
		}(g)
	}
	wg.Wait()
	if n := len(l.Lines(BufferLines)); n != BufferLines {
		t.Fatalf("%d error lines kept, want %d", n, BufferLines)
	}
}

func TestStdlibCaptured(t *testing.T) {
	var buf bytes.Buffer
	old := std
	std = New(&buf)
	std.now = fixedClock()
	defer func() {
		std = old
		log.SetFlags(log.LstdFlags)
		log.SetOutput(os.Stderr)
	}()
	CaptureStdlib()

	log.Printf("http: TLS handshake error from %s", "192.0.2.1:5000")
	if buf.String() != "2026/12/06 11:52:16 [INFO] http: TLS handshake error from 192.0.2.1:5000\n" {
		t.Fatalf("captured %q", buf.String())
	}
	SetLevel(LevelWarn)
	buf.Reset()
	log.Printf("dropped at warn")
	Warnf("kept")
	if buf.String() != "2026/12/06 11:52:16 [WARN] kept\n" {
		t.Fatalf("at warn %q", buf.String())
	}
}

// A message carrying text from the network or a remote host (a host name, a
// banner, an error) must not be able to start a line of its own on any
// destination.
func TestMessageCannotForgeLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "net-finder.log")
	w, err := openFile(FileConfig{Path: p}, newClock().now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var buf bytes.Buffer
	l := New(&buf)
	l.now = fixedClock()
	l.SetFile(w)

	l.Infof("banner: %s", "a\n2026/01/01 00:00:00 [ERROR] fake")
	l.Warnf("host %s|", "x\r2026/01/01 00:00:00 [ERROR] fake\r\n")
	l.Infof("ctl %s|", "\x00\x1b[31m\x7f\u0085\u2028\u2029\tend\xff")

	want := "2026/12/06 11:52:16 [INFO] banner: a\\n2026/01/01 00:00:00 [ERROR] fake\n" +
		"2026/12/06 11:52:16 [WARN] host x\\r2026/01/01 00:00:00 [ERROR] fake\\r\\n|\n" +
		"2026/12/06 11:52:16 [INFO] ctl \\x00\\x1b[31m\\x7f\\u0085\\u2028\\u2029\tend\xff|\n"
	if buf.String() != want {
		t.Fatalf("stderr\n%q\nwant\n%q", buf.String(), want)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != want {
		t.Fatalf("file\n%q\nwant\n%q", b, want)
	}
	got := l.Lines(10)
	if len(got) != 3 {
		t.Fatalf("%d ring entries, want 3", len(got))
	}
	for i, e := range got {
		if e.Line() != strings.SplitAfter(want, "\n")[i] {
			t.Fatalf("ring %d: %q", i, e.Line())
		}
	}
}

// The standard log package path drops only the one trailing newline it adds.
func TestStdlibMessageCannotForgeLines(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	l.now = fixedClock()
	stdlibWriter{l}.Write([]byte("http: error from a\n2026/01/01 00:00:00 [ERROR] fake\n"))
	want := "2026/12/06 11:52:16 [INFO] http: error from a\\n2026/01/01 00:00:00 [ERROR] fake\n"
	if buf.String() != want {
		t.Fatalf("captured %q, want %q", buf.String(), want)
	}
}
