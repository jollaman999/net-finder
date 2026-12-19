package logx

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// clock is a test clock that only moves when told to.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock {
	return &clock{t: time.Date(2026, 12, 6, 11, 0, 0, 0, time.Local)}
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func readGzip(t *testing.T, p string) string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("%s is not gzip: %v", p, err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return string(b)
}

func TestFileCreatedPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	p := filepath.Join(dir, "net-finder.log")
	w, err := openFile(FileConfig{Path: p, MaxSizeMB: 1}, newClock().now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("hello\n"))
	w.Close()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Errorf("file mode %v, want 0600", fi.Mode().Perm())
	}
	di, _ := os.Stat(dir)
	if di.Mode().Perm() != 0700 {
		t.Errorf("dir mode %v, want 0700", di.Mode().Perm())
	}
	if b, _ := os.ReadFile(p); string(b) != "hello\n" {
		t.Fatalf("content %q", b)
	}

	// An existing file with looser permissions is tightened and appended to.
	os.Chmod(p, 0644)
	w, err = openFile(FileConfig{Path: p}, newClock().now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if w.Size() != 6 {
		t.Errorf("size of the existing file %d, want 6", w.Size())
	}
	w.Write([]byte("again\n"))
	w.Close()
	fi, _ = os.Stat(p)
	if fi.Mode().Perm() != 0600 {
		t.Errorf("reopened file mode %v, want 0600", fi.Mode().Perm())
	}
	if b, _ := os.ReadFile(p); string(b) != "hello\nagain\n" {
		t.Fatalf("content after reopen %q", b)
	}
}

func TestRotateBySize(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "net-finder.log")
	c := newClock()
	w, err := openFile(FileConfig{Path: p}, c.now, 100)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("a", 39) + "\n" // 40 bytes
	w.Write([]byte(line))
	w.Write([]byte(line))
	if got := listDir(t, dir); len(got) != 1 {
		t.Fatalf("rotated below the limit: %v", got)
	}
	w.Write([]byte(line)) // 120 > 100: rotates first
	c.add(time.Second)
	w.Write([]byte(line))
	w.Write([]byte(line)) // rotates again
	w.Write([]byte(line))
	w.Close()

	want := []string{"net-finder-2026-12-06T11-00-00.000.log", "net-finder-2026-12-06T11-00-01.000.log", "net-finder.log"}
	if got := listDir(t, dir); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("files %v, want %v", got, want)
	}
	for i, n := range []int{2, 2, 2} {
		b, _ := os.ReadFile(filepath.Join(dir, want[i]))
		if string(b) != strings.Repeat(line, n) {
			t.Errorf("%s holds %d bytes, want %d lines", want[i], len(b), n)
		}
		fi, _ := os.Stat(filepath.Join(dir, want[i]))
		if fi.Mode().Perm() != 0600 {
			t.Errorf("%s mode %v", want[i], fi.Mode().Perm())
		}
	}

	// Two rotations within the same millisecond get distinct names.
	w, _ = openFile(FileConfig{Path: p}, c.now, 10)
	w.Write([]byte(line))
	w.Write([]byte(line))
	w.Close()
	got := listDir(t, dir)
	if len(got) != 5 || got[2] != "net-finder-2026-12-06T11-00-01.000_1.log" || got[3] != "net-finder-2026-12-06T11-00-01.000_2.log" {
		t.Fatalf("same-stamp rotations: %v", got)
	}
}

func TestRotateCompresses(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "net-finder.log")
	c := newClock()
	w, err := openFile(FileConfig{Path: p, Compress: true}, c.now, 100)
	if err != nil {
		t.Fatal(err)
	}
	first := "2026/12/06 11:00:00 [INFO] first line of the old file\n"
	w.Write([]byte(first))
	w.Write([]byte(strings.Repeat("x", 70) + "\n"))
	w.Close()

	got := listDir(t, dir)
	want := []string{"net-finder-2026-12-06T11-00-00.000.log.gz", "net-finder.log"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("files %v, want %v", got, want)
	}
	gz := filepath.Join(dir, want[0])
	if s := readGzip(t, gz); s != first {
		t.Fatalf("gzip holds %q, want %q", s, first)
	}
	if fi, _ := os.Stat(gz); fi.Mode().Perm() != 0600 {
		t.Errorf("gzip mode %v", fi.Mode().Perm())
	}
}

func TestRemoveByCount(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "net-finder.log")
	c := newClock()
	w, err := openFile(FileConfig{Path: p, MaxBackups: 2, Compress: true}, c.now, 10)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		w.Write([]byte{'0' + byte(i), '\n'})
		w.Write([]byte(strings.Repeat("z", 10)))
		c.add(time.Minute)
	}
	w.Close()
	// Every write past the first rotates: 9 rotations, the last 2 kept.
	got := listDir(t, dir)
	want := []string{"net-finder-2026-12-06T11-04-00.000_1.log.gz", "net-finder-2026-12-06T11-04-00.000.log.gz", "net-finder.log"}
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("files %v, want %v", got, want)
	}
	if s := readGzip(t, filepath.Join(dir, "net-finder-2026-12-06T11-04-00.000_1.log.gz")); s != "4\n" {
		t.Fatalf("newest backup holds %q", s)
	}
}

func TestRemoveByAge(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "net-finder.log")
	c := newClock()
	old := []string{
		"net-finder-2026-11-01T10-00-00.000.log.gz", // 35 days
		"net-finder-2026-11-05T10-00-00.000.log",    // 31 days
		"net-finder-2026-11-10T10-00-00.000.log",    // 26 days
		"net-finder-2026-12-01T10-00-00.000.log.gz", // 5 days
	}
	for _, n := range old {
		os.WriteFile(filepath.Join(dir, n), []byte("old\n"), 0600)
	}
	// Files that only look similar are left alone.
	os.WriteFile(filepath.Join(dir, "net-finder-notes.log"), []byte("x"), 0600)
	os.WriteFile(filepath.Join(dir, "other-2026-11-01T10-00-00.000.log"), []byte("x"), 0600)

	w, err := openFile(FileConfig{Path: p, MaxAgeDays: 30}, c.now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	want := []string{
		"net-finder-2026-11-10T10-00-00.000.log",
		"net-finder-2026-12-01T10-00-00.000.log.gz",
		"net-finder-notes.log",
		"net-finder.log",
		"other-2026-11-01T10-00-00.000.log",
	}
	if got := listDir(t, dir); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("files %v, want %v", got, want)
	}

	// 0 keeps every age and count.
	os.WriteFile(filepath.Join(dir, old[0]), []byte("old\n"), 0600)
	w, _ = openFile(FileConfig{Path: p}, c.now, 1<<20)
	w.Close()
	if got := listDir(t, dir); len(got) != 6 {
		t.Fatalf("limits of 0 removed files: %v", got)
	}
}

func TestLoggerWritesFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "net-finder.log")
	w, err := openFile(FileConfig{Path: p}, newClock().now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	l := New(nil)
	l.now = fixedClock()
	l.SetFile(w)
	l.Debugf("not written")
	l.Warnf("written %d", 1)
	if l.File() != w {
		t.Fatal("File() does not return the writer")
	}
	l.SetFile(nil)
	l.Infof("after removing the file")
	b, _ := os.ReadFile(p)
	if string(b) != "2026/12/06 11:52:16 [WARN] written 1\n" {
		t.Fatalf("file %q", b)
	}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Fatal("SetFile(nil) left the old file open")
	}
}

func TestCheckPath(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "net-finder.log")
	w, err := openFile(FileConfig{Path: logPath}, newClock().now, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(Entry{Time: "2026/12/06 11:52:16", Level: "info", Message: "Mode: both"}.Line()))
	w.Close()
	other := filepath.Join(dir, "authorized_keys")
	os.WriteFile(other, []byte("ssh-ed25519 AAAA key\n"), 0644)
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, nil, 0644)
	link := filepath.Join(dir, "link.log")
	os.Symlink(logPath, link)
	etcLink := filepath.Join(dir, "etc-link")
	os.Symlink("/etc", etcLink)

	for _, tc := range []struct {
		path string
		ok   bool
	}{
		{filepath.Join(dir, "new", "net-finder.log"), true},
		{logPath, true},
		{"/etcetera/net-finder.log", true},
		{"/libfoo/net-finder.log", true},
		{"/etc/passwd", false},
		{"/etc", false},
		{"/etc/net-finder/new.log", false},
		{"/proc/self/environ", false},
		{"/sys/kernel/x", false},
		{"/dev/sda", false},
		{"/boot/grub/grub.cfg", false},
		{"/usr/local/bin/x", false},
		{"/bin/sh", false},
		{"/sbin/init", false},
		{"/lib/x", false},
		{"/lib64/x", false},
		{"/tmp/../etc/shadow", false},
		{filepath.Join(etcLink, "new.log"), false},
		{other, false},
		{empty, false},
		{link, false},
		{dir, false},
		{"relative.log", false},
		{filepath.Join(dir, ".ssh", "authorized_keys"), false}, // new, not a .log name
		{filepath.Join(dir, "crontabs", "root"), false},
		{filepath.Join(dir, "net-finder.txt"), false},
	} {
		err := CheckPath(tc.path)
		if (err == nil) != tc.ok {
			t.Errorf("CheckPath(%q) = %v, want ok=%v", tc.path, err, tc.ok)
		}
	}
}

func TestOpenRefusesLinkAndSystemDir(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("not a log\n"), 0644)
	link := filepath.Join(dir, "net-finder.log")
	os.Symlink(target, link)
	if w, err := openFile(FileConfig{Path: link}, newClock().now, 1<<20); err == nil {
		w.Close()
		t.Fatal("opened a symbolic link")
	}
	fi, _ := os.Stat(target)
	b, _ := os.ReadFile(target)
	if fi.Mode().Perm() != 0644 || string(b) != "not a log\n" {
		t.Fatalf("link target changed: mode %v, %q", fi.Mode().Perm(), b)
	}

	_, err := openFile(FileConfig{Path: "/etc/net-finder-test.log"}, newClock().now, 1<<20)
	if err == nil || !strings.Contains(err.Error(), "system files") {
		t.Fatalf("open in /etc: %v, want the system folder refused", err)
	}
}

func TestCompressDoesNotFollowTmpLink(t *testing.T) {
	for _, dangling := range []bool{false, true} {
		t.Run(map[bool]string{false: "target", true: "dangling"}[dangling], func(t *testing.T) {
			testCompressTmpLink(t, dangling)
		})
	}
}

func testCompressTmpLink(t *testing.T, dangling bool) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if !dangling {
		os.WriteFile(victim, []byte("keep me\n"), 0644)
	}
	src := filepath.Join(dir, "net-finder-2026-12-06T11-00-00.000.log")
	os.WriteFile(src, []byte("old log\n"), 0600)
	if err := os.Symlink(victim, src+".gz.tmp"); err != nil {
		t.Fatal(err)
	}
	if err := compress(src); err != nil {
		t.Fatalf("compress: %v", err)
	}
	b, err := os.ReadFile(victim)
	if dangling {
		if !os.IsNotExist(err) {
			t.Errorf("dangling link target was created: %q, %v", b, err)
		}
	} else if string(b) != "keep me\n" {
		t.Errorf("link target changed: %q", b)
	}
	if fi, err := os.Lstat(src + ".gz"); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("archive is not a regular file: %v", err)
	}
	if s := readGzip(t, src+".gz"); s != "old log\n" {
		t.Errorf("gzip holds %q", s)
	}
	if got := strings.Join(listDir(t, dir), " "); got != "net-finder-2026-12-06T11-00-00.000.log.gz" {
		t.Errorf("files left: %s", got)
	}
}

func TestCompressReplacesLeftoverTmp(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "net-finder-2026-12-06T11-00-00.000.log")
	os.WriteFile(src, []byte("old log\n"), 0600)
	os.WriteFile(src+".gz.tmp", []byte(strings.Repeat("partial", 100)), 0644)
	if err := compress(src); err != nil {
		t.Fatal(err)
	}
	if s := readGzip(t, src+".gz"); s != "old log\n" {
		t.Errorf("gzip holds %q", s)
	}
	if fi, _ := os.Stat(src + ".gz"); fi.Mode().Perm() != 0600 {
		t.Errorf("gzip mode %v", fi.Mode().Perm())
	}
	if got := strings.Join(listDir(t, dir), " "); got != "net-finder-2026-12-06T11-00-00.000.log.gz" {
		t.Errorf("files left: %s", got)
	}
}

func TestCompressDoesNotReadLinkedSource(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("not a log\n"), 0600)
	src := filepath.Join(dir, "net-finder-2026-12-06T11-00-00.000.log")
	os.Symlink(secret, src)
	if err := compress(src); err == nil {
		t.Error("compressed through a symbolic link")
	}
	if _, err := os.Lstat(src + ".gz"); !os.IsNotExist(err) {
		t.Errorf("archive of the link target written: %v", err)
	}
	if b, _ := os.ReadFile(secret); string(b) != "not a log\n" {
		t.Errorf("link target changed: %q", b)
	}
}

func TestCompressReplacesArchiveLink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep me\n"), 0644)
	src := filepath.Join(dir, "net-finder-2026-12-06T11-00-00.000.log")
	os.WriteFile(src, []byte("old log\n"), 0600)
	os.Symlink(victim, src+".gz")
	if err := compress(src); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep me\n" {
		t.Errorf("link target changed: %q", b)
	}
	if fi, err := os.Lstat(src + ".gz"); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("archive is not a regular file: %v", err)
	}
	if s := readGzip(t, src+".gz"); s != "old log\n" {
		t.Errorf("gzip holds %q", s)
	}
}
