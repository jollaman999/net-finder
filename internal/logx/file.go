package logx

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// FileConfig says where the log file goes and how it is rotated.
type FileConfig struct {
	Path       string
	MaxSizeMB  int  // rotate when the file would grow past this
	MaxBackups int  // rotated files to keep, 0 keeps all
	MaxAgeDays int  // remove rotated files older than this, 0 keeps all
	Compress   bool // gzip rotated files
}

// backupLayout is the time stamp in a rotated file's name,
// net-finder-2026-12-06T11-52-16.000.log for net-finder.log.
const backupLayout = "2006-01-02T15-04-05.000"

// FileWriter is a log file that rotates itself by size. A rotated file is
// renamed with the time it was rotated; compressing it and removing old
// ones happen in the background.
type FileWriter struct {
	cfg     FileConfig
	maxSize int64
	now     func() time.Time

	mu     sync.Mutex
	f      *os.File
	size   int64
	closed bool

	millCh   chan struct{}
	millDone chan struct{}
}

// OpenFile opens (or creates) cfg.Path for appending, creating its
// directory with mode 0700. The file is kept at mode 0600.
func OpenFile(cfg FileConfig) (*FileWriter, error) {
	return openFile(cfg, time.Now, int64(cfg.MaxSizeMB)<<20)
}

func openFile(cfg FileConfig, now func() time.Time, maxSize int64) (*FileWriter, error) {
	if cfg.Path == "" {
		return nil, errors.New("no log file path")
	}
	w := &FileWriter{
		cfg:      cfg,
		maxSize:  maxSize,
		now:      now,
		millCh:   make(chan struct{}, 1),
		millDone: make(chan struct{}),
	}
	if err := w.open(); err != nil {
		return nil, err
	}
	go w.millLoop()
	w.millCh <- struct{}{}
	return w, nil
}

func (w *FileWriter) open() error {
	if err := checkSystemDir(w.cfg.Path); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(w.cfg.Path), 0700); err != nil {
		return err
	}
	// O_NOFOLLOW: a symbolic link put at the path is not followed to
	// whatever it points at.
	f, err := os.OpenFile(w.cfg.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return fmt.Errorf("%s is not a regular file", w.cfg.Path)
	}
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	w.f, w.size = f, fi.Size()
	return nil
}

// systemDirs hold the operating system's own files. The log file is never
// written, created or rotated in them.
var systemDirs = []string{"/etc", "/proc", "/sys", "/dev", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"}

// checkSystemDir refuses a path in one of systemDirs, either as written or
// once the symbolic links in its existing folders are followed.
func checkSystemDir(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s is not an absolute path", path)
	}
	path = filepath.Clean(path)
	paths := []string{path}
	dir, rest := filepath.Dir(path), filepath.Base(path)
	for {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			paths = append(paths, filepath.Join(real, rest))
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		rest = filepath.Join(filepath.Base(dir), rest)
		dir = parent
	}
	for _, p := range paths {
		for _, d := range systemDirs {
			if p == d || strings.HasPrefix(p, d+"/") {
				return fmt.Errorf("%s is in %s, which holds system files", path, d)
			}
		}
	}
	return nil
}

// CheckPath says why path cannot be made the log file: it is in a system
// folder (/etc, /usr, /proc and the like), or something other than a log
// file this logger wrote is already there, or nothing is there yet and the
// name does not end in .log. The file is opened as root and kept at mode
// 0600, appended to, rotated and served by the log download, so it must not
// be pointed at a file of the system or of another program, nor create one
// another program would read (an authorized_keys, a crontab).
func CheckPath(path string) error {
	if err := checkSystemDir(path); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if filepath.Ext(path) != ".log" {
			return fmt.Errorf("%s: a new log file's name must end in .log", path)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s exists and is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, logHeadLen)
	n, _ := io.ReadFull(f, head)
	if !isLogHead(head[:n]) {
		return fmt.Errorf("%s exists and is not a net-finder log file; remove it or choose another path", path)
	}
	return nil
}

// logHeadLen is enough of a file to hold the time and the longest level
// tag of its first line: "2006/01/02 15:04:05 [ERROR] ".
const logHeadLen = len(TimeLayout) + len(" [ERROR] ")

// isLogHead reports whether b starts the way every line this logger writes
// does: the time, then the level in brackets.
func isLogHead(b []byte) bool {
	if len(b) < len(TimeLayout) {
		return false
	}
	if _, err := time.Parse(TimeLayout, string(b[:len(TimeLayout)])); err != nil {
		return false
	}
	rest := string(b[len(TimeLayout):])
	for _, n := range levelNames {
		if strings.HasPrefix(rest, " ["+strings.ToUpper(n)+"] ") {
			return true
		}
	}
	return false
}

// Path is the file being written.
func (w *FileWriter) Path() string { return w.cfg.Path }

// Size is the current file's length in bytes.
func (w *FileWriter) Size() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.size
}

// Write appends p, rotating first when p would take the file past the
// size limit. A single write larger than the limit still goes into one file.
func (w *FileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, os.ErrClosed
	}
	if w.f == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	if w.size > 0 && w.size+int64(len(p)) > w.maxSize {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *FileWriter) rotate() error {
	if err := w.f.Close(); err != nil {
		return err
	}
	w.f = nil
	if err := os.Rename(w.cfg.Path, w.backupPath()); err != nil {
		return err
	}
	if err := w.open(); err != nil {
		return err
	}
	select {
	case w.millCh <- struct{}{}:
	default:
	}
	return nil
}

func (w *FileWriter) nameParts() (dir, prefix, ext string) {
	dir = filepath.Dir(w.cfg.Path)
	base := filepath.Base(w.cfg.Path)
	ext = filepath.Ext(base)
	return dir, strings.TrimSuffix(base, ext) + "-", ext
}

// backupPath is a free name for the file being rotated now.
func (w *FileWriter) backupPath() string {
	dir, prefix, ext := w.nameParts()
	stamp := w.now().Format(backupLayout)
	for i := 0; ; i++ {
		name := prefix + stamp + ext
		if i > 0 {
			name = fmt.Sprintf("%s%s_%d%s", prefix, stamp, i, ext)
		}
		p := filepath.Join(dir, name)
		if !exists(p) && !exists(p+".gz") {
			return p
		}
	}
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// Close closes the file and waits for compression and clean-up to finish.
func (w *FileWriter) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	var err error
	if w.f != nil {
		err = w.f.Close()
		w.f = nil
	}
	close(w.millCh)
	w.mu.Unlock()
	<-w.millDone
	return err
}

func (w *FileWriter) millLoop() {
	defer close(w.millDone)
	for range w.millCh {
		w.mill()
	}
}

type backup struct {
	t     time.Time
	files []string // the plain and the .gz file, whichever exist
	plain string
}

// backups lists the rotated files, newest first.
func (w *FileWriter) backups() []*backup {
	dir, prefix, ext := w.nameParts()
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	byStamp := map[string]*backup{}
	for _, e := range ents {
		name := e.Name()
		if !e.Type().IsRegular() || !strings.HasPrefix(name, prefix) {
			continue
		}
		rest := strings.TrimPrefix(name, prefix)
		gz := strings.HasSuffix(rest, ext+".gz")
		if gz {
			rest = strings.TrimSuffix(rest, ext+".gz")
		} else if strings.HasSuffix(rest, ext) {
			rest = strings.TrimSuffix(rest, ext)
		} else {
			continue
		}
		stamp, _, _ := strings.Cut(rest, "_")
		t, err := time.ParseInLocation(backupLayout, stamp, w.now().Location())
		if err != nil {
			continue
		}
		b := byStamp[rest]
		if b == nil {
			b = &backup{t: t}
			byStamp[rest] = b
		}
		p := filepath.Join(dir, name)
		b.files = append(b.files, p)
		if !gz {
			b.plain = p
		}
	}
	out := make([]*backup, 0, len(byStamp))
	for _, b := range byStamp {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].t.Equal(out[j].t) {
			return out[i].t.After(out[j].t)
		}
		return out[i].files[0] > out[j].files[0]
	})
	return out
}

// mill removes rotated files past the count and age limits, then
// compresses the rest when asked to.
func (w *FileWriter) mill() {
	cutoff := time.Time{}
	if w.cfg.MaxAgeDays > 0 {
		cutoff = w.now().Add(-time.Duration(w.cfg.MaxAgeDays) * 24 * time.Hour)
	}
	for i, b := range w.backups() {
		if (w.cfg.MaxBackups > 0 && i >= w.cfg.MaxBackups) || (!cutoff.IsZero() && b.t.Before(cutoff)) {
			for _, f := range b.files {
				os.Remove(f)
			}
			continue
		}
		if w.cfg.Compress && b.plain != "" {
			if err := compress(b.plain); err != nil {
				fmt.Fprintf(os.Stderr, "%s [ERROR] Compressing %s: %v\n", w.now().Format(TimeLayout), b.plain, err)
			}
		}
	}
}

// compress writes src.gz (mode 0600) through a temporary file and removes
// src once the archive is complete. Neither src nor the temporary file is
// opened through a symbolic link.
func compress(src string) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	dst := src + ".gz"
	tmp := dst + ".tmp"
	out, err := createNew(tmp)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	zw := gzip.NewWriter(out)
	if _, err := io.Copy(zw, in); err != nil {
		out.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	return os.Remove(src)
}

// createNew creates p (mode 0600) and never opens a file that is already
// there. A leftover from an interrupted run, a plain file or a symbolic
// link, is removed (the link itself, not what it points to) and the create
// is tried once more.
func createNew(p string) (*os.File, error) {
	const flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL | syscall.O_NOFOLLOW
	f, err := os.OpenFile(p, flags, 0600)
	if errors.Is(err, os.ErrExist) {
		if err := os.Remove(p); err != nil {
			return nil, err
		}
		f, err = os.OpenFile(p, flags, 0600)
	}
	return f, err
}
