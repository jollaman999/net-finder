package install

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ErrOpenFilesUnknown is what is answered when the files the running service
// has open cannot be read: it is not running, or /proc could not be read.
var ErrOpenFilesUnknown = errors.New("the files the running service has open could not be read")

// walSuffix and shmSuffix are the files SQLite keeps beside the database in
// write-ahead log mode, which internal/db opens it in.
const (
	walSuffix = "-wal"
	shmSuffix = "-shm"
)

// procRoot is the process tree the open files are read from. A test points it
// at a directory of its own.
var procRoot = "/proc"

// databaseAmong picks the database out of the files the running service has
// open: the one file whose write-ahead log is open beside it. More than one
// such pair is not answered, since net-finder opens one database.
func databaseAmong(files []string) (string, error) {
	open := make(map[string]bool, len(files))
	for _, file := range files {
		open[file] = true
	}

	var found []string

	for _, file := range files {
		if strings.HasSuffix(file, walSuffix) || strings.HasSuffix(file, shmSuffix) {
			continue
		}

		if open[file+walSuffix] {
			found = append(found, file)
		}
	}

	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return "", fmt.Errorf("%w: none of the files it has open is a database with its %s beside it. "+
			"It has these open: %s", ErrOpenFilesUnknown, walSuffix, openFilesText(files))
	default:
		return "", fmt.Errorf("%w: it has more than one database open: %s",
			ErrOpenFilesUnknown, strings.Join(found, ", "))
	}
}

func openFilesText(files []string) string {
	if len(files) == 0 {
		return "no files at all"
	}

	return strings.Join(files, ", ")
}

// notAFilePrefixes are what a descriptor points at that is not a file of this
// installation.
var notAFilePrefixes = []string{
	"socket:",
	"anon_inode:",
	"pipe:",
	"/dev/",
	"/proc/",
	"/sys/",
}

// deletedSuffix is what Linux appends to the target of a descriptor whose file
// has been unlinked.
const deletedSuffix = " (deleted)"

// openFilePath answers the path a descriptor names and whether it is a file.
func openFilePath(target string) (string, bool) {
	target = strings.TrimSpace(target)

	if target == "" || strings.HasSuffix(target, deletedSuffix) || !strings.HasPrefix(target, "/") {
		return "", false
	}

	for _, prefix := range notAFilePrefixes {
		if strings.HasPrefix(target, prefix) {
			return "", false
		}
	}

	return target, true
}

// openFilesOfPID answers the files process pid holds open, sorted, each once.
func openFilesOfPID(pid int) ([]string, error) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid), "fd")

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %s could not be read: %w", ErrOpenFilesUnknown, dir, err)
	}

	seen := map[string]bool{}
	paths := make([]string, 0, len(entries))

	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(dir, entry.Name()))
		if err != nil {
			// Closed between the listing and the read.
			continue
		}

		path, ok := openFilePath(target)
		if !ok || seen[path] {
			continue
		}

		seen[path] = true
		paths = append(paths, path)
	}

	sort.Strings(paths)

	return paths, nil
}
