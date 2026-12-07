package install

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func init() {
	checkExecutableDir = refuseUnsafeExecutableDir
}

// maxSymbolicLinks is how many links the walk follows, as many as a Linux
// lookup does.
const maxSymbolicLinks = 40

// dirEntry is what the walk reads of one path, without following it.
type dirEntry struct {
	uid    uint32
	gid    uint32
	mode   fs.FileMode
	target string     // what a symbolic link points at
	acl    []aclEntry // the access ACL of a directory, nil where it has none
}

// aclTag says whom an access ACL entry is about, with the values Linux keeps.
type aclTag uint16

const (
	aclUserObj  aclTag = 0x01
	aclUser     aclTag = 0x02
	aclGroupObj aclTag = 0x04
	aclGroup    aclTag = 0x08
	aclMask     aclTag = 0x10
	aclOther    aclTag = 0x20
)

const aclWrite = 0o2

// aclEntry is one entry of an access ACL. id is the uid of an aclUser entry
// and the gid of an aclGroup one.
type aclEntry struct {
	tag  aclTag
	perm uint16
	id   uint32
}

// lstatFunc reads one path the way lstat does. It is handed in so a test,
// which cannot make directories root owns, can hold the judgement.
type lstatFunc func(path string) (dirEntry, error)

func refuseUnsafeExecutableDir(executable string) error {
	return checkExecutableDirs(executable, lstatDir)
}

// lstatDir reads owner, group, mode, link target and access ACL of path.
func lstatDir(path string) (dirEntry, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return dirEntry{}, err
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return dirEntry{}, fmt.Errorf("the system did not say who owns %s", path)
	}

	entry := dirEntry{uid: stat.Uid, gid: stat.Gid, mode: info.Mode()}

	if info.Mode()&fs.ModeSymlink != 0 {
		entry.target, err = os.Readlink(path)
		if err != nil {
			return dirEntry{}, err
		}
	}

	if info.IsDir() {
		entry.acl, err = readAccessACL(path)
		if err != nil {
			return dirEntry{}, err
		}
	}

	return entry, nil
}

// checkExecutableDirs refuses executable when somebody other than root could
// put another file at its path.
//
// The service runs that file as root, and whoever can write to a directory on
// the way to it can rename a file of their own over it, or rename the
// directory. So each one from / down has to be owned by root and writable by
// nobody else: not by its group unless that is gid 0, not by a user or group
// its access ACL names unless that is uid 0 or gid 0, and not by everybody
// unless it has the sticky bit. Symbolic links on the way are followed and
// have to be owned by root. A directory that does not exist yet passes: the
// install makes it as root.
func checkExecutableDirs(executable string, lstat lstatFunc) error {
	dir, err := filepath.Abs(filepath.Dir(executable))
	if err != nil {
		return fmt.Errorf("failed to work out the directory the executable %s goes in: %w", executable, err)
	}

	current := string(filepath.Separator)

	entry, err := lstat(current)
	if err != nil {
		return fmt.Errorf("failed to read who owns %s, which the executable %s goes under: %w",
			current, executable, err)
	}

	problems := unsafeDirProblems(entry)
	if len(problems) > 0 {
		return refuseExecutableDir(executable, current, problems)
	}

	rest := pathNames(dir)
	links := 0

	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]

		switch name {
		case "", ".":
			continue
		case "..":
			current = filepath.Dir(current)

			continue
		}

		next := filepath.Join(current, name)

		entry, err := lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}

		if err != nil {
			return fmt.Errorf("failed to read who owns %s, which the executable %s goes under: %w",
				next, executable, err)
		}

		if entry.mode&fs.ModeSymlink != 0 {
			if entry.uid != 0 {
				return refuseExecutableDir(executable, next,
					[]string{"is a symbolic link owned by " + ownerText(entry.uid) + ", not by root"})
			}

			links++
			if links > maxSymbolicLinks {
				return fmt.Errorf("the executable %s goes under more than %d symbolic links", executable, maxSymbolicLinks)
			}

			if filepath.IsAbs(entry.target) {
				current = string(filepath.Separator)
			}

			rest = append(pathNames(entry.target), rest...)

			continue
		}

		if !entry.mode.IsDir() {
			return fmt.Errorf("the executable %s cannot be installed: %s is on its path and is not a directory",
				executable, next)
		}

		problems := unsafeDirProblems(entry)
		if len(problems) > 0 {
			return refuseExecutableDir(executable, next, problems)
		}

		current = next
	}

	return nil
}

func pathNames(path string) []string {
	var names []string

	for _, name := range strings.Split(path, string(filepath.Separator)) {
		if name != "" {
			names = append(names, name)
		}
	}

	return names
}

// unsafeDirProblems answers what lets somebody other than root rename a file
// in a directory, nothing for a directory that is safe.
func unsafeDirProblems(entry dirEntry) []string {
	var problems []string

	if entry.uid != 0 {
		problems = append(problems, "is owned by "+ownerText(entry.uid)+", not by root")
	}

	if entry.mode&fs.ModeSticky == 0 {
		if groupCanWrite(entry) && entry.gid != 0 {
			problems = append(problems, "can be written to by its group, "+groupText(entry.gid)+
				", and has no sticky bit")
		}

		for _, named := range entry.acl {
			if !aclEntryCanWrite(entry.acl, named) {
				continue
			}

			switch {
			case named.tag == aclUser && named.id != 0:
				problems = append(problems, "can be written to by "+ownerText(named.id)+
					" through its ACL, and has no sticky bit")
			case named.tag == aclGroup && named.id != 0:
				problems = append(problems, "can be written to by "+groupText(named.id)+
					" through its ACL, and has no sticky bit")
			}
		}

		if entry.mode.Perm()&0o002 != 0 {
			problems = append(problems, "can be written to by every user, and has no sticky bit")
		}
	}

	return problems
}

// groupCanWrite answers whether the owning group may write. With an access
// ACL the group bits of the mode are the ACL's mask, and the owning group's
// own entry under that mask is what counts.
func groupCanWrite(entry dirEntry) bool {
	for _, owning := range entry.acl {
		if owning.tag == aclGroupObj {
			return aclEntryCanWrite(entry.acl, owning)
		}
	}

	return entry.mode.Perm()&0o020 != 0
}

// aclEntryCanWrite answers whether entry, one of acl, lets whom it names
// write, under the mask where there is one.
func aclEntryCanWrite(acl []aclEntry, entry aclEntry) bool {
	if entry.perm&aclWrite == 0 {
		return false
	}

	switch entry.tag {
	case aclUser, aclGroup, aclGroupObj:
	default:
		return false
	}

	for _, mask := range acl {
		if mask.tag == aclMask {
			return mask.perm&aclWrite != 0
		}
	}

	return true
}

func refuseExecutableDir(executable string, dir string, problems []string) error {
	return fmt.Errorf("the executable cannot be installed at %s: %s %s.\n"+
		"The service runs it as root, and whoever can write to a directory it is under can put a file "+
		"of their own in its place, which root then runs the next time the service starts.\n"+
		"Name a place only root can write to with -bin, or make %s, and every directory above it, owned by "+
		"root and not writable by other users, nor by its group unless that group is gid 0, nor by a user "+
		"or a group its ACL names unless that is uid 0 or gid 0",
		executable, dir, strings.Join(problems, " and "), dir)
}

func ownerText(uid uint32) string {
	text := "uid " + strconv.FormatUint(uint64(uid), 10)

	found, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err == nil && found.Username != "" {
		text += " (" + found.Username + ")"
	}

	return text
}

func groupText(gid uint32) string {
	text := "gid " + strconv.FormatUint(uint64(gid), 10)

	found, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10))
	if err == nil && found.Name != "" {
		text += " (" + found.Name + ")"
	}

	return text
}

// accessACLAttr is the extended attribute Linux keeps the access ACL in.
const accessACLAttr = "system.posix_acl_access"

// aclXattrVersion is the version at the head of accessACLAttr.
const aclXattrVersion = 2

// The head is a 32 bit version; each entry a 16 bit tag, 16 bits of
// permissions and a 32 bit id, little endian.
const (
	aclXattrHeaderSize = 4
	aclXattrEntrySize  = 8
)

const readAccessACLAttempts = 3

// readAccessACL reads the access ACL of path without following it, nil where
// it has none or its filesystem has no ACLs.
func readAccessACL(path string) ([]aclEntry, error) {
	for range readAccessACLAttempts {
		size, err := unix.Lgetxattr(path, accessACLAttr, nil)
		if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.EOPNOTSUPP) {
			return nil, nil
		}

		if err != nil {
			return nil, fmt.Errorf("failed to read the ACL of %s: %w", path, err)
		}

		value := make([]byte, size)

		size, err = unix.Lgetxattr(path, accessACLAttr, value)
		if errors.Is(err, unix.ERANGE) {
			continue
		}

		if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.EOPNOTSUPP) {
			return nil, nil
		}

		if err != nil {
			return nil, fmt.Errorf("failed to read the ACL of %s: %w", path, err)
		}

		acl, err := parseAccessACL(value[:size])
		if err != nil {
			return nil, fmt.Errorf("the ACL of %s cannot be read: %w", path, err)
		}

		return acl, nil
	}

	return nil, fmt.Errorf("failed to read the ACL of %s: it kept changing while it was read", path)
}

// parseAccessACL reads the entries out of the value of accessACLAttr. A value
// not laid out the way the kernel lays it out is an error, not an empty ACL.
func parseAccessACL(value []byte) ([]aclEntry, error) {
	if len(value) < aclXattrHeaderSize || (len(value)-aclXattrHeaderSize)%aclXattrEntrySize != 0 {
		return nil, fmt.Errorf("it is %d bytes long, which is not a version and whole entries", len(value))
	}

	version := binary.LittleEndian.Uint32(value)
	if version != aclXattrVersion {
		return nil, fmt.Errorf("it is version %d, not version %d", version, aclXattrVersion)
	}

	entries := value[aclXattrHeaderSize:]
	acl := make([]aclEntry, 0, len(entries)/aclXattrEntrySize)

	for len(entries) > 0 {
		acl = append(acl, aclEntry{
			tag:  aclTag(binary.LittleEndian.Uint16(entries)),
			perm: binary.LittleEndian.Uint16(entries[2:]),
			id:   binary.LittleEndian.Uint32(entries[4:]),
		})

		entries = entries[aclXattrEntrySize:]
	}

	return acl, nil
}
