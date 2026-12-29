package server

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// wsOpenedNameExists reports whether the directory entry f was opened through, rel
// below dir, still exists. Call it after the link count of f was read: a second link
// removed between the open and the stat leaves a count of one, but the kernel marks
// the entry of the open file as deleted for good, even when the name is linked again.
// A count of one while the entry exists therefore means that rel is the only link.
//
// The count falls shortly before the entry is marked. The kernel holds the lock of
// the parent directory over both, and listing the directory takes the same lock, so
// the list below waits for a removal that is under way. An entry moved to another
// directory, where that lock does not help, no longer has the expected path.
func wsOpenedNameExists(dir *os.Root, rel string, f *os.File) bool {
	const deleted = " (deleted)" // appended by the kernel, so a name that ends so is ambiguous
	if strings.HasSuffix(rel, deleted) {
		return false
	}
	parent, err := dir.OpenFile(filepath.Dir(rel), os.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return false
	}
	defer parent.Close()
	if _, err := parent.Readdirnames(1); err != nil {
		return false
	}
	parentPath, ok := openedPath(parent)
	if !ok {
		return false
	}
	path, ok := openedPath(f)
	return ok && path == filepath.Join(parentPath, filepath.Base(rel))
}

// openedPath returns the kernel's current path of an open file.
func openedPath(f *os.File) (string, bool) {
	conn, err := f.SyscallConn()
	if err != nil {
		return "", false
	}
	var path string
	cerr := conn.Control(func(fd uintptr) {
		path, err = os.Readlink("/proc/self/fd/" + strconv.Itoa(int(fd)))
	})
	return path, cerr == nil && err == nil
}
