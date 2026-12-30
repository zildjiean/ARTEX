package server

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// wsEntryWatch tells whether the directory entry a file was opened through still
// exists. Start it before the open.
type wsEntryWatch struct {
	dir  *os.Root
	name string
	// events is an inotify descriptor for a name the kernel's path cannot decide,
	// else -1.
	events int
	gone   bool // an event named the entry; reading the events consumes them
}

// deletedSuffix is what the kernel appends to the path of an open file whose entry
// was removed.
const deletedSuffix = " (deleted)"

var inotifyInit = unix.InotifyInit1 // replaced in a test

// wsWatchEntry starts to watch the entry name of the pinned directory dir. The path
// of a file called "x (deleted)" is also the path of a removed file "x", which a
// rename can make of it, so for such a name the directory reports its changes.
func wsWatchEntry(dir *os.Root, name string) (*wsEntryWatch, error) {
	w := &wsEntryWatch{dir: dir, name: name, events: -1}
	if !strings.HasSuffix(name, deletedSuffix) {
		return w, nil
	}
	parent, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	fd, err := inotifyInit(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		return nil, fmt.Errorf("watch the directory: %w", err)
	}
	err = withFd(parent, func(dirFd int) error {
		_, err := unix.InotifyAddWatch(fd, "/proc/self/fd/"+strconv.Itoa(dirFd),
			unix.IN_ONLYDIR|unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO)
		return err
	})
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("watch the directory: %w", err)
	}
	w.events = fd
	return w, nil
}

func (w *wsEntryWatch) close() {
	if w != nil && w.events >= 0 {
		_ = unix.Close(w.events)
	}
}

// exists reports whether the entry f was opened through is still there. Call it after
// the link count of f was read: a second link removed between the open and the stat
// leaves a count of one, but the kernel marks the entry of the open file as deleted
// for good, even when the name is linked again. A count of one while the entry exists
// therefore means that it is the only link.
//
// The count falls shortly before the entry is marked and the event is sent. The kernel
// holds the lock of the parent directory over all of it, and listing the directory
// takes the same lock, so the list below waits for a removal that is under way. An
// entry moved to another directory, where that lock does not help, no longer has the
// expected path, and its move was reported.
func (w *wsEntryWatch) exists(f *os.File) bool {
	parent, err := w.dir.Open(".")
	if err != nil {
		return false
	}
	defer parent.Close()
	if _, err := parent.Readdirnames(1); err != nil {
		return false
	}
	if w.events >= 0 {
		w.gone = w.gone || !w.untouched()
		return !w.gone
	}
	parentPath, err := openedPath(parent)
	if err != nil {
		return false
	}
	path, err := openedPath(f)
	return err == nil && path == filepath.Join(parentPath, w.name)
}

// untouched reports whether no event since the last call names the entry. A lost event or a
// directory too busy to read them all counts as a change.
func (w *wsEntryWatch) untouched() bool {
	buf := make([]byte, 64<<10)
	for range 64 {
		n, err := unix.Read(w.events, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			return true
		}
		if err != nil || n <= 0 {
			return false
		}
		// struct inotify_event: wd, mask, cookie, len (4 bytes each), then the name
		// padded with NUL bytes.
		for rest := buf[:n]; len(rest) > 0; {
			if len(rest) < unix.SizeofInotifyEvent {
				return false
			}
			mask := binary.NativeEndian.Uint32(rest[4:])
			end := unix.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(rest[12:]))
			if end > len(rest) || mask&unix.IN_Q_OVERFLOW != 0 {
				return false
			}
			if string(bytes.TrimRight(rest[unix.SizeofInotifyEvent:end], "\x00")) == w.name {
				return false
			}
			rest = rest[end:]
		}
	}
	return false
}

// openedPath returns the kernel's current path of an open file.
func openedPath(f *os.File) (path string, err error) {
	err = withFd(f, func(fd int) error {
		path, err = os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
		return err
	})
	return path, err
}

// withFd calls fn with the descriptor of f, which stays open meanwhile.
func withFd(f *os.File, fn func(fd int) error) error {
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := conn.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}
