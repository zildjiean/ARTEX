package server

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
)

// errWorkspaceNotRegular refuses a directory, pipe, socket or device.
var errWorkspaceNotRegular = errors.New("not a regular file")

// wsOpenTries bounds how often a file that is replaced while it is opened is tried.
const wsOpenTries = 6

// wsOpenHook is an optional test hook that wsOpenExisting calls right before and right
// after the open, so that tests can replace the file there (always nil in production).
var wsOpenHook func(opened bool)

// wsRetryChanged repeats open while it reports errWorkspaceTargetChanged: a program
// that saves by renaming a new file over the old one can do so between the check and
// the open. Every try makes all checks again, and every other error is final.
func wsRetryChanged(open func() error) error {
	for try := 1; ; try++ {
		err := open()
		if try == wsOpenTries || !errors.Is(err, errWorkspaceTargetChanged) {
			return err
		}
		time.Sleep(time.Duration(try) * time.Millisecond)
	}
}

// wsCheckTarget refuses an existing entry that is not a regular file with one link.
func wsCheckTarget(fi os.FileInfo) error {
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return errRootPathSymlink
	case fi.IsDir():
		return errWorkspaceTargetIsDir
	case !fi.Mode().IsRegular():
		return errWorkspaceNotRegular
	case wsFileHasMultipleLinks(fi):
		return errWorkspaceMultipleLinks
	}
	return nil
}

// wsOpenExisting opens the file name in the pinned directory dir without waiting and
// requires it to be the file want describes, regular, and without a second link.
// errWorkspaceTargetChanged says that the name was removed or replaced meanwhile.
func wsOpenExisting(dir *os.Root, name string, flags int, want os.FileInfo) (*os.File, os.FileInfo, error) {
	entry, err := wsWatchEntry(dir, name)
	if err != nil {
		return nil, nil, err
	}
	defer entry.close()
	if wsOpenHook != nil {
		wsOpenHook(false)
	}
	f, err := dir.OpenFile(name, flags|openNoBlock, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w: %w", errWorkspaceTargetChanged, err)
	}
	if err != nil {
		return nil, nil, err
	}
	if wsOpenHook != nil {
		wsOpenHook(true)
	}
	fi, err := f.Stat()
	switch {
	case err != nil:
	case !fi.Mode().IsRegular():
		err = errWorkspaceNotRegular
	case !os.SameFile(want, fi):
		err = errWorkspaceTargetChanged
	case wsFileHasMultipleLinks(fi):
		err = errWorkspaceMultipleLinks
	case !entry.exists(f): // after the link count was read
		err = errWorkspaceTargetChanged
	default:
		return f, fi, nil
	}
	_ = f.Close()
	return nil, nil, err
}

// wsOpenForRead checks and opens the file name in the pinned directory dir.
func wsOpenForRead(dir *os.Root, name string) (f *os.File, fi os.FileInfo, err error) {
	err = wsRetryChanged(func() error {
		want, err := dir.Lstat(name)
		if err != nil {
			return err
		}
		if err := wsCheckTarget(want); err != nil {
			return err
		}
		f, fi, err = wsOpenExisting(dir, name, os.O_RDONLY, want)
		return err
	})
	return f, fi, err
}

// wsTargetErr answers a refused open for reading or writing.
func wsTargetErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errWorkspaceTargetIsDir):
		writeErr(w, 400, "target is a directory")
	case errors.Is(err, errRootPathNotDir):
		writeErr(w, 400, "a part of the path is not a directory")
	case errors.Is(err, errWorkspaceNotRegular):
		writeErr(w, 400, "not a regular file")
	case errors.Is(err, errWorkspaceMultipleLinks):
		writeErr(w, 400, "refusing a multiply-linked file")
	case errors.Is(err, errWorkspaceTargetChanged):
		writeErr(w, 400, "workspace target changed during access, try again")
	default:
		writeErr(w, 500, safeFSErr(err))
	}
}
