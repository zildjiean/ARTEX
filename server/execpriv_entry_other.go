//go:build unix && !linux

package server

import (
	"os"

	"golang.org/x/sys/unix"
)

// openedDirRoot has no use here: wsEntryWatch does not look at the directory.
func openedDirRoot(*os.File) (*os.Root, error) { return os.OpenRoot(".") }

func shareSymlink(dirFd int, name string, gid int) error {
	return unix.Fchownat(dirFd, name, -1, gid, unix.AT_SYMLINK_NOFOLLOW)
}
