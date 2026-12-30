package server

import (
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// openedDirRoot returns the open directory f as a root, whatever its path is now.
func openedDirRoot(f *os.File) (dir *os.Root, err error) {
	err = withFd(f, func(fd int) error {
		dir, err = os.OpenRoot("/proc/self/fd/" + strconv.Itoa(fd))
		return err
	})
	return dir, err
}

// shareSymlink gives the group gid to the symlink name itself. It is opened first, because
// the name may have become a second link of another file. ENOENT: it is no symlink any more.
func shareSymlink(dirFd int, name string, gid int) error {
	fd, err := unix.Openat(dirFd, name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFLNK {
		return unix.ENOENT
	}
	return unix.Fchownat(fd, "", -1, gid, unix.AT_EMPTY_PATH)
}
