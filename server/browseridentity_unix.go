//go:build unix

package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func uidHasAccount(uid uint32) bool {
	_, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	return err == nil
}

// give hands the folders to the user of the browser.
func (id *browserIdentity) give(uid uint32, scriptDir string) error {
	id.Priv = ExecPrivilege{Enabled: true, UID: uid, GID: uid, ScriptDir: scriptDir}
	if err := os.Chmod(id.dir, 0o711); err != nil {
		return err
	}
	for _, d := range []string{id.Home, id.Temp} {
		if err := os.Lchown(d, int(uid), int(uid)); err != nil {
			return err
		}
	}
	return nil
}

func openProfile(root, scope string) (int, error) {
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer unix.Close(rootFD)
	return unix.Openat(rootFD, sanitizeProfileScope(scope), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

// takeProfile makes the files of an existing profile those of this browser's user:
// a profile from before the pool belongs to the executor. The folder is closed to
// everybody while it is walked; prepareSharedBrowserProfileDir opens it afterwards.
func (id *browserIdentity) takeProfile(root, scope string) error {
	if id == nil || !id.Priv.Enabled {
		return nil
	}
	fd, err := openProfile(root, scope)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := lockProfile(fd); err != nil {
		return err
	}
	return chownTree(fd, int(id.Priv.UID), 0)
}

// leaveProfile closes the profile of a browser that ended to everybody but root.
func (id *browserIdentity) leaveProfile(root, scope string) {
	if id == nil || !id.Priv.Enabled {
		return
	}
	if fd, err := openProfile(root, scope); err == nil {
		_ = lockProfile(fd)
		_ = unix.Close(fd)
	}
}

func lockProfile(fd int) error {
	if err := unix.Fchown(fd, 0, 0); err != nil {
		return err
	}
	return unix.Fchmod(fd, 0o700)
}

// chownTree changes the owner of all entries below the open directory. It follows no
// link, and leaves alone what root owns and a file with a second name elsewhere.
func chownTree(dirFD, uid, depth int) error {
	if depth > 64 {
		return errors.New("the profile has too many levels")
	}
	dup, err := unix.Openat(dirFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	d := os.NewFile(uintptr(dup), "profile")
	names, err := d.Readdirnames(-1)
	_ = d.Close()
	if err != nil {
		return err
	}
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return err
		}
		isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
		if int(st.Uid) != uid && st.Uid != 0 && (isDir || st.Nlink == 1) {
			if err := unix.Fchownat(dirFD, name, uid, uid, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return fmt.Errorf("%s: %w", filepath.Base(name), err)
			}
		}
		if !isDir {
			continue
		}
		fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		err = chownTree(fd, uid, depth+1)
		_ = unix.Close(fd)
		if err != nil {
			return err
		}
	}
	return nil
}

// ownProcessGroup lets killProcessGroup reach Chromium with all its children.
func ownProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
