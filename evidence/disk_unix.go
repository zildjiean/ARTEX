//go:build !windows

package evidence

import (
	"errors"
	"io/fs"
	"path/filepath"
	"syscall"
)

// diskFree returns the bytes a normal user can still write below dir, which need
// not exist yet.
func diskFree(dir string) (uint64, error) {
	for {
		var st syscall.Statfs_t
		err := syscall.Statfs(dir, &st)
		if err == nil {
			return uint64(st.Bavail) * uint64(st.Bsize), nil
		}
		parent := filepath.Dir(dir)
		if !errors.Is(err, fs.ErrNotExist) || parent == dir {
			return 0, err
		}
		dir = parent
	}
}
