//go:build unix

package traffic

import "golang.org/x/sys/unix"

// diskFree returns the bytes an unprivileged process may still write under dir.
func diskFree(dir string) (int64, bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return int64(st.Bavail) * int64(st.Bsize), true //nolint:unconvert // the types differ per platform
}
