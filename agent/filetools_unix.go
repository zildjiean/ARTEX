//go:build unix

package agent

import (
	"io/fs"
	"syscall"
)

// openNoBlock makes the open of a named pipe return at once; the check of the
// opened file then refuses it.
const openNoBlock = syscall.O_NONBLOCK

// extraHardLinks reports a file that has a name besides the one being opened.
func extraHardLinks(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink > 1
}
