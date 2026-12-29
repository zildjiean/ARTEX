//go:build !unix

package traffic

import (
	"os"
	"path/filepath"
)

// ownDeleteJournal has nothing to check off unix: there are no owners or mode bits.
func ownDeleteJournal(_, _ *os.Root) bool { return true }

func prepareIndex(dir string) error {
	return os.MkdirAll(filepath.Join(dir, "_index"), 0o700)
}
