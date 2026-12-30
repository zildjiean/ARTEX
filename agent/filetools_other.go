//go:build !unix

package agent

import "io/fs"

// openNoBlock: there are no named pipes in a directory off unix.
const openNoBlock = 0

// extraHardLinks: the link count is not available here; the executor identity that
// could plant a link only exists on unix (server/execpriv_unix.go).
func extraHardLinks(fs.FileInfo) bool { return false }

// The extra open flags are Unix-specific.
const grepOpenFlags = 0
