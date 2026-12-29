//go:build !unix

package server

import "os"

// openNoBlock: there are no named pipes in a directory off Unix.
const openNoBlock = 0

// Windows and other non-Unix platforms do not expose a portable link count in
// os.FileInfo. Descriptor identity checks still protect the TOCTOU window.
func wsFileHasMultipleLinks(os.FileInfo) bool { return false }
