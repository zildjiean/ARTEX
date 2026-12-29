//go:build !linux

package server

import "os"

// wsOpenedNameExists needs /proc; elsewhere the link count alone decides.
func wsOpenedNameExists(*os.Root, string, *os.File) bool { return true }
