//go:build !linux

package server

import "os"

// wsEntryWatch needs /proc; elsewhere the link count alone decides.
type wsEntryWatch struct{}

func wsWatchEntry(*os.Root, string) (*wsEntryWatch, error) { return &wsEntryWatch{}, nil }

func (*wsEntryWatch) exists(*os.File) bool { return true }

func (*wsEntryWatch) close() {}
