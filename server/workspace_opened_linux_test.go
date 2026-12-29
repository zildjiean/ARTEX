package server

import (
	"os"
	"path/filepath"
	"testing"
)

// The entry a file was opened through stays gone once it was removed, even when the
// name is linked again and the link count looks right.
func TestOpenedNameExists(t *testing.T) {
	dir := t.TempDir()
	internal, alias := filepath.Join(dir, "internal"), filepath.Join(dir, "alias")
	mustWriteFile(t, internal, "x")
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	open := func(path string) *os.File {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	if !wsOpenedNameExists(root, "internal", open(internal)) {
		t.Error("refused a plain file")
	}
	if err := os.Link(internal, alias); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	f := open(alias)
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if fi, err := f.Stat(); err != nil || wsFileHasMultipleLinks(fi) {
		t.Fatalf("want a link count of one, err=%v", err)
	}
	if wsOpenedNameExists(root, "alias", f) || wsOpenedNameExists(root, "alias (deleted)", f) {
		t.Error("accepted a removed name")
	}
	if err := os.Link(internal, alias); err != nil {
		t.Fatal(err)
	}
	if wsOpenedNameExists(root, "alias", f) {
		t.Error("accepted a removed name after it was linked again")
	}
}
