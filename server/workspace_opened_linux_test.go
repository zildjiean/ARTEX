package server

import (
	"os"
	"path/filepath"
	"testing"
)

// The entry a file was opened through stays gone once it was removed, even when the
// name is linked again and the link count looks right. The second name is one that
// the kernel's own mark for a removed file makes ambiguous.
func TestOpenedNameExists(t *testing.T) {
	for _, name := range []string{"note", "note (deleted)"} {
		for how, remove := range map[string]func(dir string) error{
			"removed": func(dir string) error { return os.Remove(filepath.Join(dir, name)) },
			"moved and removed": func(dir string) error {
				if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, "sub", "note")); err != nil {
					return err
				}
				return os.Remove(filepath.Join(dir, "sub", "note"))
			},
			"renamed and removed": func(dir string) error {
				if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, "other")); err != nil {
					return err
				}
				if err := os.Rename(filepath.Join(dir, "other"), filepath.Join(dir, "note")); err != nil {
					return err
				}
				return os.Remove(filepath.Join(dir, "note"))
			},
			"replaced": func(dir string) error {
				return os.Rename(filepath.Join(dir, "spare"), filepath.Join(dir, name))
			},
		} {
			t.Run(name+" "+how, func(t *testing.T) {
				dir := t.TempDir()
				internal, alias := filepath.Join(dir, "internal"), filepath.Join(dir, name)
				mustWriteFile(t, internal, "x")
				mustWriteFile(t, filepath.Join(dir, "spare"), "y")
				if err := os.Mkdir(filepath.Join(dir, "sub"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(internal, alias); err != nil {
					t.Skipf("hard links unavailable: %v", err)
				}
				root, err := os.OpenRoot(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer root.Close()
				entry, err := wsWatchEntry(root, name)
				if err != nil {
					t.Fatal(err)
				}
				defer entry.close()
				f, err := root.Open(name)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				mustWriteFile(t, filepath.Join(dir, "unrelated"), "")
				if !entry.exists(f) {
					t.Fatal("refused an entry that is there")
				}
				if err := remove(dir); err != nil {
					t.Fatal(err)
				}
				if fi, err := f.Stat(); err != nil || wsFileHasMultipleLinks(fi) {
					t.Fatalf("want a link count of one, err=%v", err)
				}
				if entry.exists(f) {
					t.Error("accepted a removed name")
				}
				_ = os.Remove(alias)
				if err := os.Link(internal, alias); err != nil {
					t.Fatal(err)
				}
				if entry.exists(f) {
					t.Error("accepted a removed name after it was linked again")
				}
			})
		}
	}
}
