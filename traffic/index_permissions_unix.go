//go:build unix

package traffic

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"syscall"
)

// LockDownIndex protects existing traffic data (the index and the staging
// directory of host deletions) before the server isolation check, including on
// installations where the recorder is currently disabled. It touches a fixed
// handful of entries, whatever the size of the store.
func LockDownIndex(dir string) error {
	return secureIndex(dir, false)
}

func prepareIndex(dir string) error {
	return secureIndex(dir, true)
}

func secureIndex(dir string, create bool) error {
	root, err := openDataDir(dir)
	if !create && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	if err := narrowStagingDir(root); err != nil {
		return err
	}
	if create {
		if err := root.Mkdir("_index", 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	index, err := OpenRealDir(root, "_index")
	if !create && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer index.Close()
	// Narrow the server-owned directory first. Once private, only the server
	// can change the entries. Keep SQLite inodes intact during upgrades.
	if err := narrowIndexEntry(index, ".", 0o700); err != nil {
		return err
	}
	for _, name := range []string{"index.sqlite", "index.sqlite-wal", "index.sqlite-shm", "index.sqlite-journal"} {
		err := narrowIndexEntry(index, name, 0o600)
		if errors.Is(err, fs.ErrNotExist) {
			if create && name == "index.sqlite" {
				// SQLite uses the database mode when creating its sidecars.
				if err := createFile(index, name, nil, 0o600); err != nil {
					return err
				}
			}
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// narrowStagingDir makes an existing _delete_staging owner-only. The server
// creates it so, but one made in another way keeps its mode otherwise.
func narrowStagingDir(root *os.Root) error {
	staging, err := OpenRealDir(root, hostDeleteStageParent)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer staging.Close()
	if err := narrowIndexEntry(staging, ".", 0o700); err != nil {
		return fmt.Errorf("%s: %w", hostDeleteStageParent, err)
	}
	return nil
}

// ownDeleteJournal reports whether the journal of stage is the server's own: the
// staging directory, the stage and the journal belong to its uid and nobody else
// has any right on them, which is how stageTreesForArchive creates them. A missing
// journal, or one that is not a regular file, is left to readDeleteJournal.
func ownDeleteJournal(parent, stage *os.Root) bool {
	fi, err := stage.Lstat(hostDeleteStageJournalName)
	if err != nil || !fi.Mode().IsRegular() {
		return true
	}
	for _, dir := range []*os.Root{parent, stage} {
		if di, err := dir.Stat("."); err != nil || !ownPrivate(di) {
			return false
		}
	}
	return ownPrivate(fi)
}

func ownPrivate(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && fi.Mode().Perm()&0o077 == 0
}

// narrowIndexEntry limits name to the allowed mode bits. A root server takes over
// an entry another uid owns, as it does for the keys (ownByRoot); any other
// server refuses it.
func narrowIndexEntry(index *os.Root, name string, allowed os.FileMode) error {
	want, err := index.Lstat(name)
	if err != nil {
		return err
	}
	if name != "." {
		if err := singleLinkRegular(name, want); err != nil {
			return err
		}
	}
	f, err := index.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(want, fi) {
		return fmt.Errorf("%s changed while opening", name)
	}
	if name != "." {
		if err := singleLinkRegular(name, fi); err != nil {
			return err
		}
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		if !ok || os.Geteuid() != 0 {
			return fmt.Errorf("%s is not owned by the server", name)
		}
		// Owner first: the old one could undo a chmod. Then look at the mode again.
		if err := f.Chown(0, -1); err != nil {
			return err
		}
		if fi, err = f.Stat(); err != nil {
			return err
		}
		slog.Warn("[traffic] took over a store entry another user owned", "entry", name, "uid", st.Uid)
	}
	if perm := fi.Mode().Perm(); perm&allowed != perm {
		return f.Chmod(perm & allowed)
	}
	return nil
}
