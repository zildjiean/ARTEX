//go:build linux

package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

// The start on an existing data folder, as root: the traffic index becomes
// root-owned and owner-only, also where another user owned it, the executor can no
// longer read it, and the workspace of a running task stays as it was.
func TestLockDownExistingDataFolderAsRoot(t *testing.T) {
	f := newExecRootFixture(t) // skips without root
	uid, gid := int(f.priv.UID), int(f.priv.GID)
	index := filepath.Join(f.data, "traffic", "_index")
	staging := filepath.Join(f.data, "traffic", "_delete_staging")
	workspace := filepath.Join(f.data, "tasks", "7", "main")
	for _, dir := range []string{filepath.Dir(index), index, staging, filepath.Join(f.data, "tasks"), filepath.Dir(workspace), workspace} {
		mkModeDir(t, dir, 0o755)
	}
	db, wal, note := filepath.Join(index, "index.sqlite"), filepath.Join(index, "index.sqlite-wal"), filepath.Join(workspace, "note.txt")
	for _, p := range []string{db, wal, note} {
		writeMode(t, p, 0o644)
	}
	for _, p := range []string{index, wal, staging, workspace, note} {
		if err := os.Chown(p, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	asExecutor := func(script string, args ...string) error {
		cmd := exec.Command("/bin/sh", append([]string{"-c", script, "sh"}, args...)...)
		cmd.Dir = "/"
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: f.priv.UID, Gid: f.priv.GID}}
		return cmd.Run()
	}
	if err := asExecutor(`cat "$1" >/dev/null`, db); err != nil {
		t.Fatalf("fixture: the executor cannot read the old index: %v", err)
	}

	for start := range 2 { // the second start changes nothing more
		if err := LockDownPrivateDataDirs(f.data); err != nil {
			t.Fatalf("start %d: %v", start+1, err)
		}
		for p, mode := range map[string]os.FileMode{index: 0o700, staging: 0o700, db: 0o600, wal: 0o600} {
			wantMode(t, p, mode)
			wantOwner(t, p, 0)
		}
		wantMode(t, workspace, 0o755)
		wantMode(t, note, 0o644)
		wantOwner(t, workspace, uid)
		wantOwner(t, note, uid)
	}
	if asExecutor(`cat "$1" >/dev/null 2>&1`, db) == nil {
		t.Error("the executor still reads the traffic index")
	}
	if err := asExecutor(`cat "$1/note.txt" >/dev/null && echo more >>"$1/note.txt" && echo new >"$1/new.txt"`, workspace); err != nil {
		t.Errorf("the executor lost its workspace: %v", err)
	}
}

func wantOwner(t *testing.T, path string, uid int) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := int(fi.Sys().(*syscall.Stat_t).Uid); got != uid {
		t.Errorf("%s is owned by uid %d, want %d", path, got, uid)
	}
}
