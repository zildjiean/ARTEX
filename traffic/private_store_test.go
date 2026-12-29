//go:build unix

package traffic

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A data folder from before the index was private: opening it makes the index
// owner-only and keeps its rows, and a server that knows nothing of these modes
// (the image before) still opens the changed folder. GHSA-7c4v-2522-f6rj.
func TestOpenMakesExistingIndexPrivate(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	insertArchiveRecoveryExchange(t, tr, "old-row", "kept.example")
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(dir, "_index")
	file := filepath.Join(index, "index.sqlite")
	if err := os.Chmod(index, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}

	if tr, err = Open(dir, "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	wantKeyMode(t, index, 0o700)
	for _, name := range []string{"index.sqlite", "index.sqlite-wal", "index.sqlite-shm"} {
		wantKeyMode(t, filepath.Join(index, name), 0o600)
	}
	var n int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE id='old-row'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rows after the start = %d, err=%v, want 1", n, err)
	}
}

// A staging journal that names one of the store's own directories is refused, and
// nothing is moved there. GHSA-8539-g4w3-pxwv.
func TestRecoverRefusesJournalIntoPrivateDir(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	stage := filepath.Join(dir, "_delete_staging", "stage")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(stage, "0-planted")
	if err := os.WriteFile(staged, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "_ca", "planted")
	raw, err := json.Marshal(hostDeleteStageJournal{Version: 1, Moves: []hostDeleteStageMove{{Source: target, Staged: staged}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, hostDeleteStageJournalName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := tr.RecoverHostDeleteStages(nil); err == nil {
		t.Error("the journal was accepted")
	}
	wantAbsent(t, target)
}

// A staging journal decides something only as the server's own private file. Any
// other one is ignored, whatever it says: rows and trees stay, and the start goes on.
func TestRecoverIgnoresForeignJournal(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		version              int
		stageMode, fileMode  os.FileMode
		chownStage, chownLog bool
	}{
		{name: "readable journal", version: 1, stageMode: 0o700, fileMode: 0o644},
		{name: "open stage", version: 1, stageMode: 0o755, fileMode: 0o600},
		{name: "unknown version", version: 9, stageMode: 0o755, fileMode: 0o644},
		{name: "journal of another user", version: 1, stageMode: 0o700, fileMode: 0o600, chownLog: true},
		{name: "stage of another user", version: 1, stageMode: 0o700, fileMode: 0o600, chownStage: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (tc.chownStage || tc.chownLog) && os.Geteuid() != 0 {
				t.Skip("needs root")
			}
			dir := t.TempDir()
			tr, err := Open(dir, "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tr.Close()
			const host = "kept.example"
			insertArchiveRecoveryExchange(t, tr, "kept-row", host)
			stage := filepath.Join(dir, "_delete_staging", "stage")
			if err := os.MkdirAll(stage, 0o700); err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(stage, hostDeleteStageJournalName)
			raw, err := json.Marshal(hostDeleteStageJournal{Version: tc.version, ArchiveID: 1, TaskID: 999999, Hosts: []string{host}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(journal, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			for path, mode := range map[string]os.FileMode{journal: tc.fileMode, stage: tc.stageMode} {
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
			}
			if tc.chownLog {
				if err := os.Chown(journal, 10001, -1); err != nil {
					t.Fatal(err)
				}
			}
			if tc.chownStage {
				if err := os.Chown(stage, 10001, -1); err != nil {
					t.Fatal(err)
				}
			}
			if err := tr.RecoverHostDeleteStages(func(int64, int64) (bool, error) { return true, nil }); err != nil {
				t.Errorf("the start would stop: %v", err)
			}
			var n int
			if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, host).Scan(&n); err != nil || n != 1 {
				t.Errorf("rows = %d, err=%v, want 1", n, err)
			}
			if _, err := os.Stat(journal); err != nil {
				t.Errorf("the journal was not kept: %v", err)
			}
		})
	}
}
