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
