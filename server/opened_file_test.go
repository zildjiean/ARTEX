//go:build unix

package server

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

// alternate runs step until the test ends.
func alternate(t *testing.T, step func()) {
	t.Helper()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				step()
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-done })
}

// wantNoWait repeats call for a while and fails when one call does not return.
func wantNoWait(t *testing.T, call func()) {
	t.Helper()
	const span = 1500 * time.Millisecond
	done := make(chan struct{})
	go func() {
		defer close(done)
		for end := time.Now().Add(span); time.Now().Before(end); {
			call()
		}
	}()
	select {
	case <-done:
	case <-time.After(span + 10*time.Second):
		t.Fatal("the call waits on a named pipe")
	}
}

func mustFifo(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o666); err != nil {
		t.Skipf("named pipes unavailable: %v", err)
	}
}

// swapFile alternates path between a regular file and a named pipe.
func swapFile(t *testing.T, path string) {
	t.Helper()
	file, pipe := path+".file", path+".pipe"
	mustWriteFile(t, file, "{}\n")
	mustFifo(t, pipe)
	alternate(t, func() {
		_ = os.Rename(file, path)
		_ = os.Rename(path, file)
		_ = os.Rename(pipe, path)
		_ = os.Rename(path, pipe)
	})
}

func TestFileRoutesDoNotWaitOnPipe(t *testing.T) {
	png, _ := base64.StdEncoding.DecodeString("iVBORw0KGgo=")
	for name, tc := range map[string]struct {
		path string
		call func(*testing.T, *Server, string)
	}{
		"read": {"sub/note", func(t *testing.T, s *Server, _ string) {
			wsDo(t, http.MethodGet, "/api/workspace/read?path=sub/note", s.wsRead)
		}},
		"download": {"sub/note", func(t *testing.T, s *Server, _ string) {
			wsDo(t, http.MethodGet, "/api/workspace/download?path=sub/note", s.wsDownload)
		}},
		"write": {"sub/note", func(t *testing.T, s *Server, _ string) {
			doJSONReq(t, http.MethodPost, "/api/workspace/write", map[string]string{"path": "sub/note", "content": "x"}, s.wsWrite)
		}},
		"egress log": {"egress-audit/7/egress.jsonl", func(_ *testing.T, _ *Server, dir string) {
			tailEgressLog(dir, "7")
		}},
		"operator image": {"tasks/7/i3/a.png", func(_ *testing.T, _ *Server, dir string) {
			_, _ = stageAskOperatorImage(dir, 7, 3, "a.png")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, filepath.FromSlash(tc.path))
			mustWriteFile(t, path, string(png))
			swapFile(t, path)
			s := newTestWorkspaceServer(dir)
			wantNoWait(t, func() { tc.call(t, s, dir) })
		})
	}
}

// A directory of the path that turns into a named pipe is refused as well.
func TestDirectoryPinDoesNotWaitOnPipe(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	kept, pipe := sub+".dir", sub+".pipe"
	mustWriteFile(t, filepath.Join(sub, "note"), "note")
	mustFifo(t, pipe)
	alternate(t, func() {
		_ = os.Rename(sub, kept)
		_ = os.Rename(pipe, sub)
		_ = os.Rename(sub, pipe)
		_ = os.Rename(kept, sub)
	})
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	wantNoWait(t, func() {
		if d, err := openRootRealDir(root, "sub", false, 0); err == nil {
			d.Close()
		}
	})
}

func TestDevToolsPortFileDoesNotWaitOnPipe(t *testing.T) {
	dir := t.TempDir()
	mustFifo(t, filepath.Join(dir, "DevToolsActivePort"))
	wantNoWait(t, func() {
		if raw, err := readDevToolsPortFile(dir); err == nil {
			t.Errorf("read a named pipe: %q", raw)
		}
	})
}

func TestArchiveDoesNotWaitOnPipe(t *testing.T) {
	for _, name := range []string{"file", "dir"} {
		t.Run(name, func(t *testing.T) {
			payload := t.TempDir()
			mustWriteFile(t, filepath.Join(payload, "a"), "a")
			victim := filepath.Join(payload, "a")
			if name == "dir" {
				victim = filepath.Join(payload, "b")
				mustWriteFile(t, filepath.Join(victim, "c"), "c")
			}
			// "a" is opened first; a directory is listed after the files before it.
			taskArchiveBeforeOpenHook = func(string) {
				if fi, err := os.Lstat(victim); err == nil && fi.Mode().Type() != os.ModeNamedPipe {
					_ = os.RemoveAll(victim)
					_ = syscall.Mkfifo(victim, 0o666)
				}
			}
			t.Cleanup(func() { taskArchiveBeforeOpenHook = nil })
			done := make(chan error, 1)
			out := filepath.Join(t.TempDir(), "a.tar.zst")
			snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
			go func() {
				_, _, _, err := writeTaskArchivePackage(out, payload, snapshot)
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Error("packed a tree that changed into a named pipe")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("packing waits on a named pipe")
			}
		})
	}
}

// While a second name of an internal file comes and goes, no route serves or changes
// the file, whatever its link count is at the moment of a check.
func TestHardLinkRace(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc, see wsOpenedNameExists")
	}
	const secret = `{"host":"internal.example"}` + "\n"
	for name, tc := range map[string]struct {
		alias string
		call  func(*testing.T, *Server, string) bool // reports a leak
	}{
		"read": {"sub/note", func(t *testing.T, s *Server, _ string) bool {
			return strings.Contains(wsDo(t, http.MethodGet, "/api/workspace/read?path=sub/note", s.wsRead).Body.String(), "internal")
		}},
		"download": {"sub/note", func(t *testing.T, s *Server, _ string) bool {
			return strings.Contains(wsDo(t, http.MethodGet, "/api/workspace/download?path=sub/note", s.wsDownload).Body.String(), "internal")
		}},
		"write": {"sub/note", func(t *testing.T, s *Server, dir string) bool {
			doJSONReq(t, http.MethodPost, "/api/workspace/write", map[string]string{"path": "sub/note", "content": "x"}, s.wsWrite)
			got, err := os.ReadFile(filepath.Join(dir, "traffic", "_ca", "key"))
			return err != nil || string(got) != secret
		}},
		"egress log": {"egress-audit/7/egress.jsonl", func(_ *testing.T, _ *Server, dir string) bool {
			_, _, _, entries, _ := tailEgressLog(dir, "7")
			return len(entries) > 0
		}},
		"operator image": {"tasks/7/i3/a.png", func(t *testing.T, _ *Server, dir string) bool {
			atts, err := stageAskOperatorImage(dir, 7, 3, "a.png")
			if err != nil || len(atts) == 0 {
				return false
			}
			got, _ := os.ReadFile(filepath.Join(dir, "tasks", "7", "uploads", atts[0].Name))
			return bytes.Contains(got, []byte("internal"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			internal := filepath.Join(dir, "traffic", "_ca", "key")
			mustWriteFile(t, internal, secret)
			alias := filepath.Join(dir, filepath.FromSlash(tc.alias))
			if err := os.MkdirAll(filepath.Dir(alias), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(internal, alias); err != nil {
				t.Skipf("hard links unavailable: %v", err)
			}
			moved := filepath.Join(dir, "moved", filepath.Base(alias))
			if err := os.Mkdir(filepath.Dir(moved), 0o755); err != nil {
				t.Fatal(err)
			}
			alternate(t, func() {
				_ = os.Remove(alias)
				_ = os.Link(internal, alias)
				// Removed in another directory, too.
				_ = os.Rename(alias, moved)
				_ = os.Remove(moved)
				_ = os.Link(internal, alias)
			})
			s := newTestWorkspaceServer(dir)
			for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
				if tc.call(t, s, dir) {
					t.Fatal("reached the internal file through its second name")
				}
			}
		})
	}
}
