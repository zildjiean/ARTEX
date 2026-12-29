//go:build unix

package server

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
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
		t.Skip("needs /proc, see wsEntryWatch")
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
		// The kernel marks a removed file with the same words, so a rename can hide
		// the removal of this name.
		"read, ambiguous name": {"sub/note (deleted)", func(t *testing.T, s *Server, _ string) bool {
			return strings.Contains(wsDo(t, http.MethodGet, "/api/workspace/read?path=sub/note%20(deleted)", s.wsRead).Body.String(), "internal")
		}},
		"write, ambiguous name": {"sub/note (deleted)", func(t *testing.T, s *Server, dir string) bool {
			doJSONReq(t, http.MethodPost, "/api/workspace/write", map[string]string{"path": "sub/note (deleted)", "content": "x"}, s.wsWrite)
			got, err := os.ReadFile(filepath.Join(dir, "traffic", "_ca", "key"))
			return err != nil || string(got) != secret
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
				if plain, ok := strings.CutSuffix(alias, " (deleted)"); ok {
					_ = os.Rename(alias, plain)
					_ = os.Remove(plain)
					_ = os.Link(internal, alias)
				}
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

// A program that saves by renaming a new file over the old one, right before or right
// after the open, does not make the file routes refuse the file. One that never stops
// does, with the true reason.
func TestFileRoutesFollowReplacedFile(t *testing.T) {
	for name, call := range map[string]func(*testing.T, *Server) *httptest.ResponseRecorder{
		"read": func(t *testing.T, s *Server) *httptest.ResponseRecorder {
			return wsDo(t, http.MethodGet, "/api/workspace/read?path=sub/note", s.wsRead)
		},
		"download": func(t *testing.T, s *Server) *httptest.ResponseRecorder {
			return wsDo(t, http.MethodGet, "/api/workspace/download?path=sub/note", s.wsDownload)
		},
		"write": func(t *testing.T, s *Server) *httptest.ResponseRecorder {
			return doJSONReq(t, http.MethodPost, "/api/workspace/write", map[string]string{"path": "sub/note", "content": "x"}, s.wsWrite)
		},
		"upload": func(t *testing.T, s *Server) *httptest.ResponseRecorder {
			return doUploadReq(t, s, "sub", "note", "x")
		},
	} {
		for when, opened := range map[string]bool{"before the open": false, "after the open": true} {
			t.Run(name+" "+when, func(t *testing.T) {
				if opened && runtime.GOOS != "linux" {
					t.Skip("needs /proc, see wsEntryWatch")
				}
				dir := t.TempDir()
				note, next := filepath.Join(dir, "sub", "note"), filepath.Join(dir, "next")
				mustWriteFile(t, note, "note")
				s := newTestWorkspaceServer(dir)
				tries, replace := 0, 0
				wsOpenHook = func(now bool) {
					if now != opened {
						return
					}
					if tries++; tries <= replace {
						mustWriteFile(t, next, "note")
						if err := os.Rename(next, note); err != nil {
							t.Error(err)
						}
					}
				}
				t.Cleanup(func() { wsOpenHook = nil })
				for _, replace = range []int{0, 1, wsOpenTries - 1} {
					tries = 0
					if rec := call(t, s); rec.Code != http.StatusOK || tries != replace+1 {
						t.Errorf("replaced %d times: %d %s after %d tries", replace, rec.Code, rec.Body.String(), tries)
					}
				}
				tries, replace = 0, wsOpenTries+1
				rec := call(t, s)
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "changed during access") || tries != wsOpenTries {
					t.Errorf("always replaced: %d %s after %d tries", rec.Code, rec.Body.String(), tries)
				}
				if got, err := os.ReadFile(note); err != nil || string(got) != "note" {
					t.Errorf("a refused call changed the file: %q, err=%v", got, err)
				}
			})
		}
	}
}

// Only a changed target is tried again, and not for ever.
func TestRetryChangedIsBounded(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{{nil, 1}, {errWorkspaceMultipleLinks, 1}, {os.ErrNotExist, 1}, {errWorkspaceTargetChanged, wsOpenTries}} {
		tries := 0
		if err := wsRetryChanged(func() error { tries++; return tc.err }); !errors.Is(err, tc.err) || tries != tc.want {
			t.Errorf("%v: %d tries, want %d; err=%v", tc.err, tries, tc.want, err)
		}
	}
}

// The reason of a refusal is the true one.
func TestOpenExistingNamesReason(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a", "b"} {
		mustWriteFile(t, filepath.Join(dir, name), name)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	want, err := root.Lstat("a")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := wsOpenExisting(root, "b", os.O_RDONLY, want); !errors.Is(err, errWorkspaceTargetChanged) {
		t.Errorf("another file: %v", err)
	}
	if _, _, err := wsOpenExisting(root, "gone", os.O_RDONLY, want); !errors.Is(err, errWorkspaceTargetChanged) || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a removed file: %v", err)
	}
	if err := os.Link(filepath.Join(dir, "a"), filepath.Join(dir, "c")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if _, _, err := wsOpenExisting(root, "a", os.O_RDONLY, want); !errors.Is(err, errWorkspaceMultipleLinks) {
		t.Errorf("a linked file: %v", err)
	}
	s := newTestWorkspaceServer(dir)
	rec := doJSONReq(t, http.MethodPost, "/api/workspace/write", map[string]string{"path": "a", "content": "x"}, s.wsWrite)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "multiply-linked") {
		t.Errorf("write to a linked file: %d %s", rec.Code, rec.Body.String())
	}
}

// A name that ends like the kernel's mark for a removed file is a name like any other.
func TestFileRoutesServeNameEndingInDeleted(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "sub", "other"), "")
	s := newTestWorkspaceServer(dir)
	for _, content := range []string{"first", "second"} {
		if rec := doJSONReq(t, http.MethodPost, "/api/workspace/write", map[string]string{"path": "sub/n (deleted)", "content": content}, s.wsWrite); rec.Code != http.StatusOK {
			t.Fatalf("write %s: %d %s", content, rec.Code, rec.Body.String())
		}
		for route, h := range map[string]http.HandlerFunc{"read": s.wsRead, "download": s.wsDownload} {
			rec := wsDo(t, http.MethodGet, "/api/workspace/"+route+"?path=sub/n%20(deleted)", h)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), content) {
				t.Fatalf("%s: %d %s", route, rec.Code, rec.Body.String())
			}
		}
	}
	if rec := doUploadReq(t, s, "sub", "n (deleted)", "third"); rec.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body.String())
	}
}

func TestWriteNamesReason(t *testing.T) {
	dir := t.TempDir()
	mustFifo(t, filepath.Join(dir, "pipe"))
	mustWriteFile(t, filepath.Join(dir, "file"), "x")
	s := newTestWorkspaceServer(dir)
	for path, want := range map[string]string{"pipe": "not a regular file", "file/x": "not a directory"} {
		rec := doJSONReq(t, http.MethodPost, "/api/workspace/write", map[string]string{"path": path, "content": "x"}, s.wsWrite)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
}
