//go:build unix

package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// swapOnRead runs swap at the first read of a request body.
type swapOnRead struct {
	io.Reader
	swap func()
}

func (r *swapOnRead) Read(p []byte) (int, error) {
	r.swap()
	return r.Reader.Read(p)
}

// The upload directory is checked again and pinned for each file, after the body
// was read.
func TestChatUploadPinsDirectoryAfterBody(t *testing.T) {
	for _, private := range []string{"traffic/_index", "traffic/_ca", "traffic/_blobs", "traffic/_delete_staging", "transcripts", "archives"} {
		t.Run(strings.ReplaceAll(private, "/", "-"), func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, filepath.FromSlash(private))
			if err := os.MkdirAll(target, 0o700); err != nil {
				t.Fatal(err)
			}
			uploads := filepath.Join(dir, "sessions", "s1", "uploads")
			body, ctype := buildUploadMultipart(t, "file", "note.txt", "note")
			req := httptest.NewRequest(http.MethodPost, "/api/chat/upload?scope=session&id=s1",
				&swapOnRead{Reader: body, swap: swapDirToSymlink(t, uploads, mustRelSymlinkTarget(t, uploads, target))})
			req.Header.Set("Content-Type", ctype)
			rec := httptest.NewRecorder()
			newTestWorkspaceServer(dir).chatUpload(rec, req)
			if rec.Code == http.StatusOK {
				t.Errorf("status %d, want a refusal", rec.Code)
			}
			wantEmptyDir(t, target)
		})
	}
}

// While the parent of a new directory alternates between a directory and a link,
// mkdir creates nothing in the link's target.
func TestWorkspaceMkdirPinsParent(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "traffic", "_delete_staging")
	run := filepath.Join(dir, "tasks", "7", "main")
	sub, kept := filepath.Join(run, "sub"), filepath.Join(run, "kept")
	for _, d := range []string{target, sub} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := mustRelSymlinkTarget(t, sub, target)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.Rename(sub, kept)
			_ = os.Symlink(link, sub)
			_ = os.Remove(sub)
			_ = os.Rename(kept, sub)
		}
	}()
	defer func() { close(stop); <-done }()
	s := newTestWorkspaceServer(dir)
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end) && !t.Failed(); {
		doJSONReq(t, http.MethodPost, "/api/workspace/mkdir", map[string]string{"path": "tasks/7/main/sub/new"}, s.wsMkdir)
		_ = os.Remove(filepath.Join(sub, "new"))
		wantEmptyDir(t, target)
	}
}

// The panel reads a task's egress log only as the file it checked.
func TestEgressLogRefusesHardLink(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "traffic", "other.jsonl")
	mustWriteFile(t, other, `{"host":"kept.example"}`+"\n")
	log := filepath.Join(dir, "egress-audit", "7", "egress.jsonl")
	if err := os.MkdirAll(filepath.Dir(log), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(other, log); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if written, _, _, entries, _ := tailEgressLog(dir, "7"); written || len(entries) != 0 {
		t.Errorf("read a file with a second link: written=%v entries=%d", written, len(entries))
	}
}

// A pinned task directory must be a real one, too.
func TestEgressLogRefusesLinkedTaskDir(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "elsewhere", "egress.jsonl"), `{"host":"kept.example"}`+"\n")
	if err := os.MkdirAll(filepath.Join(dir, "egress-audit"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join("..", "elsewhere"), filepath.Join(dir, "egress-audit", "7"))
	if written, _, _, _, _ := tailEgressLog(dir, "7"); written {
		t.Error("read a log through a linked task directory")
	}
}

func TestDevToolsPortFileStaysInProfile(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "profile")
	mustWriteFile(t, filepath.Join(profile, "DevToolsActivePort"), "9222\n/devtools/browser/x\n")
	if raw, err := readDevToolsPortFile(profile); err != nil || !strings.HasPrefix(string(raw), "9222\n") {
		t.Fatalf("port file = %q, err=%v", raw, err)
	}
	if err := os.Remove(filepath.Join(profile, "DevToolsActivePort")); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(dir, "other"), "1\n2\n")
	mustSymlink(t, filepath.Join("..", "other"), filepath.Join(profile, "DevToolsActivePort"))
	if raw, err := readDevToolsPortFile(profile); err == nil {
		t.Errorf("followed a link out of the profile: %q", raw)
	}
}

func wantEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("%s holds %v, want nothing", filepath.Base(dir), entries)
	}
}
