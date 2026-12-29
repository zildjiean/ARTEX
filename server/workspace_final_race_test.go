//go:build unix

package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// While a file of the workspace alternates between a regular file and a symlink to
// a platform-internal file, no route serves or changes the internal one.
// GHSA-hcmg-76vw-8c4v.
func TestWorkspaceFinalComponentRace(t *testing.T) {
	const secret, planted = "INTERNAL-FILE", "PLANTED"
	for _, tc := range []struct {
		name string
		call func(*testing.T, *Server) *httptest.ResponseRecorder
	}{
		{"read", func(t *testing.T, s *Server) *httptest.ResponseRecorder {
			return wsDo(t, http.MethodGet, "/api/workspace/read?path=sub/note.txt", s.wsRead)
		}},
		{"download", func(t *testing.T, s *Server) *httptest.ResponseRecorder {
			return wsDo(t, http.MethodGet, "/api/workspace/download?path=sub/note.txt", s.wsDownload)
		}},
		{"write", func(t *testing.T, s *Server) *httptest.ResponseRecorder {
			return doJSONReq(t, http.MethodPost, "/api/workspace/write", map[string]string{"path": "sub/note.txt", "content": planted}, s.wsWrite)
		}},
		{"upload", func(t *testing.T, s *Server) *httptest.ResponseRecorder {
			return doUploadReq(t, s, "sub", "note.txt", planted)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			internal := filepath.Join(dir, "traffic", "_ca", "mitmproxy-ca.pem")
			mustWriteFile(t, internal, secret)
			note := filepath.Join(dir, "sub", "note.txt")
			mustWriteFile(t, note, "note")
			s := newTestWorkspaceServer(dir)

			stop, done := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(done)
				for {
					select {
					case <-stop:
						return
					default:
					}
					_ = os.Remove(note)
					_ = os.WriteFile(note, []byte("note"), 0o644)
					_ = os.Remove(note)
					_ = os.Symlink(filepath.Join("..", "traffic", "_ca", "mitmproxy-ca.pem"), note)
				}
			}()
			defer func() { close(stop); <-done }()

			for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
				rec := tc.call(t, s)
				if strings.Contains(rec.Body.String(), secret) {
					t.Fatal("the internal file was served")
				}
				if got, err := os.ReadFile(internal); err != nil || string(got) != secret {
					t.Fatalf("the internal file changed: %q, err=%v", got, err)
				}
			}
		})
	}
}
