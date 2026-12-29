//go:build unix

package agent

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A named pipe that takes the place of a file or directory after it was checked is
// refused; the file tools do not wait for its other end.
func TestFileToolsDoNotWaitOnPipe(t *testing.T) {
	for name, call := range map[string]func(base, dir string){
		"read": func(base, dir string) {
			if w, err := openWorkRoot(base, dir); err == nil {
				defer w.Close()
				_, _ = w.readFile("note")
			}
		},
		"write": func(base, dir string) {
			if w, err := openWorkRoot(base, dir); err == nil {
				defer w.Close()
				_ = w.writeFile("note", []byte("x"))
			}
		},
		"walk": func(base, dir string) {
			if w, err := openWorkRoot(base, dir); err == nil {
				defer w.Close()
				_ = fs.WalkDir(w.FS(), ".", func(string, fs.DirEntry, error) error { return nil })
			}
		},
		"scan": func(_, dir string) {
			if f, err := openScanOutput(dir, "note"); err == nil {
				f.Close()
			}
		},
		"bbot": func(base, dir string) {
			if f, err := openBbotOutputIn(base, dir, "note"); err == nil {
				f.Close()
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(base, "run")
			path := filepath.Join(dir, "note")
			real, pipe := filepath.Join(base, "real"), filepath.Join(base, "pipe")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if name == "walk" {
				err = os.Mkdir(real, 0o755)
			} else {
				err = os.WriteFile(real, []byte("x"), 0o644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(pipe, 0o666); err != nil {
				t.Skipf("named pipes unavailable: %v", err)
			}
			stop, swapped := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(swapped)
				for {
					select {
					case <-stop:
						return
					default:
					}
					_ = os.Rename(real, path)
					_ = os.Rename(path, real)
					_ = os.Rename(pipe, path)
					_ = os.Rename(path, pipe)
				}
			}()
			defer func() { close(stop); <-swapped }()
			const span = 1500 * time.Millisecond
			done := make(chan struct{})
			go func() {
				defer close(done)
				for end := time.Now().Add(span); time.Now().Before(end); {
					call(base, dir)
				}
			}()
			select {
			case <-done:
			case <-time.After(span + 10*time.Second):
				t.Fatal("the call waits on a named pipe")
			}
		})
	}
}
