//go:build unix

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	fakeChromiumEnv   = "ARTEX_FAKE_CHROMIUM"
	fakeChromiumClose = 1500 * time.Millisecond
)

// TestFakeChromium is no test: stopPool starts this binary with it in place of
// Chromium. It needs a moment to close and writes the file "closed" last, as Chromium
// does with its cookies, or it hangs.
func TestFakeChromium(t *testing.T) {
	mode := os.Getenv(fakeChromiumEnv)
	if mode == "" {
		t.Skip("started by other tests only")
	}
	profile := ""
	for _, a := range os.Args {
		if v, ok := strings.CutPrefix(a, "--user-data-dir="); ok {
			profile = v
		}
	}
	tr := newPipeCDPTransport(os.NewFile(4, "out"), os.NewFile(3, "in"))
	for {
		raw, err := tr.ReadMessage()
		if err != nil {
			break
		}
		var m cdpMessage
		_ = json.Unmarshal(raw, &m)
		if m.Method == "Browser.close" {
			break
		}
		_ = tr.WriteMessage(fmt.Appendf(nil, `{"id":%d,"result":{}}`, m.ID))
	}
	if mode == "hangs" {
		time.Sleep(time.Minute)
	}
	time.Sleep(fakeChromiumClose)
	if err := os.WriteFile(filepath.Join(profile, "closed"), nil, 0o600); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// stopPool has a browser with a process for each task; that of task hangs does not close.
func stopPool(t *testing.T, hangs int64, tasks ...int64) (p *browserPool, cancel context.CancelFunc, pids []int) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(t.TempDir(), "chrome")
	script := fmt.Sprintf(`#!/bin/sh
mode=closes
case "$*" in *"%s "*) mode=hangs;; esac
export %s=$mode
exec '%s' -test.run='^TestFakeChromium$' -- "$@"
`, taskProfileScope(hangs), fakeChromiumEnv, self)
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p = newBrowserPool(ctx, sharedBrowserConfig{
		Executable: exe,
		ProfileDir: filepath.Join(t.TempDir(), sharedBrowserProfileDir),
		sameUser:   true,
		Limits:     func() browserLimits { return browserLimits{Places: len(tasks)} },
	})
	for _, id := range tasks {
		if err := p.start(t.Context(), id, taskProfileScope(id), "", ""); err != nil {
			t.Fatal(err)
		}
		p.mu.Lock()
		b := p.places[taskProfileScope(id)].b
		p.mu.Unlock()
		b.mu.Lock()
		pids = append(pids, b.cmd.Process.Pid)
		b.mu.Unlock()
	}
	return p, cancel, pids
}

// stopped stops the panel and returns how long its browsers took.
func stopped(t *testing.T, p *browserPool, cancel context.CancelFunc, pids []int) time.Duration {
	t.Helper()
	start := time.Now()
	cancel()
	// As cmd/artex does: it ends the process after this.
	ctx, done := context.WithTimeout(t.Context(), 15*time.Second)
	defer done()
	if err := (&Server{browser: p}).Wait(ctx); err != nil {
		t.Fatal("the browsers hold the stop of the panel:", err)
	}
	took := time.Since(start)
	for _, pid := range pids {
		if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
			t.Errorf("browser process %d is still there: %v", pid, err)
		}
	}
	if _, err := os.Stat(p.tempRoot()); !os.IsNotExist(err) {
		t.Error("the temporary folders are still there:", err)
	}
	return took
}

func closedInOrder(p *browserPool, task int64) bool {
	_, err := os.Stat(filepath.Join(p.cfg.ProfileDir, taskProfileScope(task), "closed"))
	return err == nil
}

func TestPanelStopClosesBrowsersInOrder(t *testing.T) {
	t.Parallel()
	p, cancel, pids := stopPool(t, 0, 1, 2, 3)
	took := stopped(t, p, cancel, pids)
	for id := int64(1); id <= 3; id++ {
		if !closedInOrder(p, id) {
			t.Errorf("the browser of task %d was killed", id)
		}
	}
	if took >= 3*fakeChromiumClose {
		t.Errorf("the browsers closed one after the other: %v", took)
	}
	if err := p.start(t.Context(), 4, taskProfileScope(4), "", ""); err == nil {
		t.Error("a browser started while the panel stops")
	}
}

func TestPanelStopDoesNotWaitForHangingBrowser(t *testing.T) {
	t.Parallel()
	p, cancel, pids := stopPool(t, 2, 1, 2, 3)
	took := stopped(t, p, cancel, pids)
	if !closedInOrder(p, 1) || closedInOrder(p, 2) || !closedInOrder(p, 3) {
		t.Error("closed in order:", closedInOrder(p, 1), closedInOrder(p, 2), closedInOrder(p, 3))
	}
	if took > browserCloseWait+2*time.Second {
		t.Errorf("the stop took %v, the limit is %v", took, browserCloseWait)
	}
}

// Places reduced: the browsers too many close in order and side by side as well.
func TestFewerPlacesCloseBrowsersInOrder(t *testing.T) {
	t.Parallel()
	p, _, _ := stopPool(t, 0, 1, 2, 3)
	p.cfg.Limits = func() browserLimits { return browserLimits{Places: 1} }
	clock := newTestClock()
	clock.add(time.Hour)
	p.cfg.Now = clock.now
	start := time.Now()
	p.tidy()
	n := 0
	for id := int64(1); id <= 3; id++ {
		if closedInOrder(p, id) {
			n++
		}
	}
	if n != 2 || time.Since(start) >= 2*fakeChromiumClose {
		t.Errorf("%d browsers closed in %v", n, time.Since(start))
	}
}

// A panel that was killed leaves the temporary folders; the next one removes them.
func TestPanelStartCleansUpAfterKill(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	left := filepath.Join(data, browserTempDir, "b123", "t")
	if err := os.MkdirAll(left, 0o700); err != nil {
		t.Fatal(err)
	}
	p := newBrowserPool(t.Context(), sharedBrowserConfig{ProfileDir: filepath.Join(data, sharedBrowserProfileDir)})
	if _, err := os.Stat(p.tempRoot()); !os.IsNotExist(err) {
		t.Error("the temporary folders are still there:", err)
	}
}
