//go:build linux

package server

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The panel stops right after three sites set a cookie with an end date: each is there
// after the next start, and nothing of the browsers is left in between.
func TestPoolChromiumPanelStop(t *testing.T) {
	w := newPoolWorld(t)
	p, stop := w.pool(t, 3, nil)
	var tasks []int64
	var runs []*poolRun
	for i, v := range []string{"a", "b", "c"} {
		tasks = append(tasks, w.task(t, v, nil, "shared.example.com"))
		runs = append(runs, w.run(t, p, tasks[i], 1))
	}
	together(
		func() { runs[0].open(sharedSite + "/put?v=a"); runs[0].reads("stored-a") },
		func() { runs[1].open(sharedSite + "/put?v=b"); runs[1].reads("stored-b") },
		func() { runs[2].open(sharedSite + "/put?v=c"); runs[2].reads("stored-c") },
	)
	// The last write is a moment old.
	together(
		func() { runs[0].open(sharedSite + "/put?v=a2") },
		func() { runs[1].open(sharedSite + "/put?v=b2") },
		func() { runs[2].open(sharedSite + "/put?v=c2") },
	)
	start := time.Now()
	stop()
	took := time.Since(start)
	t.Logf("three browsers closed in %v", took)
	if took > browserCloseWait {
		t.Errorf("closing took %v", took)
	}
	if out, _ := exec.Command("pgrep", "-f", "user-data-dir="+w.f.data).Output(); len(out) > 0 {
		t.Errorf("Chromium runs on after the panel: %s", out)
	}
	if _, err := os.Stat(p.tempRoot()); !os.IsNotExist(err) {
		t.Error("the temporary folders are still there:", err)
	}
	locked := func(when string) {
		for _, id := range tasks {
			fi, err := os.Stat(filepath.Join(p.cfg.ProfileDir, taskProfileScope(id)))
			if err != nil {
				t.Fatal(err)
			}
			if fi.Sys().(*syscall.Stat_t).Uid != 0 || fi.Mode().Perm() != 0o700 {
				t.Errorf("%s: the profile of task %d has owner %d, mode %v", when, id, fi.Sys().(*syscall.Stat_t).Uid, fi.Mode())
			}
		}
	}
	locked("after the stop")

	// As after a kill: the profiles still belong to the users of the browsers.
	for i, id := range tasks {
		uid := int(runs[i].b.id.Priv.UID)
		if err := os.Chown(filepath.Join(p.cfg.ProfileDir, taskProfileScope(id)), uid, uid); err != nil {
			t.Fatal(err)
		}
		runs[i].end()
	}
	p, _ = w.pool(t, 3, nil)
	locked("after the next start")
	for i, v := range []string{"a2", "b2", "c2"} {
		r := w.run(t, p, tasks[i], 2)
		r.open(sharedSite + "/get")
		r.reads(fmt.Sprintf("cookies[who:%s]", v))
	}
}
