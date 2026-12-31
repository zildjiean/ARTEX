package server

import (
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A waiting task with the option "Use browser" gets no browser, waits for none and takes
// no picture. It keeps the option for its start.
func TestWaitingTaskTakesNoPictures(t *testing.T) {
	model := newStartModel(t, "")
	p := newWaitPanel(t, t.TempDir(), 0, model)
	browser := fakeRunningWithConfig(sharedBrowserConfig{Task: p.m.sharedBrowserTask, Now: time.Now})
	task, out := p.create(t, map[string]any{"use_browser": true, "goal": "Targets: docs.example.org, shop.example.com\n\nReport every finding with a proof that the developers can repeat."})
	if out["awaiting_target"] != true {
		t.Fatalf("does not wait: %v", out)
	}
	p.silent(t, task.ID, "the creation")
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	if info, ok := p.m.sharedBrowserTask(id); !ok || !info.On || info.Running {
		t.Fatalf("the browser sees the waiting task as %+v", info)
	}
	if st := browser.Status(); st.Task != nil || waitingIDs(st) != "" {
		t.Fatalf("the browser is with %+v, waiting: %q", st.Task, waitingIDs(st))
	}
	var pictures int
	if err := p.m.pg.QueryRow(`SELECT count(*) FROM xfinit_finding_pictures WHERE task_id=$1`, id).Scan(&pictures); err != nil || pictures != 0 {
		t.Fatalf("%d pictures, %v", pictures, err)
	}
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"target":"http://shop.example.com/"}`); code != 200 {
		t.Fatalf("choose: %d %v", code, out)
	}
	if !task.useBrowser.Load() {
		t.Fatal("the option was lost")
	}
}

// The clean-up of the traffic keeps what a waiting task names, and says so. It does not hold
// back the other hosts, as it has no traffic of its own. That ends with its first step or its
// start: then it is an unfinished task without a scope like any other.
func TestTrafficAgingAndAWaitingTask(t *testing.T) {
	f := newAgingFixture(t)
	t.Setenv("ARTEX_PG_DSN", f.dsn)
	t.Setenv("ARTEX_CONFIG", t.TempDir()+"/absent.json")
	t.Setenv("ARTEX_JWT_KEY_DIR", t.TempDir())
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	hosts := []string{"named.example.com", "one.example.net", "two.example.org"}
	for _, host := range hosts[:2] {
		f.subdomain(host, f.task("old", 60))
		f.capture(host, 6, 60)
	}
	waiting, err := m.CreateTaskWithOptions("waits", "Targets: named.example.com, shop.example.com", db.TaskCreateOptions{AwaitTarget: true})
	if err != nil {
		t.Fatal(err)
	}
	id, _ := strconv.ParseInt(waiting.ID, 10, 64)
	f.exec(`UPDATE tasks SET created_at=now()-interval '90 days' WHERE id=$1`, id)
	row := func() (s string) {
		if err := f.pg.QueryRow(`SELECT concat_ws(',',status,paused,queued,queue_mode,completed_at,deleted_at,goal) FROM tasks WHERE id=$1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := row()
	check := func(step string, deleted int64, held int, by ...int64) {
		t.Helper()
		last := f.run()
		if last.Error || last.Deleted != deleted || last.Held != held || !slices.Equal(last.HeldBy, by) || last.HeldByCount != len(by) || last.Complete != (held == 0) || !last.ended() {
			t.Fatalf("%s: %+v", step, last)
		}
		if held > 0 && f.s.aging.now().Before(f.s.aging.waitTil) {
			t.Fatalf("%s: the run is tried again at once", step)
		}
	}
	f.on()
	check("it waits", 6, 1, id)
	if len(f.exchanges(hosts[0])) != 6 || len(f.exchanges(hosts[1])) != 0 {
		t.Fatal("the wrong host went")
	}
	if got := row(); got != before {
		t.Fatalf("the clean-up changed the task: %q, was %q", got, before)
	}

	f.subdomain(hosts[2], f.task("old", 60))
	f.capture(hosts[2], 6, 60)
	f.exec(`UPDATE tasks SET first_run_at=now() WHERE id=$1`, id)
	check("it ran a step", 0, 2, id)
	f.exec(`UPDATE tasks SET first_run_at=NULL WHERE id=$1`, id)
	if err := m.EndTargetWait(t.Context(), waiting.ID, "", db.TaskStartTarget{}); err != nil {
		t.Fatal(err)
	}
	check("its target is chosen", 0, 2, id)
	if r := f.preview(); !slices.Equal(r.Unscoped, []int64{id}) || r.BlockedHosts != 1 {
		t.Fatalf("the dry run lists %v, %d hosts", r.Unscoped, r.BlockedHosts)
	}
	f.exec(`UPDATE tasks SET status='done', paused=false, queue_mode='', completed_at=now()-interval '60 days' WHERE id=$1`, id)
	check("it is done", 12, 0)
}
