package server

import (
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

// The clean-up of the traffic takes a waiting task for unfinished work, however old it is:
// what is recorded for the hosts of its text stays.
func TestTrafficAgingKeepsWhatAWaitingTaskNames(t *testing.T) {
	f := newAgingFixture(t)
	t.Setenv("ARTEX_PG_DSN", f.dsn)
	t.Setenv("ARTEX_CONFIG", t.TempDir()+"/absent.json")
	t.Setenv("ARTEX_JWT_KEY_DIR", t.TempDir())
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	f.subdomain("old.example.com", f.task("old", 60))
	f.capture("old.example.com", 6, 60)
	waiting, err := m.CreateTaskWithOptions("waits", "Targets: old.example.com, shop.example.com", db.TaskCreateOptions{AwaitTarget: true})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE tasks SET created_at=now()-interval '90 days' WHERE id=$1::bigint`, waiting.ID)
	row := func() (s string) {
		if err := f.pg.QueryRow(`SELECT concat_ws(',',status,paused,queued,queue_mode,completed_at,deleted_at,goal) FROM tasks WHERE id=$1::bigint`, waiting.ID).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := row()
	f.on()
	if last := f.run(); last.Error || last.Deleted != 0 || len(f.exchanges("old.example.com")) != 6 {
		t.Fatalf("%+v, %d left", last, len(f.exchanges("old.example.com")))
	}
	if got := row(); got != before {
		t.Fatalf("the clean-up changed the task: %q, was %q", got, before)
	}
	// Without the waiting task the same traffic goes.
	f.exec(`UPDATE tasks SET status='done', paused=false, queue_mode='', completed_at=now()-interval '60 days' WHERE id=$1::bigint`, waiting.ID)
	f.on()
	if last := f.run(); last.Deleted != 6 {
		t.Fatalf("the case is not real: %+v", last)
	}
}
