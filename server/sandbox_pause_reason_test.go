package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// A pause for full Docker address pools tells the operator why and what to do,
// in the activity log and in GET /api/tasks/{id}; other pauses, a later user
// pause and a resumed task carry no such reason. Needs PostgreSQL.
func TestAddressPoolPauseTellsTheReason(t *testing.T) {
	g := newGateServer(t)
	defer restoreConcurrencySetting(t, g.m)()
	if err := g.m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	task := g.newTask(t, db.TaskCreateOptions{})
	path := "/api/tasks/" + task.ID
	reason := func() string {
		t.Helper()
		code, body := g.do(t, "GET", path, "")
		if code != 200 {
			t.Fatalf("GET %s = %d", path, code)
		}
		out, _ := body["pause_reason"].(string)
		return out
	}
	resume := func() {
		t.Helper()
		if _, err := g.s.applyTaskControl(task, "resume"); err != nil {
			t.Fatal(err)
		}
	}

	g.s.pauseTaskForSandboxFailure(task.ID, sandbox.ErrRunnerUnavailable)
	if got := reason(); !task.lifecycleSnapshot().Paused || got != "" {
		t.Fatalf("plain runner outage: paused=%v reason=%q", task.lifecycleSnapshot().Paused, got)
	}
	resume()

	runnerErr := fmt.Errorf("%w: %w: HTTP 500: synthetic", sandbox.ErrRunnerUnavailable, sandbox.ErrAddressPoolsExhausted)
	g.s.pauseTaskForSandboxFailure(task.ID, runnerErr)
	g.s.pauseTaskForSandboxFailure(task.ID, runnerErr) // a second worker failing the same way
	got := reason()
	for _, want := range []string{"no free network address range", "docker network ls", "resume the task"} {
		if !strings.Contains(got, want) {
			t.Fatalf("reason %q does not mention %q", got, want)
		}
	}
	var logged int
	if err := g.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND worker='system' AND kind='text' AND is_error AND summary=$2`,
		task.ExpID, addressPoolsPauseReason).Scan(&logged); err != nil || logged != 1 {
		t.Fatalf("activity rows = %d, %v, want 1", logged, err)
	}

	resume()
	if got := reason(); got != "" {
		t.Fatalf("running task still reports %q", got)
	}
	if _, err := g.s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	if got := reason(); got != "" {
		t.Fatalf("user pause reports the old reason %q", got)
	}
}
