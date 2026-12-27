package agent

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
)

// wantPrivateLog runs f and checks that the log has every want, and nothing of the
// task: no text, no host.
func wantPrivateLog(t *testing.T, f func(), wants ...string) {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	f()
	log.SetOutput(prev)
	for _, want := range wants {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("no %q in the log: %s", want, buf.String())
		}
	}
	for _, private := range []string{"example", "s3cret", "/login", "ทดสอบ"} {
		if strings.Contains(buf.String(), private) {
			t.Errorf("the log holds %q: %s", private, buf.String())
		}
	}
}

func TestIntentFlagsKeepTheTaskOutOfLog(t *testing.T) {
	store := guardTaskStore(t)
	fact, err := RecordGateConstantFact(store, 0, GateConstantRecord{Host: "shop.example.com", Path: "/login", Status: 403, BodyHash: "deadbeef", SampleCount: 5})
	if err != nil {
		t.Fatal(err)
	}
	tools, strict := NewToolSet(store, "planner"), false
	tools.SetTaskID(42)
	tools.strictGateConstant = &strict
	for _, summary := range []string{"Send s3cret to https://shop.example.com/login", "ทดสอบ s3cret ที่ https://shop.example.com/login"} {
		wantPrivateLog(t, func() {
			warn, err := tools.checkGateConstantIntent(intentItem{Summary: summary})
			if err != nil || !strings.Contains(warn, "shop.example.com/login") { // the agent still reads which route it is
				t.Errorf("warning %q, %v", warn, err)
			}
		}, "[gate-constant] shadow flag", "task_id=42", "worker=planner", fmt.Sprintf("fact_id=%d", fact))
		wantPrivateLog(t, func() {
			if _, err := tools.checkIntentCapabilities(intentItem{Summary: summary}); err != nil {
				t.Error(err)
			}
		}, "[capability] shadow flag", "task_id=42", "worker=planner", "declares no capability gains")
	}
}

func TestEmptyPlanningContextKeepsTheDescriptionOutOfLog(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("ทดสอบ shop.example.com admin:s3cret", "", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	shown := ""
	wantPrivateLog(t, func() {
		planner := NewPlanner(&scriptedDecomposerProvider{}, "test-model", t.TempDir(), nil, 0, 2)
		if _, _, err := planner.planOnce(t.Context(), task.ID, nil, d.Exploration(task.ExplorationID), "", nil, nil, func(a db.Activity) { shown += a.Detail }); !errors.Is(err, ErrPlannerEmptyContext) {
			t.Errorf("error %v", err)
		}
	}, fmt.Sprintf("[planner] task %d: refusing to plan on empty context", task.ID))
	if !strings.Contains(shown, "s3cret") {
		t.Errorf("the task does not show the description: %q", shown)
	}
}

// A round with queued work ends by saving its state. The error names that step, for
// the log has only the step and the kind of an error.
func TestPlanningStateErrorsNameTheirStep(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("planning state", "a goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	addGuardNode(t, ts, db.KindGoal, map[string]any{"text": "a goal"}, "open")
	if _, err := ts.AddIntent(map[string]any{"summary": "an intent"}, 0, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	before, err := ts.PlanningSnapshot(t.Context())
	if err != nil || before.Ready == 0 {
		t.Fatalf("%+v, %v", before, err)
	}
	check := func(ts *db.ExplorationStore, tools *ToolSet) *StepError {
		var step *StepError
		if err := (&Planner{}).checkPlanningProgress(t.Context(), ts, tools, before, harness.ReasonCompleted, false, nil); !errors.As(err, &step) {
			t.Fatalf("error without a step: %v", err)
		}
		return step
	}
	name := fmt.Sprintf("no_state_%d", task.ID)
	if _, err := d.Exec(fmt.Sprintf(`ALTER TABLE planner_progress ADD CONSTRAINT %s CHECK (exploration_id <> %d) NOT VALID`, name, task.ExplorationID)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`ALTER TABLE planner_progress DROP CONSTRAINT ` + name) })
	if step := check(ts, NewToolSet(ts, "planner")); step.Step != planningStateNotSaved {
		t.Errorf("queued work: step %q", step.Step)
	}

	idle := guardTaskStore(t)
	tools := NewToolSet(idle, "planner")
	tools.frontierSummaryFn = func(int64) (*db.CoverageFrontierReport, error) { return nil, errors.New("offline") }
	if step := check(idle, tools); step.Step != planningStateUnreadable {
		t.Errorf("unreadable frontier: step %q", step.Step)
	}
}
