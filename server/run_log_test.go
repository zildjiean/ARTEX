package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

// A provider can repeat the prompt, and with it the task, in its error. The server
// log names such an error by status and kind, for every role and on every way to
// the provider. The operator reads all of it in the task.
func TestProviderErrorTextStaysOutOfLog(t *testing.T) {
	skipWithoutDSN(t)
	const echo = "Acme login admin:s3cret on shop.example.com"
	prevBackoff := sameProviderRetryBackoff
	sameProviderRetryBackoff = func(int) time.Duration { return time.Millisecond }
	t.Cleanup(func() { sameProviderRetryBackoff = prevBackoff })

	for _, tc := range []struct {
		name, err, reason string
		refusal           bool
		failsOver         bool
	}{
		{"refusal", "openai: status 400: content_policy_violation: " + echo, "refused by the provider", true, false},
		{"malformed", "openai: status 400: invalid_request_error: " + echo, "status 400 Bad Request", false, false},
		{"key", "openai: status 401: no access for " + echo, "status 401 Unauthorized", false, true},
		{"no status", "openai-responses: " + echo, "no HTTP status", false, true},
	} {
		for _, way := range []string{"one profile", "pool"} {
			t.Run(tc.name+", "+way, func(t *testing.T) {
				m, err := NewManager(t.TempDir(), "")
				if err != nil {
					db.SkipPGUnavailable(t, err)
				}
				t.Cleanup(func() { _ = m.Close() })
				ctx, cancel := context.WithCancel(context.Background())
				s := New(ctx, m, "", m.dir, m.dir)
				t.Cleanup(func() { stopTestServer(t, s, cancel) })
				s.engine.debounce = time.Millisecond
				policy := m.pg.LLMRetryPolicy()
				t.Cleanup(func() { _ = m.pg.SetLLMRetryPolicy(policy) })
				quick := policy
				quick.Intent = db.RetryRule{Attempts: 1, IntervalMS: 1}
				if err := m.pg.SetLLMRetryPolicy(quick); err != nil {
					t.Fatal(err)
				}

				id, err := m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("log-%d", time.Now().UnixNano()), Format: "openai", Model: "test"})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
				var prov llm.Provider = &goalTurnProvider{err: errors.New(tc.err)}
				if way == "pool" {
					second := &goalTurnProvider{err: errors.New(tc.err)}
					prov = llmpool.New([]*llmpool.Member{{ID: id, Name: "a", Rank: 1, Prov: prov}, {ID: id + 1, Name: "b", Prov: second}}, nil)
				}
				s.cfgMu.Lock()
				s.llmOn, s.llmProv, s.llmCfg, s.llmHealthProfileID = true, prov, agent.Config{Stream: true}, id
				s.cfgMu.Unlock()

				newTask := func() *Task {
					task, err := m.CreateTaskWithOptions("", echo, db.TaskCreateOptions{})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
					return task
				}
				withGoal := func() *Task {
					task := newTask()
					if _, err := task.Store.AddGoal(map[string]any{"text": "a goal"}, "seed"); err != nil {
						t.Fatal(err)
					}
					return task
				}
				goals, loop, final, work := newTask(), withGoal(), withGoal(), withGoal()
				if _, err := work.Store.AddIntent(map[string]any{"summary": "an intent"}, 1, nil, "planner"); err != nil {
					t.Fatal(err)
				}
				planner, worker := s.engine.snapshotFor(work)
				if planner == nil || worker == nil {
					t.Fatal("no agents")
				}
				intent, token := s.engine.claimNext(work, "work#1")
				if intent == nil {
					t.Fatal("no intent claimed")
				}
				sink, _ := captureLogSink(t)

				s.startTaskEngine(goals)
				s.engine.runFinalPlannerRound(ctx, final, false)
				s.engine.runIntent(ctx, work, "work#1", worker, intent, token, "", "")
				loopCtx, stop := context.WithCancel(ctx)
				done := make(chan struct{})
				go func() { defer close(done); s.engine.plannerLoop(loopCtx, loop) }()
				loop.Notify()
				waitUntil(t, "the planning error", func() bool {
					return strings.Contains(sinkText(sink), "[planner] task "+loop.ID+" planning error: ")
				})
				stop()
				<-done

				logged := sinkText(sink)
				for _, private := range []string{"Acme", "s3cret", "example.com"} {
					if strings.Contains(logged, private) {
						t.Fatalf("the log holds %q:\n%s", private, logged)
					}
				}
				for _, line := range []string{
					"[goals] task " + goals.ID + " goal decomposition failed: ", "[planner] task " + loop.ID + " planning error: ",
					"[deadline] task " + final.ID + " final planning error: ", fmt.Sprintf("[worker work#1] intent %d: ", intent.ID),
				} {
					_, rest, ok := strings.Cut(logged, line)
					rest, _, _ = strings.Cut(rest, "\n")
					if !ok || !strings.Contains(rest, tc.reason) {
						t.Errorf("no line %q with %q:\n%s", line, tc.reason, logged)
					}
				}
				if tc.failsOver { // the lines of [llmpool] and [task-llm] are there too
					want := "breaker tripped: " + tc.reason
					if way == "pool" {
						want = `last_err="` + tc.reason
					}
					if !strings.Contains(logged, want) {
						t.Errorf("no %q in the log:\n%s", want, logged)
					}
				}
				for role, task := range map[string]*Task{"goals": goals, "planner": loop, "final round": final, "worker": work} {
					if tc.refusal && task == goals {
						continue // names the refusal without the provider's text
					}
					acts, _, err := task.Store.ActivityList(nil, 0, 100)
					if err != nil {
						t.Fatal(err)
					}
					shown := false
					for _, a := range acts {
						detail, err := task.Store.ActivityDetail(a.ID)
						if err != nil {
							t.Fatal(err)
						}
						shown = shown || strings.Contains(a.Summary+detail, tc.err)
					}
					if !shown {
						t.Errorf("%s: the task does not show the full error", role)
					}
				}
			})
		}
	}
}
