package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/jackc/pgx/v5/pgconn"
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
		{"no status", "openai-responses: " + echo, "error type *errors.errorString", false, true},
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
				intent, token, claimedAt := s.engine.claimNext(work, "work#1")
				if intent == nil {
					t.Fatal("no intent claimed")
				}
				sink, _ := captureLogSink(t)

				s.startTaskEngine(goals)
				s.engine.runFinalPlannerRound(ctx, final, false, nil)
				s.engine.runIntent(ctx, work, "work#1", worker, intent, token, claimedAt, "", "")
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

// A run that ends before its model call leaves nothing in the task, so the log
// must say what failed, without the text of the error.
func TestRunLogReasonNamesWhatFailed(t *testing.T) {
	var syntax error
	if syntax = json.Unmarshal([]byte("{s3cret"), new(any)); syntax == nil {
		t.Fatal("no syntax error")
	}
	step := func(name string, err error) error {
		return fmt.Errorf("s3cret: %w", &agent.StepError{Step: name, Err: err})
	}
	for _, c := range []struct {
		err  error
		want string
	}{
		{step("transcript unreadable", syntax), "transcript unreadable: error type *json.SyntaxError"},
		{step("transcript unreadable", &fs.PathError{Op: "read", Path: "s3cret", Err: syscall.EACCES}), "transcript unreadable: system error: permission denied"},
		{errors.Join(errors.New("openai: status 401: s3cret"), step("planning state not saved", &pgconn.PgError{Code: "53100", Message: "s3cret"})),
			"status 401 Unauthorized; planning state not saved: database error 53100"},
		{fmt.Errorf("%w: s3cret", agent.ErrPlannerEmptyContext), agent.ErrPlannerEmptyContext.Error()},
		{fmt.Errorf("%w: s3cret", agent.ErrSweepLoopDetected), agent.ErrSweepLoopDetected.Error()},
		{&agent.PlanningNoProgressError{Detail: "s3cret"}, "planning made no dispatchable progress"},
		{&taskLLMError{taskID: "1", chainExhausted: true, cause: errors.New("openai: status 402: s3cret")}, "LLM profile chain exhausted, last: status 402 Payment Required"},
	} {
		if got := runLogReason(c.err); got != c.want {
			t.Errorf("%v: %q, want %q", c.err, got, c.want)
		}
	}
}

func TestUnreadableTranscriptIsLogged(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTask(t)
	if _, err := task.Store.AddIntent(map[string]any{"summary": "s3cret"}, 1, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	intent, token, claimedAt := f.e.claimNext(task, "work#1")
	if intent == nil {
		t.Fatal("no intent claimed")
	}
	store := transcript.NewStore(t.TempDir())
	path := store.MainPath(agent.WorkerSessionID(task.Store.ID(), intent.ID))
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte("{s3cret\n"), 0o600)); err != nil {
		t.Fatal(err)
	}
	prov := &goalTurnProvider{err: errors.New("must not be called")}
	sink, _ := captureLogSink(t)
	f.e.runIntent(context.Background(), task, "work#1", agent.NewWorker(prov, "test", t.TempDir(), store, 0, 3), intent, token, claimedAt, "", "")
	logged := sinkText(sink)
	if want := fmt.Sprintf("[worker work#1] intent %d: transcript unreadable: error type *json.SyntaxError", intent.ID); !strings.Contains(logged, want) {
		t.Errorf("no %q in the log:\n%s", want, logged)
	}
	if strings.Contains(logged, "s3cret") || len(prov.maxTokens) != 0 {
		t.Errorf("%d model calls, log:\n%s", len(prov.maxTokens), logged)
	}
}
