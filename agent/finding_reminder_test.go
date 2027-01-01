package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// scriptedAgent plays one turn after the other and keeps what it was asked. After the
// script it only says "done".
type scriptedAgent struct {
	captureUsageProvider
	turns []func() (tool string, input map[string]any)
	calls int
	asked []string // the reminders in the last request
}

func (p *scriptedAgent) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.asked = nil
	for _, m := range req.Messages {
		if text := m.Text(); m.Role == llm.RoleUser && strings.Contains(text, "[Picture check]") {
			p.asked = append(p.asked, text)
		}
	}
	p.calls++
	tool, input := "", map[string]any(nil)
	if p.calls <= len(p.turns) {
		tool, input = p.turns[p.calls-1]()
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		if tool == "" {
			_ = yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) && yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
			return
		}
		raw, _ := json.Marshal(input)
		_ = yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: fmt.Sprint("call-", p.calls), ToolName: tool}, nil) &&
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(raw)}, nil) &&
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
	}
}

func (p *scriptedAgent) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return captureUsageProvider{stream: func(ctx context.Context, yield func(llm.StreamEvent, error) bool) {
		for ev, err := range p.Stream(ctx, req) {
			if !yield(ev, err) {
				return
			}
		}
	}}.Complete(ctx, req)
}

type reminderRun struct {
	*pictureTestRun
	agent  *scriptedAgent
	ctx    context.Context
	reason harness.TerminalReason
	said   []db.Activity
}

// runAgent runs a worker or planner that does the turns.
func runAgent(t *testing.T, kind string, maxTurns int, browser bool, turns ...func(*reminderRun) (string, map[string]any)) *reminderRun {
	t.Helper()
	d, task := newPictureTask(t, browser)
	r := &reminderRun{pictureTestRun: startPictureRun(t, d, task, "worker", true), agent: &scriptedAgent{}}
	for _, turn := range turns {
		r.agent.turns = append(r.agent.turns, func() (string, map[string]any) { return turn(r) })
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r.ctx = context.WithValue(ctx, cancelRunKey{}, cancel)
	ts, emit := d.Exploration(task.ExplorationID), func(a db.Activity) { r.said = append(r.said, a) }
	if kind == "planner" {
		_, _, _ = NewPlanner(r.agent, "test-model", t.TempDir(), nil, 0, maxTurns).planOnce(r.ctx, task.ID, nil, ts, "goal", nil, nil, emit)
		return r
	}
	payload := map[string]any{"summary": "look at the search page"}
	id, err := ts.AddNode("intent", payload, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(payload)
	r.reason, _, _ = NewWorker(r.agent, "test-model", t.TempDir(), nil, 0, maxTurns).Execute(r.ctx, "work#1", task.ID, nil, ts, &db.Node{ID: id, Payload: raw}, nil, emit, nil, nil)
	return r
}

type cancelRunKey struct{}

func reports(name string, more map[string]any) func(*reminderRun) (string, map[string]any) {
	return func(*reminderRun) (string, map[string]any) {
		return "report_finding", with(map[string]any{"vulnclass": "XSS", "name": name, "severity": "high", "summary": "marker"}, more)
	}
}

func says(*reminderRun) (string, map[string]any) { return "", nil }

func (r *reminderRun) reminders() int {
	r.t.Helper()
	n := 0
	for _, a := range r.said {
		if strings.HasPrefix(a.Detail, "[Picture check]") {
			n++
		}
	}
	if n != len(r.agent.asked) {
		r.t.Fatalf("%d reminders in the activity, the agent had %d", n, len(r.agent.asked))
	}
	return n
}

func TestAgentIsRemindedOnceOfItsPictures(t *testing.T) {
	for _, kind := range []string{"worker", "planner"} {
		// It ignores the reminder: two turns with other work, and the run ends.
		r := runAgent(t, kind, 0, true, reports("Reflected XSS in q", nil), reports("Reflected XSS in r", nil), reports("Stored XSS in s", step(map[string]any{"no_picture": reason})),
			says, reports("SQL of the shop", map[string]any{"vulnclass": "SQL Injection"}), reports("Reflected XSS in t", nil))
		if r.findings() != 5 {
			t.Fatal(kind, r.findings())
		}
		if r.reminders() != 1 || r.agent.calls != 7 {
			t.Fatalf("%s: %d reminders in %d calls", kind, r.reminders(), r.agent.calls)
		}
		text := r.agent.asked[0]
		for _, want := range []string{"Reflected XSS in q", "Reflected XSS in r", "capture_evidence", "finding_id", "no_picture"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q in %s", kind, want, text)
			}
		}
		if strings.Contains(text, "Stored XSS in s") {
			t.Error("it asks for a picture of a finding with a reason: ", text)
		}
		if kind == "worker" && r.reason != harness.ReasonCompleted {
			t.Error(r.reason)
		}
	}
}

func TestReminderIsFollowed(t *testing.T) {
	r := runAgent(t, "worker", 0, true, reports("Reflected XSS in q", nil), says, func(r *reminderRun) (string, map[string]any) {
		_, in := reports("Reflected XSS in q", step(map[string]any{"picture_id": r.ranPicture()}))(r)
		return "report_finding", in
	})
	var id int64
	if err := r.d.QueryRow(`SELECT id FROM findings WHERE task_id=$1`, r.taskID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	r.complete(id)
	if r.reminders() != 1 || r.findings() != 1 || r.now(id).Severity != "high" {
		t.Fatal(r.reminders(), r.findings(), r.now(id).Severity)
	}
}

func TestNoReminder(t *testing.T) {
	stop := func(r *reminderRun) (string, map[string]any) {
		r.ctx.Value(cancelRunKey{}).(context.CancelFunc)()
		return "", nil
	}
	xss := reports("Reflected XSS in q", nil)
	for name, run := range map[string]func() *reminderRun{
		"nothing open": func() *reminderRun {
			return runAgent(t, "worker", 0, true, reports("Reflected XSS in q", step(map[string]any{"no_picture": reason})))
		},
		"no finding":          func() *reminderRun { return runAgent(t, "worker", 0, true) },
		"no browser":          func() *reminderRun { return runAgent(t, "worker", 0, false, xss) },
		"stopped":             func() *reminderRun { return runAgent(t, "worker", 0, true, xss, stop) },
		"planner was stopped": func() *reminderRun { return runAgent(t, "planner", 0, true, xss, stop) },
		"out of turns":        func() *reminderRun { return runAgent(t, "worker", 1, true, xss) },
		"done before the end": func() *reminderRun {
			return runAgent(t, "worker", 0, true, xss, reports("Reflected XSS in q", step(map[string]any{"no_picture": reason})))
		},
	} {
		if r := run(); r.reminders() != 0 {
			t.Errorf("%s: %s", name, r.agent.asked)
		}
	}
	// The budget of the task is used.
	d, task := newPictureTask(t, true)
	r := startPictureRun(t, d, task, "worker", true)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.openPictures.add(r.unfinished(r.call("XSS", "Reflected XSS in q", "marker", nil)))
	over := true
	h := ts.withPictureReminder(nil, func() bool { return over }, nil)
	if _, list, _ := h.Stop(t.Context(), nil); len(list) != 0 {
		t.Fatal(list)
	}
	over = false
	if _, list, _ := h.Stop(t.Context(), nil); len(list) != 1 {
		t.Fatal("no reminder with budget")
	}
	if _, list, _ := h.Stop(t.Context(), nil); len(list) != 0 {
		t.Fatal("reminded twice")
	}
}
