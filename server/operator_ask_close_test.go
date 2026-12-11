package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// An ask_operator question nobody answers within one planner heartbeat closes
// the intent as blocked with the question as the reason, and a late reply in
// the intent's chat reopens it and resumes the run with the answer.
func TestUnansweredOperatorQuestionClosesAndLateReplyReopens(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ctx: ctx, m: m, engine: NewEngine(m)}
	task, err := m.CreateTask("Operator question close", "Ask and wait", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		drain, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = s.waitTaskQuiescent(drain, task.ID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()

	iid, err := task.Store.AddIntent(map[string]any{"summary": "Run the nuclei scan"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, err := task.Store.ClaimIntentToken(iid, "work#1")
	if err != nil || token == "" {
		t.Fatalf("claim: %q %v", token, err)
	}
	pausedAt := time.Now()
	if err := task.Store.SettleIntentClaimMarkedPause(iid, token, db.IntentPausedOperatorAsk, pausedAt); err != nil {
		t.Fatal(err)
	}
	s.engine.emitActivity(task, db.Activity{NodeID: &iid, Worker: "work#1", Kind: "user",
		Summary: "OPERATOR INPUT REQUESTED: run `nuclei -version` and paste the output (this intent is pausing; reply here to resume it with your answer)"})

	if n := s.engine.closeStaleOperatorAsks(task, pausedAt.Add(time.Minute)); n != 0 {
		t.Fatalf("closed %d inside the heartbeat window, want 0", n)
	}
	if n := s.engine.closeStaleOperatorAsks(task, pausedAt.Add(plannerHeartbeatInterval(task)+time.Second)); n != 1 {
		t.Fatalf("closed %d after the heartbeat window, want 1", n)
	}
	node, err := task.Store.GetNode(iid)
	if err != nil || node == nil {
		t.Fatal(err)
	}
	wantReason := db.IntentBlockedOperatorUnanswered + ": run `nuclei -version` and paste the output"
	if node.State != "blocked" || node.BlockedReason != wantReason {
		t.Fatalf("after the window: state=%q reason=%q, want blocked with %q", node.State, node.BlockedReason, wantReason)
	}
	if dto := taskNodeDTO(node); dto.BlockedReason != wantReason {
		t.Fatalf("UI node blocked_reason = %q", dto.BlockedReason)
	}
	if _, err := task.Store.ValidatePlanningWait(context.Background(), []int64{iid}, "waiting on the operator", time.Now()); err == nil {
		t.Fatal("the planner may not wait on an intent closed with an unanswered question")
	}
	items, _, err := task.Store.ActivityList(&iid, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var sawQuestion, sawClose bool
	for _, a := range items {
		sawQuestion = sawQuestion || strings.HasPrefix(a.Summary, "OPERATOR INPUT REQUESTED: ")
		sawClose = sawClose || (a.Kind == "result" && strings.Contains(a.Summary, "closed as blocked"))
	}
	if !sawQuestion || !sawClose {
		t.Fatalf("activities: question=%v close=%v, want both kept in the intent chat", sawQuestion, sawClose)
	}

	// The late reply reopens the intent and the run receives it.
	requests := make(chan llm.CompletionRequest, 10)
	worker := agent.NewWorker(retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		requests <- req
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Thanks, continuing")}}, "end_turn", llm.Usage{}, nil
	}}, "test", m.dir, nil, 10000, 1)
	worker.SetNonStreaming(func() bool { return true })
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, worker })
	body, _ := json.Marshal(map[string]string{"message": "nuclei v3.3.0", "request_id": "late-reply-test"})
	r := httptest.NewRequest("POST", "/", strings.NewReader(string(body)))
	r.SetPathValue("id", task.ID)
	r.SetPathValue("iid", fmt.Sprint(iid))
	w := httptest.NewRecorder()
	s.sendWorkerMessage(w, r)
	if w.Code != 200 {
		t.Fatalf("late reply: %d %s", w.Code, w.Body)
	}
	select {
	case req := <-requests:
		blob, _ := json.Marshal(req.Messages)
		if !strings.Contains(string(blob), "nuclei v3.3.0") {
			t.Fatalf("the reopened run did not get the reply: %s", blob)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the reopened intent did not run")
	}
}
