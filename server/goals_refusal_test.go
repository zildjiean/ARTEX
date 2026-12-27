package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"iter"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

// goalTurnProvider replays one scripted reply per call (the last one repeats)
// and records how it was called. With err set, every call after the turns fails.
type goalTurnProvider struct {
	turns     [][]llm.StreamEvent
	err       error
	maxTokens []int
	streamed  int
	completed int
}

func (p *goalTurnProvider) next(req llm.CompletionRequest) ([]llm.StreamEvent, error) {
	n := len(p.maxTokens)
	p.maxTokens = append(p.maxTokens, req.MaxTokens)
	if p.err != nil && n >= len(p.turns) {
		return nil, p.err
	}
	return p.turns[min(n, len(p.turns)-1)], nil
}

func (p *goalTurnProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.streamed++
		turn, err := p.next(req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		for _, ev := range turn {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *goalTurnProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.completed++
	turn, err := p.next(req)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	acc := llm.NewAccumulator()
	for _, ev := range turn {
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func goalToolTurn(name, input string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: "call_" + name, ToolName: name},
		{Type: llm.SEToolInputJSON, Text: input},
		{Type: llm.SEMessageDelta, StopReason: "tool_use"},
	}
}

// setPoolSettings sets the failover settings for one test.
func setPoolSettings(t *testing.T, m *Manager, enabled, bindFallback bool) {
	t.Helper()
	prevEnabled, prevBind := m.LLMPoolEnabled(), m.LLMPoolBindFallback()
	t.Cleanup(func() {
		_ = m.SetLLMPoolEnabled(prevEnabled)
		_ = m.SetLLMPoolBindFallback(prevBind)
	})
	if err := errors.Join(m.SetLLMPoolEnabled(enabled), m.SetLLMPoolBindFallback(bindFallback)); err != nil {
		t.Fatal(err)
	}
}

// After a refusal createGoals tries at most one other profile, with that
// profile's own streaming mode and output cap, and never one that was already
// asked. A role bound to a profile stays on it unless the bind-fallback setting
// is on, and nothing is tried again once tools were called.
func TestCreateGoalsRefusalFallback(t *testing.T) {
	const secret = "PROVIDER-FREE-TEXT"
	stop := goalTurnProvider{turns: [][]llm.StreamEvent{{{Type: llm.SEMessageDelta, StopReason: "refusal"}}}}
	refusalErr := errors.New(`openai: status 400: {"error":{"code":"content_policy_violation","message":"` + secret + `"}}`)
	asError := goalTurnProvider{err: refusalErr}
	inStream := goalTurnProvider{err: errors.New("stream error: content_filter " + secret)} // no status: looks transient
	quota := goalTurnProvider{err: errors.New("openai: status 429: insufficient_quota")}
	constraints := goalToolTurn("set_constraints", `{"constraints":[{"type":"deny","text":"No port scans"}]}`)
	setGoals := goalToolTurn("set_goals", `{"goals":[{"text":"Find SQLi on app.example.com"}]}`)
	works := goalTurnProvider{turns: [][]llm.StreamEvent{setGoals, {{Type: llm.SETextDelta, Text: "Done."}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}}}

	const refused, quotaErr = "refused by the provider", "insufficient_quota"
	for _, tc := range []struct {
		name         string
		provs        []goalTurnProvider // profiles 0, 1, ...
		bound        bool               // profile 0 is bound to the role
		bindFallback bool
		chain        []int // the task chain
		pool         []int // the global failover pool
		global       int   // the global profile when there is no pool
		calls        []int // expected calls per profile
		wantErr      string
	}{
		{name: "chain", provs: []goalTurnProvider{stop, works, works}, chain: []int{0, 1, 2}, calls: []int{1, 2, 0}},
		{name: "chain, refusal as an error", provs: []goalTurnProvider{asError, works, works}, chain: []int{0, 1, 2}, calls: []int{1, 2, 0}},
		{name: "chain, refusal in the stream", provs: []goalTurnProvider{inStream, works, works}, chain: []int{0, 1, 2}, calls: []int{1, 2, 0}},
		{name: "chain, the other has no quota", provs: []goalTurnProvider{stop, quota, works}, chain: []int{0, 1, 2}, calls: []int{1, 1, 0}, wantErr: quotaErr},
		{name: "chain of two, the other has no quota", provs: []goalTurnProvider{asError, quota}, chain: []int{0, 1}, calls: []int{1, 1}, wantErr: quotaErr},
		{name: "chain, the other refuses too", provs: []goalTurnProvider{asError, inStream, works}, chain: []int{0, 1, 2}, calls: []int{1, 1, 0}, wantErr: refused},
		{name: "chain, refusal after a quota switch", provs: []goalTurnProvider{quota, stop, works}, chain: []int{0, 1, 2}, calls: []int{1, 1, 2}},
		{name: "chain of one", provs: []goalTurnProvider{asError, works}, chain: []int{0}, global: 1, calls: []int{1, 0}, wantErr: refused},

		{name: "global profile only", provs: []goalTurnProvider{stop, works}, global: 0, calls: []int{1, 0}, wantErr: refused},

		{name: "bound", provs: []goalTurnProvider{stop, works}, bound: true, global: 1, calls: []int{1, 0}, wantErr: refused},
		{name: "bound, refusal as an error", provs: []goalTurnProvider{asError, works}, bound: true, chain: []int{1}, calls: []int{1, 0}, wantErr: refused},
		{name: "bound with fallback", provs: []goalTurnProvider{stop, works}, bound: true, bindFallback: true, global: 1, calls: []int{1, 2}},
		{name: "bound with fallback, refusal as an error", provs: []goalTurnProvider{asError, works}, bound: true, bindFallback: true, global: 1, calls: []int{1, 2}},
		{name: "bound with fallback to itself", provs: []goalTurnProvider{stop, works}, bound: true, bindFallback: true, global: 0, calls: []int{1, 0}, wantErr: refused},
		{name: "bound with fallback to a chain it heads", provs: []goalTurnProvider{stop, works, works}, bound: true, bindFallback: true, chain: []int{0, 1, 2}, calls: []int{1, 2, 0}},
		{name: "bound with fallback to a chain, no quota", provs: []goalTurnProvider{stop, quota, works}, bound: true, bindFallback: true, chain: []int{1, 0, 2}, calls: []int{1, 1, 0}, wantErr: quotaErr},
		{name: "bound with fallback to a pool, no quota", provs: []goalTurnProvider{stop, quota, works}, bound: true, bindFallback: true, pool: []int{1, 0, 2}, calls: []int{1, 1, 0}, wantErr: quotaErr},

		{name: "pool", provs: []goalTurnProvider{stop, works, works}, pool: []int{0, 1, 2}, calls: []int{1, 2, 0}},
		{name: "pool, refusal as an error", provs: []goalTurnProvider{asError, works, works}, pool: []int{0, 1, 2}, calls: []int{1, 2, 0}},
		{name: "pool, the other has no quota", provs: []goalTurnProvider{asError, quota, works}, pool: []int{0, 1, 2}, calls: []int{1, 1, 0}, wantErr: quotaErr},
		{name: "pool, refusal after a quota switch", provs: []goalTurnProvider{quota, asError, works}, pool: []int{0, 1, 2}, calls: []int{1, 1, 2}},
		{name: "pool, all asked", provs: []goalTurnProvider{quota, stop}, pool: []int{0, 1}, calls: []int{1, 1}, wantErr: refused},

		{name: "after a tool call", provs: []goalTurnProvider{{turns: [][]llm.StreamEvent{constraints, stop.turns[0]}}, works}, chain: []int{0, 1}, calls: []int{2, 0}, wantErr: refused},
		{name: "after a tool call, as an error", provs: []goalTurnProvider{{turns: [][]llm.StreamEvent{constraints}, err: refusalErr}, works}, pool: []int{0, 1}, calls: []int{2, 0}, wantErr: refused},
		{name: "after the goals", provs: []goalTurnProvider{{turns: [][]llm.StreamEvent{setGoals}, err: refusalErr}, works}, pool: []int{0, 1}, calls: []int{2, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewManager(t.TempDir(), "")
			if err != nil {
				db.SkipPGUnavailable(t, err)
			}
			t.Cleanup(func() { _ = m.Close() })
			if m.pg == nil {
				db.SkipNoPG(t)
			}
			setPoolSettings(t, m, len(tc.pool) > 0 || tc.bindFallback, tc.bindFallback)
			ctx, cancel := context.WithCancel(context.Background())
			s := New(ctx, m, "", m.dir, m.dir)
			t.Cleanup(func() { stopTestServer(t, s, cancel) })

			var ids []int64
			var entries []*provEntry
			for i := range tc.provs {
				// Profile 0 streams, the others do not; each has its own output cap.
				e := &provEntry{prov: &tc.provs[i], cfg: agent.Config{Stream: i == 0, MaxTokens: 1111 * (i + 1), Retry: agent.RetryConfig{StreamInterval: time.Millisecond}}}
				id, err := m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("refusal-e2e-%d-%d", time.Now().UnixNano(), i), Format: "openai", Model: "test"})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
				ids, entries = append(ids, id), append(entries, e)
				s.provCacheMu.Lock()
				s.provByProfile[id] = e
				s.provCacheMu.Unlock()
			}
			prev, err := m.pg.GetAgentByKey("goals")
			if err != nil || prev == nil {
				t.Fatalf("goals agent: %v", err)
			}
			t.Cleanup(func() { _ = m.pg.SetAgentLLMProfile("goals", prev.LLMProfileID) })
			var binding *int64
			if tc.bound {
				binding = &ids[0]
			}
			if err := m.pg.SetAgentLLMProfile("goals", binding); err != nil {
				t.Fatal(err)
			}
			s.cfgMu.Lock()
			s.llmOn, s.llmProv, s.llmCfg, s.llmHealthProfileID = true, entries[tc.global].prov, entries[tc.global].cfg, ids[tc.global]
			if len(tc.pool) > 0 {
				var members []*llmpool.Member
				for i, n := range tc.pool {
					members = append(members, &llmpool.Member{ID: ids[n], Rank: -i, Prov: entries[n].prov})
				}
				s.llmProv, s.llmCfg, s.llmHealthProfileID = llmpool.New(members, nil), entries[tc.pool[0]].cfg, ids[tc.pool[0]]
			}
			s.cfgMu.Unlock()
			var opts db.TaskCreateOptions
			for _, n := range tc.chain {
				opts.LLMProfileIDs = append(opts.LLMProfileIDs, ids[n])
			}
			task, err := m.CreateTaskWithOptions("", "Find SQLi on app.example.com", opts)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

			var logged bytes.Buffer
			prevLog := log.Writer()
			log.SetOutput(&logged)
			defer log.SetOutput(prevLog)
			var shown strings.Builder
			goals, err := s.createGoals(ctx, task, func(a db.Activity) { fmt.Fprintln(&shown, a.Summary, a.Detail) })
			log.SetOutput(prevLog)

			for i := range tc.provs {
				p := &tc.provs[i]
				if len(p.maxTokens) != tc.calls[i] {
					t.Errorf("profile %d got %d calls, want %d", i, len(p.maxTokens), tc.calls[i])
				}
				if tc.wantErr == "" && tc.calls[i] == 2 && (p.streamed == 0) != (i > 0) {
					t.Errorf("profile %d ran without its own streaming mode: streamed=%d completed=%d", i, p.streamed, p.completed)
				}
				for _, got := range p.maxTokens {
					// A pool sends one request to several members, so only a new run has the cap of its profile.
					if len(tc.pool) == 0 && tc.name != "chain, refusal after a quota switch" && got != 1111*(i+1) {
						t.Errorf("profile %d got output caps %v", i, p.maxTokens)
						break
					}
				}
			}
			if tc.wantErr == "" && (err != nil || len(goals) != 1) {
				t.Errorf("goals=%+v err=%v", goals, err)
			}
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || len(goals) != 0 {
					t.Errorf("goals=%+v err=%v, want an error with %q", goals, err, tc.wantErr)
				}
				// A profile chosen for the task has no effect on a bound role.
				advice := "choose another LLM profile for the task"
				if tc.bound {
					advice = "choose another LLM profile for the Goal Decomposer on the Agent page"
				}
				if tc.wantErr == refused && (!errors.Is(err, agent.ErrGoalDecompositionRefused) || !strings.HasSuffix(err.Error(), "; to try again, "+advice)) {
					t.Errorf("the refusal does not say what to do: %v", err)
				}
			}
			for where, text := range map[string]string{"error": fmt.Sprint(err), "log": logged.String(), "activity": shown.String()} {
				if strings.Contains(text, secret) {
					t.Errorf("the provider's text is in the %s: %s", where, text)
				}
			}
		})
	}
}
