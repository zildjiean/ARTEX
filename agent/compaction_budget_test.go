package agent

// Our regressions for the background compaction running past its budget: the
// run stops with one log line and no further provider call, the digests in
// force stay in force, and the next round goes on where the last one stopped.

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// budgetProvider answers a summary until answer, given the 1-based call number
// and the request, returns something else.
type budgetProvider struct {
	llm.Provider
	mu     sync.Mutex
	calls  int
	inputs []string
	answer func(ctx context.Context, call int, req llm.CompletionRequest) (stop string, err error)
}

func (p *budgetProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	p.calls++
	call := p.calls
	p.inputs = append(p.inputs, req.Messages[0].Text())
	p.mu.Unlock()
	stop := "end_turn"
	if p.answer != nil {
		s, err := p.answer(ctx, call, req)
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		if s != "" {
			stop = s
		}
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("summary")}}, stop, llm.Usage{}, nil
}

// reset starts a new round: it returns the inputs of the last one.
func (p *budgetProvider) reset() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	in := p.inputs
	p.calls, p.inputs = 0, nil
	return in
}

// expiringBudget is a run context whose deadline passes when expire is called.
type expiringBudget struct {
	context.Context
	done chan struct{}
	once sync.Once
}

func newExpiringBudget(t *testing.T) *expiringBudget {
	return &expiringBudget{Context: t.Context(), done: make(chan struct{})}
}
func (b *expiringBudget) expire()               { b.once.Do(func() { close(b.done) }) }
func (b *expiringBudget) Done() <-chan struct{} { return b.done }
func (b *expiringBudget) Err() error {
	select {
	case <-b.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// compactionLines returns the compaction log lines, message and attributes.
func compactionLines(h *recordCaptureHandler) (msgs []string, attrs []map[string]any) {
	for _, r := range h.snapshot() {
		if strings.HasPrefix(r.Message, "[compaction]") {
			msgs, attrs = append(msgs, r.Message), append(attrs, recordAttrs(r))
		}
	}
	return msgs, attrs
}

func wantOneBudgetLine(t *testing.T, h *recordCaptureHandler, blocks, prepared int64) {
	t.Helper()
	msgs, attrs := compactionLines(h)
	if len(msgs) != 1 || msgs[0] != "[compaction] batch aborted" || attrs[0]["reason"] != "run_budget" ||
		attrs[0]["blocks"] != blocks || attrs[0]["prepared"] != prepared {
		t.Fatalf("log = %v %v, want one run_budget line with blocks=%d prepared=%d", msgs, attrs, blocks, prepared)
	}
}

func coveredMembers(t *testing.T, s *db.ExplorationStore) map[int64]int64 {
	t.Helper()
	covered, err := s.CoveredMembers()
	if err != nil {
		t.Fatal(err)
	}
	return covered
}

func addOldDigest(t *testing.T, s *db.ExplorationStore, ids []int64) int64 {
	t.Helper()
	// The payload the images before this change wrote.
	id, err := s.AddDigest(map[string]any{
		"body": "old", "generation": 1, "signature": "old",
		"member_ids": map[string]any{"facts": ids[1:], "intents": ids[:1]},
	}, ids)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestMinorCompactionBudgetSpentMidRun(t *testing.T) {
	s := guardTaskStore(t)
	const blocks = 12
	for range blocks {
		addColdChain(t, s, 2, 1)
	}
	advanceColdRounds(t, s, 7)
	h := captureCompactionSlog(t)
	budget := newExpiringBudget(t)
	p := &budgetProvider{answer: func(ctx context.Context, call int, _ llm.CompletionRequest) (string, error) {
		if call == 4 {
			budget.expire()
		}
		return "", ctx.Err()
	}}
	c := NewCompactor(p, "test")
	c.m = 100 // keep the run in minor
	if c.minor(budget, s) {
		t.Fatal("a cut-short minor reported completion")
	}
	first := p.reset()
	if len(first) != 4 {
		t.Fatalf("%d provider calls, want none after the budget ended in call 4", len(first))
	}
	wantOneBudgetLine(t, h, blocks, 3)
	if n := len(coveredMembers(t, s)); n != 6 {
		t.Fatalf("%d members covered, want the 6 of the three folded blocks", n)
	}

	p.answer = nil
	if !c.minor(t.Context(), s) {
		t.Fatal("the next round did not complete")
	}
	next := p.reset()
	if len(next) != blocks-3 || len(coveredMembers(t, s)) != 2*blocks {
		t.Fatalf("next round made %d calls, %d members covered; want %d calls and all covered", len(next), len(coveredMembers(t, s)), blocks-3)
	}
	for _, in := range next {
		if slices.Contains(first[:3], in) {
			t.Fatal("the next round compressed a finished block again")
		}
	}
}

func TestMajorCompactionBudgetSpentMidRun(t *testing.T) {
	s := guardTaskStore(t)
	const digests = 12
	old := map[int64]bool{}
	for range digests {
		old[addOldDigest(t, s, addColdChain(t, s, 2, 1))] = true
	}
	advanceColdRounds(t, s, 7)
	before := coveredMembers(t, s)
	h := captureCompactionSlog(t)
	budget := newExpiringBudget(t)
	p := &budgetProvider{answer: func(ctx context.Context, call int, _ llm.CompletionRequest) (string, error) {
		if call == 4 {
			budget.expire()
		}
		return "", ctx.Err()
	}}
	c := NewCompactor(p, "test")
	if c.major(budget, s) {
		t.Fatal("a cut-short major reported completion")
	}
	first := p.reset()
	if len(first) != 4 {
		t.Fatalf("%d provider calls, want none after the budget ended in call 4", len(first))
	}
	wantOneBudgetLine(t, h, 1, 0)
	covered, kept := coveredMembers(t, s), 0
	for m, d := range before {
		if covered[m] == 0 {
			t.Fatalf("member %d lost its digest", m)
		}
		if covered[m] == d {
			kept++
		}
	}
	if kept != 2*(digests-3) {
		t.Fatalf("%d members kept their old digest, want %d", kept, 2*(digests-3))
	}

	p.answer = nil
	if !c.major(t.Context(), s) {
		t.Fatal("the next round did not complete")
	}
	next := p.reset()
	if len(next) != digests-3 {
		t.Fatalf("next round made %d calls, want the %d blocks left", len(next), digests-3)
	}
	for _, in := range next {
		if slices.Contains(first[:3], in) {
			t.Fatal("the next round compressed a finished block again")
		}
	}
	for m, d := range coveredMembers(t, s) {
		if old[d] {
			t.Fatalf("member %d is still on an old digest", m)
		}
	}
}

// One digest from before the block cap splits into many blocks, which commit
// together. The budget ending among them keeps that digest whole.
func TestMajorCompactionBudgetSpentInOldLargeDigest(t *testing.T) {
	s := guardTaskStore(t)
	addOldDigest(t, s, addColdChain(t, s, 20*32, 1))
	advanceColdRounds(t, s, 7)
	before := coveredMembers(t, s)
	h := captureCompactionSlog(t)
	budget := newExpiringBudget(t)
	p := &budgetProvider{answer: func(ctx context.Context, call int, _ llm.CompletionRequest) (string, error) {
		if call <= 3 {
			return "", nil // the calls after these hold until the budget ends
		}
		if call == 3+compactionPrepareConcurrency {
			budget.expire()
		}
		<-ctx.Done()
		return "", ctx.Err()
	}}
	c := NewCompactor(p, "test")
	if c.major(budget, s) {
		t.Fatal("a cut-short major reported completion")
	}
	if n := len(p.reset()); n != 3+compactionPrepareConcurrency {
		t.Fatalf("%d provider calls, want none after the budget ended", n)
	}
	wantOneBudgetLine(t, h, 20, 3)
	if !maps.Equal(coveredMembers(t, s), before) {
		t.Fatal("the old digest did not stay in force")
	}
}

// A model whose thinking uses up the output cap. Without a profile cap one
// retry gets double the room; a cap the operator set is not exceeded. A
// truncated body is never stored.
func TestMinorCompactionThinkingUsesUpOutput(t *testing.T) {
	for _, tc := range []struct {
		name          string
		profile, need int
		asked         []int
		stored        bool
	}{
		{"no cap, enough", 0, 8000, []int{8192}, true},
		{"no cap, enough after the retry", 0, 12000, []int{8192, 16384}, true},
		{"no cap, never enough", 0, 40000, []int{8192, 16384}, false},
		{"small cap", 1000, 4000, []int{1500}, false},
		{"larger cap, enough", 8000, 6000, []int{8000}, true},
		{"larger cap, not enough", 8000, 9000, []int{8000}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := guardTaskStore(t)
			addColdChain(t, s, 2, 1)
			advanceColdRounds(t, s, 7)
			captureCompactionSlog(t)
			var asked []int
			p := &budgetProvider{answer: func(_ context.Context, _ int, req llm.CompletionRequest) (string, error) {
				asked = append(asked, req.MaxTokens)
				if req.MaxTokens < tc.need {
					return "max_tokens", nil
				}
				return "", nil
			}}
			c := NewCompactor(p, "test")
			c.SetMaxTokens(func() int { return tc.profile })
			if done := c.minor(t.Context(), s); done != tc.stored || (len(coveredMembers(t, s)) == 2) != tc.stored {
				t.Fatalf("done=%v, %d members covered, want stored=%v", done, len(coveredMembers(t, s)), tc.stored)
			}
			if !slices.Equal(asked, tc.asked) {
				t.Fatalf("asked for %v tokens, want %v", asked, tc.asked)
			}
		})
	}
}

// A 429 ends the run: the other batches are not sent this round.
func TestCompactionStopsRunOnRateLimit(t *testing.T) {
	for _, mode := range []string{"minor", "major"} {
		t.Run(mode, func(t *testing.T) {
			s := guardTaskStore(t)
			for range 6 {
				ids := addColdChain(t, s, 2, 1)
				if mode == "major" {
					addOldDigest(t, s, ids)
				}
			}
			advanceColdRounds(t, s, 7)
			before := coveredMembers(t, s)
			h := captureCompactionSlog(t)
			p := &budgetProvider{answer: func(_ context.Context, call int, _ llm.CompletionRequest) (string, error) {
				if call == 2 {
					return "", errors.New("provider: status 429: rate limited")
				}
				return "", nil
			}}
			c := NewCompactor(p, "test")
			c.m = 100
			run := c.minor
			if mode == "major" {
				run = c.major
			}
			if run(t.Context(), s) {
				t.Fatal("a refused run reported completion")
			}
			if n := len(p.reset()); n != 2 {
				t.Fatalf("%d provider calls, want none after the 429", n)
			}
			after := coveredMembers(t, s)
			if mode == "minor" && len(after) != 2 {
				t.Fatalf("%d members covered, want the first block's 2", len(after))
			}
			for m := range before {
				if after[m] == 0 {
					t.Fatalf("member %d lost its digest", m)
				}
			}
			// The block and its batch.
			if msgs, attrs := compactionLines(h); len(msgs) != 2 || attrs[0]["err"] != "rate_limited" || attrs[1]["err"] != "rate_limited" {
				t.Fatalf("log = %v %v, want one block and one batch line with rate_limited", msgs, attrs)
			}
			p.answer = nil
			if !run(t.Context(), s) || len(p.reset()) != 5 {
				t.Fatal("the next round should compress the five blocks left")
			}
		})
	}
}

func TestCompactionConcurrencyFromEnv(t *testing.T) {
	for raw, tc := range map[string]struct{ want, lines int }{
		"": {2, 0}, " 4 ": {4, 0}, "1": {1, 0}, "8": {8, 0},
		"0": {2, 1}, "9": {2, 1}, "-1": {2, 1}, "two": {2, 1}, "2.5": {2, 1},
	} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv(CompactionConcurrencyEnv, raw)
			h := captureCompactionSlog(t)
			got := CompactionConcurrencyFromEnv()
			if msgs, _ := compactionLines(h); got != tc.want || len(msgs) != tc.lines {
				t.Fatalf("got %d with log %v, want %d with %d lines", got, msgs, tc.want, tc.lines)
			}
			p := &probeCompactionProvider{delay: 20 * time.Millisecond}
			c := NewCompactor(p, "test")
			c.SetConcurrency(got)
			if _, err := c.prepareBlocks(t.Context(), nil, newColdGraph(nil, nil), probeBlocks(12), nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			if p.maxActive > tc.want || (tc.want > 1 && p.maxActive < 2) {
				t.Fatalf("%d calls at once, want up to %d", p.maxActive, tc.want)
			}
		})
	}
}
