package agent

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// cutShortMajor runs a major whose budget ends after done finished calls and
// returns the inputs of those calls.
func cutShortMajor(t *testing.T, c *Compactor, p *budgetProvider, s *db.ExplorationStore, done int) []string {
	t.Helper()
	budget := newExpiringBudget(t)
	p.answer = func(ctx context.Context, call int, _ llm.CompletionRequest) (string, error) {
		if call <= done {
			return "", nil
		}
		budget.expire()
		<-ctx.Done()
		return "", ctx.Err()
	}
	if c.major(budget, s) {
		t.Fatal("a cut-short major reported completion")
	}
	p.answer = nil
	in := p.reset()
	return in[:min(done, len(in))]
}

func largeOldDigest(t *testing.T, blocks int) (*db.ExplorationStore, []int64) {
	t.Helper()
	s := guardTaskStore(t)
	ids := addColdChain(t, s, blocks*32, 1)
	addOldDigest(t, s, ids)
	advanceColdRounds(t, s, 7)
	captureCompactionSlog(t)
	return s, ids
}

// The blocks of one old large digest never fit into one budget here. Each run
// adds to the last one until they commit together.
func TestMajorCompactionKeepsFinishedSummariesBetweenRuns(t *testing.T) {
	const blocks = 10
	s, _ := largeOldDigest(t, blocks)
	before := coveredMembers(t, s)
	p := &budgetProvider{}
	c := NewCompactor(p, "test")
	first := cutShortMajor(t, c, p, s, 4)
	second := cutShortMajor(t, c, p, s, 4)
	if !maps.Equal(coveredMembers(t, s), before) {
		t.Fatal("the old digest did not stay in force")
	}
	if !c.major(t.Context(), s) {
		t.Fatal("the third run did not complete")
	}
	third := p.reset()
	if len(third) != blocks-8 {
		t.Fatalf("third run made %d calls, want the %d blocks left", len(third), blocks-8)
	}
	all := slices.Concat(first, second, third)
	slices.Sort(all)
	if n := len(slices.Compact(all)); n != blocks {
		t.Fatalf("%d different blocks were compressed, want each of the %d once", n, blocks)
	}
	digests := map[int64]bool{}
	after := coveredMembers(t, s)
	for _, d := range after {
		digests[d] = true
	}
	if len(after) != blocks*32 || len(digests) != blocks {
		t.Fatalf("%d members in %d digests, want %d in %d", len(after), len(digests), blocks*32, blocks)
	}
	if len(c.kept) != 0 || c.keptBytes != 0 {
		t.Fatalf("%d entries, %d bytes still kept after the commit", len(c.kept), c.keptBytes)
	}
}

func TestMajorCompactionChangedMemberVoidsKeptSummary(t *testing.T) {
	const blocks = 6
	s, ids := largeOldDigest(t, blocks)
	p := &budgetProvider{}
	c := NewCompactor(p, "test")
	cutShortMajor(t, c, p, s, 4)
	// ids[0] is in the first block, which is among the finished ones.
	if err := s.UpdateNodePayload(ids[0], json.RawMessage(`{"summary":"updated"}`)); err != nil {
		t.Fatal(err)
	}
	if !c.major(t.Context(), s) {
		t.Fatal("the next run did not complete")
	}
	if n := len(p.reset()); n != blocks-4+1 {
		t.Fatalf("next run made %d calls, want the %d missing blocks and the changed one", n, blocks-4)
	}
}

// A member that was hot in between has a new cold stamp, even when the block
// and all content versions are the same again.
func TestMajorCompactionRevivedMemberVoidsKeptSummary(t *testing.T) {
	const blocks = 6
	s, ids := largeOldDigest(t, blocks)
	p := &budgetProvider{}
	c := NewCompactor(p, "test")
	cutShortMajor(t, c, p, s, 4)
	stamps, err := s.ColdStamps()
	if err != nil {
		t.Fatal(err)
	}
	// Another cold stamp for the first block's members. It is an earlier one, so
	// the order of the members, and with it the block split, stays the same.
	var ops []db.StampOp
	for _, id := range ids[:32] {
		ops = append(ops, db.StampOp{ID: id, Set: true, Round: *stamps[id] - 1})
	}
	if err := s.ApplyStampOps(ops); err != nil {
		t.Fatal(err)
	}
	if !c.major(t.Context(), s) {
		t.Fatal("the next run did not complete")
	}
	if n := len(p.reset()); n != blocks-4+1 {
		t.Fatalf("next run made %d calls, want the %d missing blocks and the revived one", n, blocks-4)
	}
}

func TestMajorCompactionKeptSummariesAreBounded(t *testing.T) {
	const blocks = 6
	s, _ := largeOldDigest(t, blocks)
	p := &budgetProvider{}
	c := NewCompactor(p, "test")
	c.keptMax = 2 * len("summary")
	cutShortMajor(t, c, p, s, 4)
	if c.keptBytes != c.keptMax {
		t.Fatalf("%d bytes kept, want the limit of %d", c.keptBytes, c.keptMax)
	}
	if !c.major(t.Context(), s) {
		t.Fatal("the next run did not complete")
	}
	if n := len(p.reset()); n != blocks-2 {
		t.Fatalf("next run made %d calls, want all but the two kept blocks", n)
	}
}
