package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// sawTriageClient keeps what it was asked to compare with.
type sawTriageClient struct{ nodes map[int64]bool }

func (c sawTriageClient) Duplicate(_ context.Context, _ TriageCandidate, existing []TriageCandidate) (DuplicateAnswer, error) {
	for _, e := range existing {
		c.nodes[e.NodeID] = true
	}
	return DuplicateAnswer{}, nil
}

// Two customers use the same private address, which is one asset row. The same
// weakness at both is two findings. Within a task, and from its direct source
// task, it stays one.
func TestFindingOfAnotherTaskIsNoRepeat(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	newTask := func(sources ...int64) (*db.Task, *ToolSet) {
		t.Helper()
		task, err := d.CreateTask("finding repeat", "fixture", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) })
		for _, source := range sources {
			if _, err := d.Exec(`INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, task.ID, source); err != nil {
				t.Fatal(err)
			}
		}
		ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
		ts.SetTaskID(task.ID)
		return task, ts
	}
	first, firstTS := newTask()
	second, secondTS := newTask()
	child, childTS := newTask(first.ID)
	var asset int64
	for _, task := range []*db.Task{first, second, child} {
		id, err := d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.78.3.9", TaskID: task.ID})
		if err != nil || (asset != 0 && id != asset) {
			t.Fatalf("asset %d, then %d: %v", asset, id, err)
		}
		asset = id
	}
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{asset}) })
	report := func(ts *ToolSet) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"vulnclass": "sqli", "name": "SQL injection", "severity": "high", "summary": "SQL injection in the search",
			"evidence": "GET http://10.78.3.9/search?q=1", "asset_ids": []int64{asset}})
		if res := callGuardTool(t, ts.addFinding(), string(raw)); res.IsError {
			t.Fatal(res.Flatten())
		}
	}
	count := func(task *db.Task) (n int) {
		t.Helper()
		if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	report(firstTS)
	report(firstTS)
	seen := sawTriageClient{nodes: map[int64]bool{}}
	secondTS.SetTriageClient(seen)
	report(secondTS)
	report(secondTS)
	report(childTS)
	if a, b, c := count(first), count(second), count(child); a != 1 || b != 1 || c != 0 {
		t.Errorf("findings: first %d, second %d, child of the first %d; want 1, 1, 0", a, b, c)
	}

	// The decision model is not asked about findings of other tasks either.
	raw, _ := json.Marshal(map[string]any{"vulnclass": "xss", "name": "XSS", "severity": "low", "summary": "XSS in the profile", "asset_ids": []int64{asset}})
	callGuardTool(t, secondTS.addFinding(), string(raw))
	if len(seen.nodes) == 0 {
		t.Fatal("the model was not asked")
	}
	for id := range seen.nodes {
		var task int64
		if err := d.QueryRow(`SELECT task_id FROM findings WHERE node_id=$1`, id).Scan(&task); err != nil || task != second.ID {
			t.Errorf("the model was asked about a finding of task %d (%v)", task, err)
		}
	}
}
