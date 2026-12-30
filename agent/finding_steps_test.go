package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func stepsTestTool(t *testing.T) (*db.DB, actool.CoreTool) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("finding steps", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetTrafficProofChecker(func(_ context.Context, id string) (bool, error) { return id != "gone", nil })
	return d, ts.addFinding()
}

// The call goes through Norma's own schema check first, as in a real run: it
// must let broken steps pass, or the model's call is refused and the finding is
// not stored.
func TestReportFindingKeepsTheFindingWithBrokenSteps(t *testing.T) {
	d, tool := stepsTestTool(t)
	for _, tc := range []struct {
		name, steps, status string
		saved               int
	}{
		{"no steps", "", "none", 0},
		{"good", `,"steps":[{"action":"open the order","url":"https://shop.example.com/orders/2","expected":"403","seen":"200"}]`, "1 saved", 1},
		{"text", `,"steps":"open the page, then read"`, "none saved (steps is not a list", 0},
		{"number", `,"steps":5`, "none saved", 0},
		{"object", `,"steps":{"1":"open"}`, "none saved", 0},
		{"mixed", `,"steps":[{"action":"open"},7,{"url":"x"}]`, "1 saved (2 without an action dropped", 1},
		{"wrong types", `,"steps":[{"action":"open","seen":{"status":200},"traffic_id":9}]`, "1 saved", 1},
		{"request gone", `,"steps":[{"action":"open","traffic_id":"9"},{"action":"read","traffic_id":"gone"}]`, "2 saved (step 2: no such recorded request", 2},
		{"control characters", `,"steps":[{"action":"open\u0000\u0007 it"}]`, "1 saved", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := json.RawMessage(`{"vulnclass":"IDOR","name":"Order of another user","severity":"high","summary":"steps ` + tc.name + `","evidence":"output"` + tc.steps + `}`)
			// The stored schema is JSON, so check that form of it as well.
			var stored map[string]any
			encoded, _ := json.Marshal(tool.InputSchema())
			if err := json.Unmarshal(encoded, &stored); err != nil {
				t.Fatal(err)
			}
			for _, schema := range []map[string]any{tool.InputSchema(), stored} {
				if err := actool.ValidateInput(schema, raw); err != nil {
					t.Fatalf("the schema check refuses the finding: %v", err)
				}
			}
			res, err := tool.Call(t.Context(), raw, nil)
			if err != nil || !strings.HasPrefix(res.Flatten(), "finding recorded: ") {
				t.Fatalf("the finding was lost: %v %s", err, res.Flatten())
			}
			var out struct {
				FindingID   int64  `json:"finding_id,string"`
				StepsStatus string `json:"steps_status"`
			}
			if err := json.Unmarshal([]byte(strings.SplitN(res.Flatten(), "\n", 2)[1]), &out); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(out.StepsStatus, tc.status) {
				t.Fatalf("steps_status %q, want %q", out.StepsStatus, tc.status)
			}
			got, err := d.GetFindingSteps(t.Context(), out.FindingID)
			if err != nil || len(got.Steps) != tc.saved {
				t.Fatalf("stored %+v %v", got, err)
			}
		})
	}
}

func TestStepsTrafficIDFollowsTheBindingSwitch(t *testing.T) {
	old := FindingTrafficBindingEnabled()
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(old) })
	for _, on := range []bool{true, false} {
		SetFindingTrafficBindingEnabled(func() bool { return on })
		tools, _ := findingWorkflowTools("worker", []actool.CoreTool{NewToolSet(nil, "").addFinding()})
		raw, _ := json.Marshal(tools[0].InputSchema()["properties"].(map[string]any)["steps"])
		if !strings.Contains(string(raw), `"action"`) || strings.Contains(string(raw), `"traffic_id"`) != on {
			t.Errorf("binding %v: %s", on, raw)
		}
	}
}
