package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestFindingStepsAPI(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	path := fmt.Sprintf("/api/exploration/findings/%d/steps", f.FindingID)
	call := func(method, body string, code int) findingStepsDTO {
		t.Helper()
		w := req(method, path, body)
		if w.Code != code {
			t.Fatalf("%s %s: %d %s", method, body, w.Code, w.Body)
		}
		var out findingStepsDTO
		if code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	if got := call("GET", "", 200); got.Version != 0 || got.Steps == nil || len(got.Steps) != 0 {
		t.Fatalf("a finding without steps: %+v", got)
	}
	for _, bad := range []string{``, `{}`, `{"version":0}`, `{"steps":[]}`, `{"version":0,"steps":"x"}`, `{"version":0,"steps":[{"url":"https://shop.example.com/"}]}`,
		`{"version":0,"steps":[{"action":"` + strings.Repeat("a", 301) + `"}]}`} {
		call("PUT", bad, 400)
	}
	seedServerEvidenceFlow(t, s, findingTaskID(t, s, f.FindingID), "steps-1", []byte("order"))
	if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), `{"traffic_refs":[{"traffic_id":"steps-1","role":"proof"}]}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	before, err := s.m.pg.GetFindingTraffic(t.Context(), f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	got := call("PUT", `{"version":0,"steps":[{"action":"open","traffic_id":"steps-1"},{"action":"read","traffic_id":"made-up"}]}`, 200)
	if got.Version != 1 || got.UpdatedBy != "operator" || len(got.Steps) != 2 {
		t.Fatalf("got %+v", got)
	}
	if e := got.Steps[0].Evidence; e == nil || e.ID != before.Bindings[0].ID || e.Role != "proof" {
		t.Fatalf("linked traffic not resolved: %+v", e)
	}
	if got.Steps[1].Evidence != nil || got.Steps[1].TrafficID != "made-up" {
		t.Fatalf("an unknown traffic id must stay unlinked: %+v", got.Steps[1])
	}
	call("PUT", `{"version":0,"steps":[]}`, 409)
	after, err := s.m.pg.GetFindingTraffic(t.Context(), f.FindingID)
	if err != nil || after.Version != before.Version {
		t.Fatalf("steps raised the evidence version from %d to %d (%v)", before.Version, after.Version, err)
	}
	if w := req("GET", "/api/exploration/findings/999999999/steps", ""); w.Code != 404 {
		t.Fatal(w.Code)
	}
}

func TestUpdateFindingReportSteps(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	taskID := *mustFinding(t, s, f.FindingID).TaskID
	ctx := agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: taskID})
	update := func(extra map[string]any) string {
		t.Helper()
		in := map[string]any{"finding_id": f.NodeID, "report": "# Report"}
		for k, v := range extra {
			in[k] = v
		}
		return workflowCall(t, ctx, s.toolUpdateFindingReport(), in, false)
	}
	if msg := update(nil); strings.Contains(msg, "steps:") {
		t.Fatal(msg)
	}
	if msg := update(map[string]any{"steps": []any{map[string]any{"action": "open"}}}); !strings.Contains(msg, "steps: 1 saved") {
		t.Fatal(msg)
	}
	if msg := update(map[string]any{"steps": "broken", "report": "# Second"}); !strings.Contains(msg, "steps: none saved") || !strings.Contains(msg, "report updated") {
		t.Fatal(msg)
	}
	if got := mustFinding(t, s, f.FindingID); got.Report != "# Second" {
		t.Fatalf("broken steps lost the report: %q", got.Report)
	}
	steps, err := pg.GetFindingSteps(t.Context(), f.FindingID)
	if err != nil || len(steps.Steps) != 1 || steps.Steps[0].Action != "open" {
		t.Fatalf("broken steps replaced good ones: %+v %v", steps, err)
	}
	if err := pg.SaveOperatorFindingSteps(t.Context(), f.FindingID, steps.Version, []db.FindingStep{{Action: "by hand"}}); err != nil {
		t.Fatal(err)
	}
	if msg := update(map[string]any{"steps": []any{map[string]any{"action": "agent"}}}); !strings.Contains(msg, "a person edited") {
		t.Fatal(msg)
	}
	// The report writer reads the saved steps with the evidence list.
	list := workflowCall(t, ctx, s.toolGetFindingTraffic(), map[string]any{"finding_id": strconv.FormatInt(f.FindingID, 10)}, false)
	if !strings.Contains(list, `"steps":[{"action":"by hand"}]`) || !strings.Contains(list, `"version":0`) {
		t.Fatal(list)
	}
}

func mustFinding(t *testing.T, s *Server, id int64) *db.DBFinding {
	t.Helper()
	f, err := s.m.pg.GetFinding(id)
	if err != nil || f == nil {
		t.Fatal(f, err)
	}
	return f
}

func TestFindingStepsSchemaUpgradeKeepsUserEdits(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	custom := json.RawMessage(`{"type":"object","properties":{"evidence":{"type":"string","description":"user text"}},"required":["evidence"]}`)
	for _, key := range []string{"report_finding", "update_finding_report"} {
		old, err := pg.GetTool(key)
		if err != nil || old == nil {
			t.Fatal("missing tool", key, err)
		}
		t.Cleanup(func() {
			bindings, _ := json.Marshal(old.Agents)
			_ = pg.UpdateTool(old.Key, old.Description, old.Schema, bindings, old.Enabled)
		})
		if err := pg.UpdateTool(key, "user description", custom, json.RawMessage(`["worker"]`), false); err != nil {
			t.Fatal(err)
		}
	}
	s.seedFindingStepsSchema()
	s.seedFindingStepsSchema()
	for _, key := range []string{"report_finding", "update_finding_report"} {
		tool, err := pg.GetTool(key)
		if err != nil {
			t.Fatal(err)
		}
		schema := string(tool.Schema)
		if !strings.Contains(schema, `"steps"`) || !strings.Contains(schema, "user text") || tool.Description != "user description" || tool.Enabled {
			t.Fatalf("%s: %+v %s", key, tool, schema)
		}
	}
}
