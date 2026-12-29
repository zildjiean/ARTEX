package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"unicode/utf8"
)

func TestParseFindingStepsNeverFails(t *testing.T) {
	long := strings.Repeat("ก", 301)
	many := "[" + strings.TrimSuffix(strings.Repeat(`{"action":"a"},`, MaxFindingSteps+3), ",") + "]"
	for _, tc := range []struct {
		name, raw string
		want      int
		note      string
	}{
		{"absent", ``, 0, ""},
		{"null", `null`, 0, ""},
		{"empty list", `[]`, 0, ""},
		{"empty string", `""`, 0, ""},
		{"good", `[{"action":"open","url":"https://shop.example.com/orders/1","expected":"403","seen":"200"}]`, 1, ""},
		{"one object", `{"action":"open"}`, 1, ""},
		{"list in a string", `"[{\"action\":\"open\"}]"`, 1, ""},
		{"list of strings", `["open","read"]`, 2, ""},
		{"text", `"1. open 2. read"`, 0, "not a list"},
		{"number", `7`, 0, "not a list"},
		{"half broken", `[{"action":"open"},{"seen":"x"},null,5,[1],{"action":["x"]}]`, 2, "4 without an action dropped"},
		{"too many", many, MaxFindingSteps, "only the first 20"},
		{"too long", `[{"action":"` + long + `"}]`, 1, "step 1: action was cut to 300"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps, notes := ParseFindingSteps(json.RawMessage(tc.raw))
			if len(steps) != tc.want || !strings.Contains(strings.Join(notes, ";"), tc.note) || (tc.note == "") != (len(notes) == 0) {
				t.Fatalf("got %d steps %q, notes %q", len(steps), steps, notes)
			}
			for _, step := range steps {
				if step.Action == "" || utf8.RuneCountInString(step.Action) > 300 {
					t.Fatalf("bad action: %q", step.Action)
				}
			}
			if _, err := CheckFindingSteps(steps); err != nil {
				t.Fatalf("a parsed list must pass the strict check: %v", err)
			}
		})
	}
}

func TestParseFindingStepsText(t *testing.T) {
	steps, _ := ParseFindingSteps(json.RawMessage(`[{"action":"open\nthe\u0000 page\u202e","url":" https://shop.example.com/\u001b[31m ","detail":"GET /\r\nHost: shop.example.com\u0007","seen":200,"expected":{"status":403},"traffic_id":12}]`))
	want := FindingStep{Action: "open the page", URL: "https://shop.example.com/[31m", Detail: "GET /\nHost: shop.example.com", Seen: "200", Expected: `{"status":403}`, TrafficID: "12"}
	if len(steps) != 1 || steps[0] != want {
		t.Fatalf("got %+v", steps)
	}
	// A payload is evidence: it stays as text and is not taken for markup.
	steps, _ = ParseFindingSteps(json.RawMessage(`[{"action":"send <script>alert(1)</script>"}]`))
	if steps[0].Action != "send <script>alert(1)</script>" {
		t.Fatalf("payload changed: %q", steps[0].Action)
	}
}

func TestCheckFindingStepsIsStrict(t *testing.T) {
	for name, in := range map[string][]FindingStep{
		"no action":   {{Seen: "x"}},
		"blank":       {{Action: " \n"}},
		"long url":    {{Action: "a", URL: strings.Repeat("u", 2001)}},
		"long detail": {{Action: "a", Detail: strings.Repeat("d", 2001)}},
		"too many":    make([]FindingStep, MaxFindingSteps+1),
	} {
		if _, err := CheckFindingSteps(in); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if out, err := CheckFindingSteps([]FindingStep{}); err != nil || out == nil || len(out) != 0 {
		t.Fatalf("an empty list is a valid edit: %v %v", out, err)
	}
}

func stepsFixture(t *testing.T, d *DB, name string) (*Task, *RecordedFinding) {
	t.Helper()
	task, err := d.CreateTask(name, "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "steps", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	return task, f
}

func TestFindingStepsStoreAndOwners(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := t.Context()
	_, f := stepsFixture(t, d, "steps store")
	get := func() *FindingSteps {
		t.Helper()
		out, err := d.GetFindingSteps(ctx, f.FindingID)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := get(); got.Version != 0 || got.Steps == nil || len(got.Steps) != 0 {
		t.Fatalf("a finding without steps: %+v", got)
	}
	save := func(action string) bool {
		t.Helper()
		ok, err := d.SaveAgentFindingSteps(ctx, f.FindingID, []FindingStep{{Action: action}})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !save("first") || !save("second") {
		t.Fatal("an agent replaces the steps of an agent")
	}
	if got := get(); got.Version != 2 || got.UpdatedBy != "agent" || got.Steps[0].Action != "second" {
		t.Fatalf("got %+v", got)
	}
	if err := d.SaveOperatorFindingSteps(ctx, f.FindingID, 1, []FindingStep{{Action: "stale"}}); !errors.Is(err, ErrFindingStepsConflict) {
		t.Fatalf("an edit of an old version: %v", err)
	}
	if err := d.SaveOperatorFindingSteps(ctx, f.FindingID, 2, []FindingStep{{Action: "by hand"}}); err != nil {
		t.Fatal(err)
	}
	if save("agent again") || get().Steps[0].Action != "by hand" {
		t.Fatal("an agent overwrote the steps of a person")
	}
	if err := d.SaveOperatorFindingSteps(ctx, f.FindingID, 3, []FindingStep{}); err != nil {
		t.Fatal(err)
	}
	if len(get().Steps) != 0 || !save("new") {
		t.Fatal("an agent may fill an emptied list")
	}
	traffic, err := d.GetFindingTraffic(ctx, f.FindingID)
	if err != nil || traffic.Version != 0 {
		t.Fatalf("steps raised the evidence version: %+v %v", traffic, err)
	}
	if _, err := d.SaveAgentFindingSteps(ctx, 1<<60, []FindingStep{{Action: "x"}}); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("unknown finding: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM findings WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	if got := get(); got.Version != 0 {
		t.Fatal("steps outlived their finding")
	}
}

func TestFindingStepsArchiveRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	other, otherFinding := stepsFixture(t, d, "steps other task")
	_ = other
	for _, tc := range []struct {
		name   string
		change func(*TaskArchiveSnapshot)
		want   int
		fails  bool
	}{
		{"kept", func(*TaskArchiveSnapshot) {}, 2, false},
		{"archive from before the table", func(s *TaskArchiveSnapshot) { delete(s.Tables, findingStepsArchiveTable) }, 0, false},
		{"finding of another task", func(s *TaskArchiveSnapshot) {
			s.Tables[findingStepsArchiveTable] = json.RawMessage(fmt.Sprintf(`[{"finding_id":%d,"steps":[{"action":"x"}],"version":1}]`, otherFinding.FindingID))
		}, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			task, f := stepsFixture(t, d, "steps archive")
			if err := d.SaveOperatorFindingSteps(ctx, f.FindingID, 0, []FindingStep{{Action: "open", TrafficID: "t-1"}, {Action: "read", Seen: "ข้อมูล"}}); err != nil {
				t.Fatal(err)
			}
			if err := d.SetPaused(task.ID, true); err != nil {
				t.Fatal(err)
			}
			archive, err := d.QueueTaskArchive(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.SaveOperatorFindingSteps(ctx, f.FindingID, 1, []FindingStep{{Action: "late"}}); !errors.Is(err, ErrTaskArchiveState) {
				t.Fatalf("an edit while the task is archived: %v", err)
			}
			if _, err = d.ClaimTaskArchiveJob(ctx); err != nil {
				t.Fatal(err)
			}
			snapshot, err := d.SnapshotTaskArchive(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if snapshot.DataCounts[findingStepsArchiveTable] != 1 {
				t.Fatalf("counts: %v", snapshot.DataCounts)
			}
			if err = d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/steps-test.tar.zst", "fixture", 1, 1); err != nil {
				t.Fatal(err)
			}
			tc.change(snapshot)
			if _, err = d.QueueTaskArchiveRestore(archive.ID); err != nil {
				t.Fatal(err)
			}
			if _, err = d.ClaimTaskArchiveJob(ctx); err != nil {
				t.Fatal(err)
			}
			_, err = d.RestoreTaskArchive(archive.ID, snapshot, 0)
			if tc.fails {
				if err == nil {
					t.Fatal("want an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := d.GetFindingSteps(ctx, f.FindingID)
			if err != nil || len(got.Steps) != tc.want {
				t.Fatalf("got %+v %v", got, err)
			}
			if tc.want == 2 && (got.Version != 1 || got.UpdatedBy != "operator" || got.Steps[0].TrafficID != "t-1" || got.Steps[1].Seen != "ข้อมูล") {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

// The table comes from schema.sql: a database at the newest migration that lacks
// it gets it, nothing is recorded for it, and a later migration still runs.
func TestFindingStepsTableOnAnExistingDatabase(t *testing.T) {
	dsn := scratchDSN(t, "steps")
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	applied := readApplied(t, d)
	if _, err := d.Exec(`DROP TABLE xfinit_finding_steps`); err != nil {
		t.Fatal(err)
	}
	d.Close()
	embedded, err := loadMigrations(migrationsFS())
	if err != nil {
		t.Fatal(err)
	}
	last := embedded[len(embedded)-1].version
	if got := applied[len(applied)-1].version; got != last {
		t.Fatalf("schema_migrations ends at %d, want %d", got, last)
	}
	if d, err = Open(dsn); err != nil {
		t.Fatal(err)
	}
	_, f := stepsFixture(t, d, "steps on an existing database")
	if _, err := d.SaveAgentFindingSteps(t.Context(), f.FindingID, []FindingStep{{Action: "open"}}); err != nil {
		t.Fatal(err)
	}
	if got := readApplied(t, d); len(got) != len(applied) {
		t.Fatalf("the table left a trace in schema_migrations: %d rows, want %d", len(got), len(applied))
	}
	later := fstest.MapFS{fmt.Sprintf("%04d_later.sql", last+1): {Data: []byte(`CREATE TABLE later (id INT);`)}}
	for _, m := range embedded {
		later[m.name] = &fstest.MapFile{Data: []byte(m.sql)}
	}
	d2, err := openWithMigrations(dsn, later)
	if err != nil {
		t.Fatalf("a later migration was refused: %v", err)
	}
	defer d2.Close()
	defer d.Close()
	got, err := d2.GetFindingSteps(t.Context(), f.FindingID)
	if err != nil || len(got.Steps) != 1 {
		t.Fatalf("steps after a later migration: %+v %v", got, err)
	}
}
