package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// pictureRun is one run of an agent with or without the browser, as AugmentTools gives it.
type pictureTestRun struct {
	t      *testing.T
	d      *db.DB
	taskID int64
	expID  int64
	report actool.CoreTool
	end    func()
}

func newPictureTask(t *testing.T, browser bool) (*db.DB, *db.Task) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("finding pictures", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTask(task.ID, db.TaskPatch{UseBrowser: &browser}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM xfinit_finding_pictures WHERE task_id=$1`, task.ID)
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	return d, task
}

func startPictureRun(t *testing.T, d *db.DB, task *db.Task, agentKey string, capture bool) *pictureTestRun {
	t.Helper()
	old := ToolAugment()
	t.Cleanup(func() { SetToolAugment(old) })
	SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		if !capture {
			return nil, DeferredInfo{}, nil
		}
		return []actool.CoreTool{actool.Build(actool.Spec{Name: "capture_evidence", Schema: map[string]any{"type": "object"}})}, DeferredInfo{}, nil
	})
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	tools, _, cleanup := AugmentTools(t.Context(), agentKey, []actool.CoreTool{ts.addFinding()})
	r := &pictureTestRun{t: t, d: d, taskID: task.ID, expID: task.ExplorationID, end: cleanup}
	for _, tool := range tools {
		if tool.Name() == "report_finding" {
			r.report = tool
		}
	}
	return r
}

func browserRun(t *testing.T) *pictureTestRun {
	d, task := newPictureTask(t, true)
	return startPictureRun(t, d, task, "worker", true)
}

func (r *pictureTestRun) call(class, name, summary string, more map[string]any) actool.Result {
	r.t.Helper()
	in := map[string]any{"vulnclass": class, "name": name, "severity": "high", "summary": summary, "evidence": "output", "force_register": true}
	for k, v := range more {
		in[k] = v
	}
	raw, _ := json.Marshal(in)
	res, err := r.report.Call(r.t.Context(), raw, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	return res
}

func (r *pictureTestRun) findings() (n int) {
	r.t.Helper()
	if err := r.d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, r.taskID).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

func (r *pictureTestRun) stored(res actool.Result) (id int64, steps []db.FindingStep) {
	r.t.Helper()
	text := res.Flatten()
	if res.IsError || !strings.HasPrefix(text, "finding recorded: ") {
		r.t.Fatalf("not stored: %s", text)
	}
	var out struct {
		FindingID int64 `json:"finding_id,string"`
	}
	if err := json.Unmarshal([]byte(strings.SplitN(text, "\n", 2)[1]), &out); err != nil {
		r.t.Fatal(err)
	}
	got, err := r.d.GetFindingSteps(r.t.Context(), out.FindingID)
	if err != nil {
		r.t.Fatal(err)
	}
	return out.FindingID, got.Steps
}

func (r *pictureTestRun) refused(res actool.Result, want ...string) {
	r.t.Helper()
	text := res.Flatten()
	if !res.IsError {
		r.t.Fatalf("stored without a picture or a reason: %s", text)
	}
	for _, w := range append(want, "capture_evidence", "picture_id", "no_picture") {
		if !strings.Contains(text, w) {
			r.t.Errorf("the refusal does not say %q: %s", w, text)
		}
	}
}

// picture is one that capture_evidence took and that no finding has yet.
func (r *pictureTestRun) picture() string {
	r.t.Helper()
	var id int64
	if err := r.d.QueryRow(`INSERT INTO xfinit_finding_pictures(task_id,source,sha256,mime,size,width,height) VALUES($1,'server',repeat('a',64),'image/png',1,1,1) RETURNING id`, r.taskID).Scan(&id); err != nil {
		r.t.Fatal(err)
	}
	return strconv.FormatInt(id, 10)
}

func step(more map[string]any) map[string]any {
	s := map[string]any{"action": "open the page", "url": "https://shop.example.com/search"}
	for k, v := range more {
		s[k] = v
	}
	return map[string]any{"steps": []any{s}}
}

func TestVisibleFindingNeedsAPictureOrAReason(t *testing.T) {
	r := browserRun(t)
	r.refused(r.call("XSS", "Reflected XSS in q", "marker", nil))
	r.refused(r.call("XSS", "Reflected XSS in r", "marker", step(nil)))
	r.refused(r.call("XSS", "Reflected XSS in s", "marker", step(map[string]any{"picture_id": "999999999"})), "999999999")
	for i, reason := range []string{"", "n/a", "No picture available", "TODO", "...", "none needed", "xxxxxxxxxxxxxx", "<reason>"} {
		r.refused(r.call("XSS", fmt.Sprintf("Reflected XSS in p%d", i), "marker", step(map[string]any{"no_picture": reason})))
	}
	if n := r.findings(); n != 0 {
		t.Fatalf("%d findings were stored", n)
	}
}

func TestVisibleFindingIsStoredWithItsPicture(t *testing.T) {
	r := browserRun(t)
	picture := r.picture()
	id, steps := r.stored(r.call("XSS", "Reflected XSS in q", "marker", step(map[string]any{"picture_id": "#" + picture})))
	if len(steps) != 1 || steps[0].PictureID != picture {
		t.Fatalf("%+v", steps)
	}
	if list, err := r.d.ListFindingPictures(t.Context(), id); err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	// It is the picture of that finding, not of another one.
	r.refused(r.call("XSS", "Reflected XSS in r", "marker", step(map[string]any{"picture_id": picture})), "finding "+strconv.FormatInt(id, 10))
}

func TestVisibleFindingIsStoredWithAReason(t *testing.T) {
	r := browserRun(t)
	for i, reason := range []string{"The answer is JSON for a mobile app, no page shows it", "browser crashed", "เบราว์เซอร์เปิดหน้านี้ไม่ได้", "浏览器被其他任务占用"} {
		_, steps := r.stored(r.call("XSS", fmt.Sprintf("Stored XSS %d", i), "marker", step(map[string]any{"no_picture": reason})))
		if len(steps) != 1 || steps[0].NoPicture != reason {
			t.Fatalf("%+v", steps)
		}
	}
}

func TestChainNeedsThePictureOfItsVisiblePart(t *testing.T) {
	r := browserRun(t)
	part, _ := r.stored(r.call("XSS", "Reflected XSS in q", "marker", step(map[string]any{"picture_id": r.picture()})))
	list, err := r.d.ListFindingPictures(t.Context(), part)
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	picture := strconv.FormatInt(list[0].ID, 10)

	r.refused(r.call("attack_chain", "Session theft chain", "reflected XSS, then a cookie without HttpOnly", step(nil)))
	r.refused(r.call("attack_chain", "Takeover chain", fmt.Sprintf("starts with finding %d", part), step(nil)))
	// A picture of another finding counts only when the chain names that finding.
	r.refused(r.call("attack_chain", "XSS chain A", "starts with the script", step(map[string]any{"picture_id": picture})), "name finding "+strconv.FormatInt(part, 10))
	_, steps := r.stored(r.call("attack_chain", "XSS chain B", fmt.Sprintf("starts with finding %d", part), step(map[string]any{"picture_id": picture})))
	if want := fmt.Sprintf("Shown in picture %s of finding %d.", picture, part); len(steps) != 1 || steps[0].PictureID != "" || steps[0].NoPicture != want {
		t.Fatalf("%+v, want %q", steps, want)
	}
	if list, err := r.d.ListFindingPictures(t.Context(), part); err != nil || len(list) != 1 {
		t.Fatalf("the chain took the picture away: %v %v", list, err)
	}
	r.stored(r.call("attack_chain", "Chain of an old component and CORS", "both only in headers", nil))

	// A finding of another task is no link.
	_, other := newPictureTask(t, true)
	o := startPictureRun(t, r.d, other, "worker", true)
	o.refused(o.call("attack_chain", "XSS chain C", fmt.Sprintf("starts with finding %d", part), step(map[string]any{"picture_id": picture})))
}

func TestFindingThatNoPageShowsNeedsNothing(t *testing.T) {
	r := browserRun(t)
	for _, f := range [][2]string{
		{"CORS", "CORS lets any site read the data of another user"},
		{"Outdated Component", "jQuery 1.12.4 is end of life (XSS in CVE-2020-11022)"},
		{"security_headers", "Missing X-XSS-Protection and CSP"},
		{"TLS", "Weak cipher suites"},
		{"DNS", "No DMARC record"},
		{"SQL Injection", "SQL injection in id"},
	} {
		r.stored(r.call(f[0], f[1], "see evidence", nil))
	}
}

func TestPictureRuleIsOffWithoutTheBrowser(t *testing.T) {
	for _, tc := range []struct{ option, capture bool }{{false, true}, {true, false}, {false, false}} {
		d, task := newPictureTask(t, tc.option)
		r := startPictureRun(t, d, task, "worker", tc.capture)
		if _, steps := r.stored(r.call("XSS", "Reflected XSS in q", "marker", nil)); len(steps) != 0 {
			t.Fatalf("%+v", steps)
		}
		r.end()
		if r.findings() != 1 {
			t.Fatal("stored twice")
		}
	}
}

// The third call is stored, and no two refusals are the same text: three equal errors
// would pause the intent (failLoopDetector).
func TestPictureRuleNeverLoops(t *testing.T) {
	r := browserRun(t)
	loop := newFailLoopDetector()
	for i := range 2 {
		res := r.call("XSS", "Reflected XSS in q", "marker", nil)
		r.refused(res)
		id := strconv.Itoa(i)
		loop.onToolUse(id, "report_finding", `{}`)
		if loop.onToolResult(id, res.Flatten(), true) != nil {
			t.Fatal("the refusal counts as a failure loop")
		}
	}
	if len(loop.fails) != 2 {
		t.Fatal("two refusals have the same text")
	}
	res := r.call("XSS", "Reflected XSS in q", "marker", nil)
	r.stored(res)
	if !strings.Contains(res.Flatten(), "picture_check") {
		t.Fatal("the agent does not read that the picture is missing: ", res.Flatten())
	}
	r.end()
	if n := r.findings(); n != 1 {
		t.Fatal("stored again at the end: ", n)
	}

	// An agent that changes the name each time comes to an end too.
	r = browserRun(t)
	for i := range 100 {
		if !r.call("XSS", fmt.Sprintf("Reflected XSS, try %d", i), "marker", nil).IsError {
			return
		}
	}
	t.Fatal("refused 100 times")
}

func TestRefusedFindingIsStoredWhenTheRunEnds(t *testing.T) {
	r := browserRun(t)
	r.refused(r.call("XSS", "Reflected XSS in q", "marker", nil))
	r.refused(r.call("XSS", "Reflected XSS in r", "marker", nil))
	r.stored(r.call("XSS", "Reflected XSS in r", "marker", step(map[string]any{"no_picture": "the browser was with another run"})))
	r.end()
	r.end()
	var names string
	if err := r.d.QueryRow(`SELECT string_agg(name, ',' ORDER BY name) FROM findings WHERE task_id=$1`, r.taskID).Scan(&names); err != nil {
		t.Fatal(err)
	}
	if names != "Reflected XSS in q,Reflected XSS in r" {
		t.Fatal(names)
	}
}

func TestPictureRuleHoldsForThePlanner(t *testing.T) {
	d, task := newPictureTask(t, true)
	r := startPictureRun(t, d, task, "planner", true)
	r.refused(r.call("XSS", "Reflected XSS in q", "marker", map[string]any{"force_register": false}))
	r.refused(r.call("XSS", "Reflected XSS in q", "marker", map[string]any{"force_register": true}))
}

// A finding stored at the end of a run is repeated by the next one, now with its picture.
func TestRepeatedFindingGetsItsPicture(t *testing.T) {
	r := browserRun(t)
	more := map[string]any{"force_register": false, "summary": "https://shop.example.com/search?q=x reflects q"}
	r.refused(r.call("XSS", "Reflected XSS in q", "", more))
	r.end()
	next := step(map[string]any{"picture_id": r.picture()})
	for k, v := range more {
		next[k] = v
	}
	res := r.call("XSS", "Reflected XSS in q", "", next)
	if res.IsError || r.findings() != 1 {
		t.Fatal(r.findings(), res.Flatten())
	}
	var n int
	if err := r.d.QueryRow(`SELECT count(*) FROM xfinit_finding_pictures p JOIN findings f ON f.id=p.finding_id WHERE f.task_id=$1`, r.taskID).Scan(&n); err != nil || n != 1 {
		t.Fatal("the picture of the repeat is lost", n, err)
	}
}
