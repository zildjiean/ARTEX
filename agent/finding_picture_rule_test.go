package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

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
	tools, _, _ := AugmentTools(t.Context(), agentKey, []actool.CoreTool{ts.addFinding()})
	r := &pictureTestRun{t: t, d: d, taskID: task.ID, expID: task.ExplorationID}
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

// unfinished is a finding that was stored at once and asks for its picture.
func (r *pictureTestRun) unfinished(res actool.Result, want ...string) int64 {
	r.t.Helper()
	id, _ := r.stored(res)
	r.asks(res, id, want...)
	return id
}

func (r *pictureTestRun) asks(res actool.Result, id int64, want ...string) {
	r.t.Helper()
	text := res.Flatten()
	for _, w := range append(want, `"picture_check":"NO PICTURE YET`, "capture_evidence", "no_picture", fmt.Sprintf("finding_id %d", id)) {
		if !strings.Contains(text, w) {
			r.t.Errorf("the answer does not say %q: %s", w, text)
		}
	}
	f, err := r.d.GetFinding(id)
	if err != nil || f == nil {
		r.t.Fatal(f, err)
	}
	steps, err := r.d.GetFindingSteps(r.t.Context(), id)
	if err != nil || !ShowsOnPage(r.t.Context(), r.d, f, steps.Steps) {
		r.t.Errorf("the finding page does not say No picture yet for %q %v", f.Name, err)
	}
}

// repeated is a report that made no new finding.
func (r *pictureTestRun) repeated(res actool.Result, id int64) {
	r.t.Helper()
	if text := res.Flatten(); res.IsError || !strings.HasPrefix(text, fmt.Sprintf("finding matched existing finding_id %d ", id)) {
		r.t.Fatalf("not taken as finding %d: %s", id, text)
	}
}

// complete checks that the finding has one picture or a reason.
func (r *pictureTestRun) complete(id int64) {
	r.t.Helper()
	state, err := r.d.FindingPictureState(r.t.Context(), id)
	if err != nil || !hasPictureOrReason(state) {
		r.t.Fatalf("finding %d has neither: %+v %v", id, state, err)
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

// It is in the database when the tool answers, whatever it lacks.
func TestVisibleFindingNeedsAPictureOrAReason(t *testing.T) {
	r := browserRun(t)
	r.unfinished(r.call("XSS", "Reflected XSS in q", "marker", nil))
	r.unfinished(r.call("XSS", "Reflected XSS in r", "marker", step(nil)))
	r.unfinished(r.call("XSS", "Reflected XSS in s", "marker", step(map[string]any{"picture_id": "999999999"})), "999999999")
	reasons := []string{"", "n/a", "No picture available", "TODO", "...", "none needed", "xxxxxxxxxxxxxx", "<reason>"}
	for i, reason := range reasons {
		r.unfinished(r.call("XSS", fmt.Sprintf("Reflected XSS in p%d", i), "marker", step(map[string]any{"no_picture": reason})))
	}
	if n := r.findings(); n != 3+len(reasons) {
		t.Fatalf("%d findings", n)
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
	r.unfinished(r.call("XSS", "Reflected XSS in r", "marker", step(map[string]any{"picture_id": picture})), "finding "+strconv.FormatInt(id, 10))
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

	r.unfinished(r.call("attack_chain", "Session theft chain", "reflected XSS, then a cookie without HttpOnly", step(nil)))
	r.unfinished(r.call("attack_chain", "Takeover chain", fmt.Sprintf("starts with finding %d", part), step(nil)))
	// A picture of another finding counts only when the chain names that finding.
	r.unfinished(r.call("attack_chain", "XSS chain A", "starts with the script", step(map[string]any{"picture_id": picture})), "name finding "+strconv.FormatInt(part, 10))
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
	o.unfinished(o.call("attack_chain", "XSS chain C", fmt.Sprintf("starts with finding %d", part), step(map[string]any{"picture_id": picture})))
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
	}
}

// A report that is repeated as it was ends each time without an error, so that no intent is
// paused, and makes no second finding.
func TestRepeatWithoutAPictureMakesNoSecondFinding(t *testing.T) {
	for _, key := range []string{"worker", "planner"} {
		d, task := newPictureTask(t, true)
		r := startPictureRun(t, d, task, key, true)
		id := r.unfinished(r.call("XSS", "Reflected XSS in q", "marker", map[string]any{"force_register": false}))
		for _, force := range []bool{false, true, false} {
			res := r.call("XSS", "Reflected XSS in q", "marker", map[string]any{"force_register": force})
			r.repeated(res, id)
			r.asks(res, id)
		}
		if n := r.findings(); n != 1 {
			t.Fatal(key, n)
		}
	}
}

func TestRepeatCompletesTheStoredFinding(t *testing.T) {
	r := browserRun(t)
	with := func(what string, force bool) map[string]any {
		more := step(map[string]any{"no_picture": reason})
		if what == "picture" {
			more = step(map[string]any{"picture_id": r.picture()})
		}
		more["force_register"] = force
		return more
	}
	for i, tc := range []struct {
		name, summary, again, summaryAgain string
		force                              bool
	}{
		{"Reflected XSS in q1", "marker", "Reflected XSS in q1", "marker", true},
		{"Reflected XSS in q2", "marker", "Reflected XSS in q2.", "MARKER", true},
		{"Reflected XSS in q3", "marker", " reflected  xss in \"q3\"!", "now the script was seen", false},
		{"Reflected XSS in q4", "GET /search?q4=x answers it", "Reflected XSS in q4", "https://shop.example.com/search?q4=%3Cscript%3E shows it", false},
		{"XSS ในช่องค้นหา", "เห็นข้อความ", "XSS ในช่องค้นหา.", "เห็นว่าสคริปต์ทำงาน", false},
		{"Reflected XSS", "the search field", "Reflected XSS", "The search field.", false},
	} {
		for _, what := range []string{"picture", "reason"} {
			before := r.findings()
			tag := fmt.Sprintf(" case%d%s", i, what)
			if tc.name == "Reflected XSS" {
				tag = ""
				if what == "reason" {
					continue
				}
			}
			id := r.unfinished(r.call("XSS", tc.name+tag, tc.summary, nil))
			res := r.call("Cross-Site Scripting (XSS)", tc.again+tag, tc.summaryAgain, with(what, tc.force))
			r.repeated(res, id)
			r.complete(id)
			if strings.Contains(res.Flatten(), "picture_check") || r.findings() != before+1 {
				t.Fatal(r.findings()-before, res.Flatten())
			}
		}
	}
	// The picture went to the finding with its id, and the report comes again with it.
	id := r.unfinished(r.call("Open Redirect", "Open redirect in next", "to another site", nil))
	picture := r.picture()
	if _, err := r.d.Exec(`UPDATE xfinit_finding_pictures SET finding_id=$1 WHERE id=$2`, id, picture); err != nil {
		t.Fatal(err)
	}
	more := step(map[string]any{"picture_id": picture})
	r.repeated(r.call("Open Redirect", "Open redirect in next", "to another site", more), id)
}

// Another defect is never put into a stored one.
func TestAnotherDefectIsNotARepeat(t *testing.T) {
	r := browserRun(t)
	no := func() map[string]any { return map[string]any{"force_register": false} }
	r.unfinished(r.call("XSS", "Search page defect", "the q field", nil))
	n := 1
	for _, tc := range [][3]string{
		{"Open Redirect", "Search page defect", "the q field"}, // the same name, another class
		{"HTML Injection", "Search page defect", "the q field"},
		{"XSS", "Search page defect in the footer", "the q field"},
		{"XSS", "Reflected XSS", "in the field for the city"}, // the name says no place, the summary does
		{"XSS", "Reflected XSS", "in the field for the street"},
		{"XSS", "XSS in the comment", "GET /news?id=1 shows it"}, // another path, parameter, host
		{"XSS", "XSS in the comment", "GET /shop?id=1 shows it"},
		{"XSS", "XSS in the comment", "parameter title on /news?title=1"},
		{"XSS", "XSS in the comment", "https://a.example.com/faq?id=1"},
		{"XSS", "XSS in the comment", "https://b.example.com/faq?id=1"},
	} {
		r.unfinished(r.call(tc[0], tc[1], tc[2], no()))
		if n++; r.findings() != n {
			t.Fatalf("%v: %d findings, want %d", tc, r.findings(), n)
		}
	}
	// Forced, with another summary: the agent says that it is another one.
	r.unfinished(r.call("XSS", "Search page defect", "the sort field", nil))
	// Another task has findings of its own.
	_, other := newPictureTask(t, true)
	o := startPictureRun(t, r.d, other, "worker", true)
	o.unfinished(o.call("XSS", "Search page defect", "the q field", no()))
	// One that a person dismissed is not written to.
	if _, err := r.d.Exec(`UPDATE findings SET status='false_positive' WHERE task_id=$1`, o.taskID); err != nil {
		t.Fatal(err)
	}
	o.unfinished(o.call("XSS", "Search page defect", "the q field", no()))
}

func TestCompleteFindingIsNotReportedTwice(t *testing.T) {
	r := browserRun(t)
	no := func(more map[string]any) map[string]any { return with(map[string]any{"force_register": false}, more) }
	id, _ := r.stored(r.call("XSS", "Reflected XSS in \"search\"", "marker", step(map[string]any{"no_picture": reason})))
	r.complete(id)
	for _, res := range []actool.Result{
		r.call("XSS", "Reflected XSS in \"search\"", "marker", no(nil)),
		r.call("Cross-Site Scripting (XSS)", " reflected  xss in search!", "Marker.", no(nil)),
		r.call("XSS", "Reflected XSS in \"search\"", "marker", no(step(map[string]any{"no_picture": reason}))),
	} {
		r.repeated(res, id)
		if text := res.Flatten(); strings.Contains(text, "no picture yet") || strings.Contains(text, "NO PICTURE YET") {
			t.Fatal(text)
		}
	}
	if n := r.findings(); n != 1 {
		t.Fatal(n)
	}
	// Another summary, another class, or force: another finding.
	r.unfinished(r.call("XSS", "Reflected XSS in \"search\"", "another place", no(nil)))
	r.unfinished(r.call("HTML Injection", "Reflected XSS in \"search\"", "marker", no(nil)))
	r.stored(r.call("XSS", "Reflected XSS in \"search\"", "marker", step(map[string]any{"no_picture": reason})))
	if n := r.findings(); n != 4 {
		t.Fatal(n)
	}
}

// Another name with the same asset and summary is another finding when the texts name no
// place. The word behind "field" was taken for its name, also over the end of a line.
func TestAnotherNameOnOneAssetIsNotARepeat(t *testing.T) {
	r := browserRun(t)
	var asset int64
	if err := r.d.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids) VALUES('subdomain','same.example.com','example.com',ARRAY[$1]::bigint[]) RETURNING id`, r.taskID).Scan(&asset); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = r.d.Exec(`DELETE FROM assets WHERE id=$1`, asset) })
	in := map[string]any{"force_register": false, "asset_ids": []int64{asset}}
	r.unfinished(r.call("XSS", "Search page defect", "the q field", in))
	r.unfinished(r.call("XSS", "Search page defect in the footer", "the q field", in))
	r.unfinished(r.call("XSS", "Stored XSS in the name field", "the name field on /profile is stored", in))
	r.unfinished(r.call("XSS", "Stored XSS in the email field", "the email field on /profile is stored", in))
}

// TestHelperReportsAndWaits is the process that TestKilledAfterTheReport kills.
func TestHelperReportsAndWaits(t *testing.T) {
	id := os.Getenv("ARTEX_TEST_REPORT_TASK")
	if id == "" {
		t.Skip("only for TestKilledAfterTheReport")
	}
	n, _ := strconv.ParseInt(id, 10, 64)
	dsn := os.Getenv("ARTEX_TEST_REPORT_DSN")
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.GetTask(n)
	if err != nil {
		t.Fatal(err)
	}
	r := startPictureRun(t, d, task, "worker", true)
	r.call("XSS", "Reflected XSS in q", "marker", map[string]any{"force_register": false})
	fmt.Println("REPORTED")
	time.Sleep(time.Hour)
}

// kill -9 between the report and its repeat: the finding is there, and the repeat of the
// next process completes it.
func TestKilledAfterTheReport(t *testing.T) {
	for _, what := range []string{"never again", "picture", "reason", "forced"} {
		t.Run(what, func(t *testing.T) {
			d, task := newPictureTask(t, true)
			dsn, _, err := db.DSN()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperReportsAndWaits$", "-test.v")
			cmd.Env = append(os.Environ(), "ARTEX_TEST_REPORT_TASK="+strconv.FormatInt(task.ID, 10), "ARTEX_TEST_REPORT_DSN="+dsn)
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			stop := time.AfterFunc(time.Minute, func() { _ = cmd.Process.Kill() })
			defer stop.Stop()
			reported := false
			for lines := bufio.NewScanner(out); !reported && lines.Scan(); {
				reported = strings.Contains(lines.Text(), "REPORTED")
			}
			_ = cmd.Process.Kill() // SIGKILL: no cleanup runs
			if err := cmd.Wait(); !reported || err == nil || !strings.Contains(err.Error(), "killed") {
				t.Fatal("not killed after the report: ", reported, err)
			}

			r := startPictureRun(t, d, task, "worker", true)
			if n := r.findings(); n != 1 {
				t.Fatalf("%d findings after the kill", n)
			}
			var id int64
			if err := d.QueryRow(`SELECT id FROM findings WHERE task_id=$1`, task.ID).Scan(&id); err != nil {
				t.Fatal(err)
			}
			if what == "never again" {
				return
			}
			more := step(map[string]any{"no_picture": reason})
			if what != "reason" {
				more = step(map[string]any{"picture_id": r.picture()})
			}
			more["force_register"] = what == "forced"
			r.repeated(r.call("XSS", "Reflected XSS in q.", "marker", more), id)
			r.complete(id)
			if n := r.findings(); n != 1 {
				t.Fatalf("%d findings after the repeat", n)
			}
		})
	}
}
