package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/oob"
	actool "github.com/Autumn-27/norma/tool"
)

func dialogLine(kind, message string) string {
	return "### Modal state\n- [\"" + kind + "\" dialog with message \"" + message + "\"]: can be handled by browser_handle_dialog"
}

func TestMarkerThatSomebodySentShowsNothing(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		address, source string
		want            int
	}{
		"a script made it":          {"https://app.example.com/?q=<script>document.title='artex-'+(1234*5678)</script>", "<script>document.title='artex-'+(1234*5678)</script>", 1},
		"in the address":            {"https://app.example.com/?q=artex-7006652", "", 0},
		"encoded in the address":    {"https://app.example.com/?q=artex%2D%37006652", "", 0},
		"encoded twice":             {"https://app.example.com/?q=%2537006652", "", 0},
		"in the source":             {"https://app.example.com/", "<p>artex-7006652</p>", 0},
		"as entities in the source": {"https://app.example.com/", "<p>artex-&#55;006652</p>", 0},
		"over two elements":         {"https://app.example.com/", "<p>artex-700<b>6652</b></p>", 0},
	} {
		if got := unsentNumbers([]string{"7006652"}, tc.address, tc.source); len(got) != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestDialogOfAddress(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		message, address string
		want             bool
	}{
		{"1", "https://app.example.com/?q=%3Cscript%3Ealert(1)%3C/script%3E", true},
		{"xss", "https://app.example.com/?q=%22-confirm('xss')-%22", true},
		{"xss", "https://app.example.com/?q=prompt`xss`", true},
		{"app.example.com", "https://app.example.com/?q=alert(document.domain)", true},
		{"https://app.example.com", "https://app.example.com/?q=alert(origin)", true},
		// The application has dialogs of its own.
		{"Nothing found", "https://app.example.com/?q=%3Cscript%3Ealert(1)%3C/script%3E", false},
		{"1", "https://app.example.com/?q=1", false},
		{"", "https://app.example.com/?q=alert()", false},
	} {
		if got := dialogOfAddress(tc.message, tc.address); got != tc.want {
			t.Errorf("%q on %s: %v", tc.message, tc.address, got)
		}
	}
}

func TestScriptRanOnPage(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	task := findingTaskID(t, s, f.FindingID)
	start := time.Now()
	page := func(markers ...string) *capturedPage {
		return &capturedPage{URL: "https://app.example.com/?q=alert(1)", Started: start, Markers: markers}
	}
	check := func(what string, want bool, p *capturedPage) {
		t.Helper()
		if got := s.scriptRan(t.Context(), task, p); got != want {
			t.Errorf("%s: %v", what, got)
		}
	}
	note := func(tool, in, out string) { browserScripts.note(task, tool, json.RawMessage(in), out) }

	check("a page without anything", false, page())
	check("a marker that only a script can have made", true, page("7006652"))
	seedServerEvidenceFlow(t, s, task, "marker-1", []byte(`{"name":"artex-7006653"}`))
	check("a marker that an answer had", false, page("7006653"))
	note("mcp__browser__browser_type", `{"text":"artex-7006654"}`, "")
	check("a marker that the agent typed", false, page("7006654"))

	note("browser_navigate", `{"url":"https://app.example.com/"}`, dialogLine("alert", "Welcome"))
	check("a dialog of the application", false, page())
	note("browser_navigate", `{"url":"https://app.example.com/?q=alert(1)"}`, dialogLine("alert", "1"))
	check("the dialog of the address", true, page())
	later := page()
	later.Started = time.Now().Add(time.Hour)
	check("a dialog of an earlier page", false, later)
	later.Markers = []string{"7006652"}

	note("browser_evaluate", `{"function":"() => alert(1)"}`, dialogLine("alert", "artex-7006655"))
	check("after a tool that runs script", false, page("7006652"))
	check("after the page was loaded again", true, later)
	note("browser_navigate", `{"url":"javascript:alert(1)"}`, "")
	check("a javascript address", false, page("7006652"))
	note("browser_add_init_script", `{}`, "")
	check("script on every page", false, later)
	if s.scriptRan(t.Context(), task+1, page("7006652")) != true {
		t.Error("another task has the tools of this one")
	}
}

// The log must not grow with the number of tasks.
func TestScriptLogIsBounded(t *testing.T) {
	t.Parallel()
	l := scriptLog{tasks: map[int64]*scriptTask{}}
	for id := range int64(maxScriptTasks + 50) {
		l.note(id, "browser_click", nil, dialogLine("alert", "1"))
	}
	for range maxScriptDialogs + 50 {
		l.note(1<<40, "browser_click", nil, dialogLine("alert", "1"))
	}
	if len(l.tasks) != maxScriptTasks || len(l.tasks[1<<40].dialogs) != maxScriptDialogs {
		t.Fatal(len(l.tasks), len(l.tasks[1<<40].dialogs))
	}
}

func TestBrowserToolsAreNoted(t *testing.T) {
	tool := actool.Build(actool.Spec{Name: "browser_navigate", Schema: map[string]any{"type": "object"}, Run: func(_ context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
		return actool.Text(dialogLine("prompt", "artex-9110111")), nil
	}})
	const task = int64(1<<41 + 7)
	if _, err := (&sharedBrowserTool{CoreTool: tool, task: task}).Call(t.Context(), json.RawMessage(`{"url":"https://app.example.com/"}`), nil); err != nil {
		t.Fatal(err)
	}
	if dialogs, _, _ := browserScripts.since(task, time.Time{}); !slices.Equal(dialogs, []string{"artex-9110111"}) {
		t.Fatal(dialogs)
	}
}

func TestBrowserCalledBack(t *testing.T) {
	t.Parallel()
	store, err := oob.NewStore("https://callback.test/base")
	if err != nil {
		t.Fatal(err)
	}
	rec := scopedFindingRecorder{oob: store}
	for id, agentName := range map[string]string{"x-browser": "Mozilla/5.0 (X11; Linux x86_64)", "x-server": "Go-http-client/1.1", "x-none": ""} {
		p, err := store.Allocate("42", 1, "xss")
		if err != nil {
			t.Fatal(err)
		}
		store.IndexOutgoing("42", id, "POST", "https://app.test/comment?u="+p.Token, "app.test", "/comment", http.Header{}, nil)
		store.RecordCallback(p.Token, "GET", "/oob/"+p.Token, "10.0.0.9:1", agentName)
		x := callbackExchange(id, "https://app.test/comment", "")
		if got, err := rec.BrowserCalledBack(t.Context(), 42, x); err != nil || got != (id == "x-browser") {
			t.Errorf("%s: %v %v", id, got, err)
		}
		if n, err := rec.FindingCallbacks(t.Context(), 42, x); err != nil || n != 1 {
			t.Errorf("%s: %d callbacks %v", id, n, err)
		}
	}
}

func TestBrowserCalledBackOnDNSLog(t *testing.T) {
	d := openToolsPG(t)
	task, err := d.CreateTask("browser callbacks", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s, _, _ := trafficEvidenceServer(t)
	rec := scopedFindingRecorder{Store: s.evidenceStore()}
	for domain, request := range map[string]string{"blind.log.test": "GET /x HTTP/1.1\r\nHost: blind.log.test\r\nUser-Agent: Mozilla/5.0 (X11)\r\n", "server.log.test": "GET / HTTP/1.1\r\nUser-Agent: curl/8\r\n"} {
		payload, _ := json.Marshal(map[string]any{"domain": domain, "interactions": []map[string]string{{"protocol": "dns"}, {"protocol": "http", "raw_request": request}}})
		if _, err := d.Exec(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin) VALUES($1,'fact',$2,0,'confirmed','dnslog')`, task.ExplorationID, payload); err != nil {
			t.Fatal(err)
		}
		x := callbackExchange("x", "https://app.test/comment?u=http://"+domain, "")
		if got, err := rec.BrowserCalledBack(t.Context(), task.ID, x); err != nil || got != (domain == "blind.log.test") {
			t.Errorf("%s: %v %v", domain, got, err)
		}
		if n, err := rec.FindingCallbacks(t.Context(), task.ID, x); err != nil || n != 2 {
			t.Errorf("%s: %d %v", domain, n, err)
		}
	}
}

// The finding page says why the severity is lower than reported, until a person sets it.
func TestFindingPageSaysWhyTheSeverityIsLower(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	task := findingTaskID(t, s, f.FindingID)
	live, _ := s.m.Task(strconv.FormatInt(task, 10))
	xss, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: task, ExplorationID: live.ExpID, Worker: "test", VulnClass: "XSS", Name: "Reflected XSS", Summary: "s", Severity: "medium",
		Counterevidence: "tried more\n" + agent.SeverityRemark + "reported as high, stored as medium: no browser showed that the script of this XSS ran."}, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/exploration/findings/%d", xss.FindingID)
	get := func() (out findingStepsDTO) {
		t.Helper()
		w := req("GET", base+"/steps", "")
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatal(w.Code, w.Body, err)
		}
		return out
	}
	if got := get(); got.SeverityLimit == nil || *got.SeverityLimit != (severityLimitDTO{"high", false, true}) || got.NoPictureReason != noPictureBrowserOff {
		t.Fatalf("%+v %s", got.SeverityLimit, got.NoPictureReason)
	}
	live.useBrowser.Store(true)
	if got := get(); got.SeverityLimit == nil || got.SeverityLimit.BrowserOff || got.NoPictureReason != noPictureMissing {
		t.Fatalf("%+v %s", got.SeverityLimit, got.NoPictureReason)
	}
	if _, err := s.m.pg.SaveAgentFindingSteps(t.Context(), xss.FindingID, []db.FindingStep{{Action: "open", NoPicture: "the page answers on a phone only"}}); err != nil {
		t.Fatal(err)
	}
	if got := get(); got.NoPictureReason != noPictureGiven {
		t.Fatal(got.NoPictureReason)
	}
	// Later a picture shows it; the person raises the severity and is not overruled.
	if _, err := s.evidenceStore().SavePicture(t.Context(), db.FindingPicture{FindingID: &xss.FindingID, TaskID: &task, Source: db.PictureByServer, Warnings: []string{db.PictureScriptRan}}, smallPNG(t, 9)); err != nil {
		t.Fatal(err)
	}
	if got := get(); got.SeverityLimit == nil || !got.SeverityLimit.ScriptRan {
		t.Fatalf("%+v", got.SeverityLimit)
	}
	if w := req("PATCH", base, `{"severity":"high"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if got := mustFinding(t, s, xss.FindingID); got.Severity != "high" {
		t.Fatal(got.Severity)
	}
	if got := get(); got.SeverityLimit != nil {
		t.Fatalf("%+v", got.SeverityLimit)
	}
	// A finding without the remark, as every old one.
	w := req("GET", fmt.Sprintf("/api/exploration/findings/%d/steps", f.FindingID), "")
	if strings.Contains(w.Body.String(), "severity_limit") {
		t.Fatal(w.Body)
	}
}

// A report without a picture is refused twice at most, and never lost.
func TestUpdateReportAsksForThePicture(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	task := findingTaskID(t, s, f.FindingID)
	live, _ := s.m.Task(strconv.FormatInt(task, 10))
	if _, err := s.m.pg.Exec(`UPDATE tasks SET use_browser=true WHERE id=$1`, task); err != nil {
		t.Fatal(err)
	}
	live.useBrowser.Store(true)
	ctx := agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: task})
	record := func(class, name string) *db.RecordedFinding {
		t.Helper()
		out, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: task, ExplorationID: live.ExpID, Worker: "test", VulnClass: class, Name: name, Summary: "s", Severity: "medium"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	capture := actool.Build(actool.Spec{Name: captureEvidenceTool, Schema: map[string]any{"type": "object"}, Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Text("{}"), nil
	}})
	run := func() (update func(node int64, steps string) actool.Result, end func()) {
		tools, _, cleanup := agent.AugmentTools(ctx, "reporter", []actool.CoreTool{s.toolUpdateFindingReport(), capture})
		i := slices.IndexFunc(tools, func(tool actool.CoreTool) bool { return tool.Name() == "update_finding_report" })
		if i < 0 {
			t.Fatal("no update_finding_report")
		}
		return func(node int64, steps string) actool.Result {
			t.Helper()
			res, err := tools[i].Call(ctx, json.RawMessage(fmt.Sprintf(`{"finding_id":%d,"report":"# Report %s"%s}`, node, "new", steps)), &actool.ToolContext{})
			if err != nil {
				t.Fatal(err)
			}
			return res
		}, cleanup
	}
	report := func(x *db.RecordedFinding) string { return mustFinding(t, s, x.FindingID).Report }

	xss := record("XSS", "Reflected XSS")
	update, end := run()
	for n := range 2 {
		if res := update(xss.NodeID, ""); !res.IsError || !strings.Contains(res.Flatten(), fmt.Sprintf("(%d of 2)", n+1)) || report(xss) != "" {
			t.Fatal(res.Flatten())
		}
	}
	if res := update(xss.NodeID, ""); res.IsError || !strings.Contains(res.Flatten(), "picture: ") || report(xss) == "" {
		t.Fatal(res.Flatten())
	}
	end()

	// Refused once and never again: the end of the run stores it.
	redirect := record("Open Redirect", "Open redirect in next")
	update, end = run()
	if res := update(redirect.NodeID, `,"steps":[{"action":"open","no_picture":"n/a"}]`); !res.IsError {
		t.Fatal(res.Flatten())
	}
	end()
	if report(redirect) == "" {
		t.Fatal("the report is lost")
	}

	// A reason counts, also in a later update that has steps without one.
	frames := record("Clickjacking", "Clickjacking on the payment page")
	update, end = run()
	defer end()
	if res := update(frames.NodeID, `,"steps":[{"action":"open","no_picture":"the page needs a phone to sign in"}]`); res.IsError {
		t.Fatal(res.Flatten())
	}
	if res := update(frames.NodeID, `,"steps":[{"action":"open the page again"}]`); res.IsError {
		t.Fatal(res.Flatten())
	}
	if got, err := s.m.pg.GetFindingSteps(t.Context(), frames.FindingID); err != nil || len(got.Steps) != 1 || got.Steps[0].NoPicture == "" {
		t.Fatalf("%+v %v", got, err)
	}
	if res := update(record("Security Headers", "Missing HSTS").NodeID, ""); res.IsError {
		t.Fatal(res.Flatten())
	}
}
