package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func tasksBrowser(tasks map[int64]*sharedBrowserTask, now *time.Time) *sharedBrowser {
	return fakeRunningWithConfig(sharedBrowserConfig{
		Now: func() time.Time { return *now },
		Task: func(id int64) (sharedBrowserTask, bool) {
			t, ok := tasks[id]
			if !ok {
				return sharedBrowserTask{}, false
			}
			return *t, true
		},
	})
}

func waitingIDs(st SharedBrowserStatus) string {
	var ids []string
	for _, w := range st.WaitingTasks {
		ids = append(ids, w.ID)
	}
	return strings.Join(ids, ",")
}

// Two tasks want the browser: the first keeps it, the second waits and is shown,
// and gets it once the first is done.
func TestSharedBrowserGoesToOneTaskAtATime(t *testing.T) {
	t.Parallel()
	now := time.Now()
	tasks := map[int64]*sharedBrowserTask{
		1: {Name: "shop", On: true, Running: true},
		2: {Name: "portal", On: true, Running: true},
		3: {Name: "no browser", On: false, Running: true},
	}
	b := tasksBrowser(tasks, &now)
	if b.taskWants(3) || b.taskWants(0) || b.taskWants(9) || !b.taskWants(1) {
		t.Fatal("only a task with the option on may use the browser")
	}
	if !b.TakeTurn(1) {
		t.Fatal("the first task must get the free browser")
	}
	b.profileScope = taskProfileScope(1)
	// Task 1 has not called a browser tool yet: its browser must not be pulled away.
	if b.TakeTurn(2) {
		t.Fatal("the browser went to a second task while the first run was starting")
	}
	if !b.TakeTurn(1) {
		t.Fatal("another run of the same task must not wait")
	}
	st := b.Status()
	if st.Task == nil || st.Task.ID != "1" || st.Task.Name != "shop" || waitingIDs(st) != "2" {
		t.Fatalf("status: %+v waiting %q", st.Task, waitingIDs(st))
	}
	// A run that drives it keeps it beyond the start window.
	if r := b.AgentGate(t.Context(), "t1/i1", "task 1", "browser_snapshot"); r != "" {
		t.Fatal(r)
	}
	now = now.Add(sharedBrowserLeaseIdle - time.Second)
	b.AgentGate(t.Context(), "t1/i1", "task 1", "browser_snapshot")
	now = now.Add(sharedBrowserLeaseIdle - time.Second)
	if b.TakeTurn(2) {
		t.Fatal("the browser was taken from a task that drives it")
	}
	b.AgentDone("t1/i1")
	if !b.TakeTurn(2) {
		t.Fatal("the waiting task must get the browser once it is free")
	}
	b.profileScope = taskProfileScope(2)
	if st := b.Status(); st.Task == nil || st.Task.ID != "2" || waitingIDs(st) != "" {
		t.Fatalf("status after the change: %+v waiting %q", st.Task, waitingIDs(st))
	}
	// An old run of task 1 neither drives the page of task 2 nor takes its lease.
	inner := actool.Build(actool.Spec{Name: "browser_click", Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		t.Fatal("the call reached the browser")
		return actool.Result{}, nil
	}})
	old := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t1/i1", label: "task 1", task: 1}
	if res, err := old.Call(t.Context(), json.RawMessage(`{}`), nil); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "another task") {
		t.Fatalf("got %+v, %v", res, err)
	}
	if b.Status().Agent != "" {
		t.Fatal("the refused call took the lease")
	}
	// Turned off while a run is going: the next call is refused.
	tasks[2].On = false
	cur := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t2/i1", label: "task 2", task: 2}
	if res, _ := cur.Call(t.Context(), json.RawMessage(`{}`), nil); !res.IsError || !strings.Contains(res.Flatten(), "turned the browser off") {
		t.Fatalf("got %+v", res)
	}
	// A task that stopped no longer waits.
	tasks[1].Running = false
	if got := waitingIDs(b.Status()); got != "" {
		t.Fatalf("a paused task is shown as waiting: %q", got)
	}
}

// A task waits while the operator is signed in with the profile of another one.
func TestSharedBrowserTaskWaitsForTheOperator(t *testing.T) {
	t.Parallel()
	now := time.Now()
	b := tasksBrowser(map[int64]*sharedBrowserTask{1: {On: true, Running: true}}, &now)
	b.profileScope = "operator"
	b.SetOperator(true)
	if b.TakeTurn(1) {
		t.Fatal("the browser was taken from the operator")
	}
	b.SetOperator(false)
	if !b.TakeTurn(1) {
		t.Fatal("the task must get the browser after the hand back")
	}
	b.DropTurn(1)
	if b.turn.id != 0 {
		t.Fatal("a turn whose browser did not start must be given back")
	}
}

func TestTaskUseBrowserOption(t *testing.T) {
	g := newGateServer(t)
	for field, want := range map[string]bool{`,"use_browser":true`: true, `,"use_browser":false`: false, ``: false} {
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"browser option","goal":"`+gateTestGoal+`"`+field+`}`)
		id, _ := body["id"].(string)
		if code != 201 || id == "" || body["use_browser"] != want {
			t.Fatalf("create %q: %d %v", field, code, body)
		}
		g.cleanupTask(t, id)
	}
	task := g.newTask(t, db.TaskCreateOptions{})
	taskID := mustTaskID(t, task.ID)
	if info, ok := g.m.sharedBrowserTask(taskID); !ok || info.On {
		t.Fatalf("a new task: %+v %t", info, ok)
	}
	if code, body := g.do(t, "PATCH", "/api/tasks/"+task.ID, `{"use_browser":true}`); code != 200 || body["use_browser"] != true {
		t.Fatalf("switch on: %d %v", code, body)
	}
	if info, _ := g.m.sharedBrowserTask(taskID); !info.On {
		t.Fatal("the running task does not see the switch")
	}
	// Another change leaves it alone, and it is stored.
	if code, body := g.do(t, "PATCH", "/api/tasks/"+task.ID, `{"name":"renamed"}`); code != 200 || body["use_browser"] != true {
		t.Fatalf("rename: %d %v", code, body)
	}
	if stored, err := g.m.pg.GetTask(taskID); err != nil || stored == nil || !stored.UseBrowser {
		t.Fatalf("stored: %+v %v", stored, err)
	}
	// The server has no shared browser: the forms read that from the status.
	if code, body := g.do(t, "GET", "/api/browser/status", ""); code != 200 || body["enabled"] != false || body["waiting_tasks"] == nil {
		t.Fatalf("status: %d %v", code, body)
	}
}

// A new installation has the MCP server off and hidden from every agent; the task
// form must say so instead of offering a browser that no run gets.
func TestSharedBrowserMCPReady(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	m := listMCPByName(t, pg, browserMCPName)
	worker, err := pg.GetAgentByKey("worker")
	if err != nil || worker == nil {
		t.Fatal(worker, err)
	}
	seen, err := pg.AgentVisible(worker.ID, "mcp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.SetAgentVisibilityKind(worker.ID, "mcp", seen)
		_, _ = pg.Exec(`UPDATE mcp_servers SET enabled=$2 WHERE id=$1`, m.ID, m.Enabled)
	})
	for _, tc := range []struct{ enabled, visible bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		if _, err := pg.Exec(`UPDATE mcp_servers SET enabled=$2 WHERE id=$1`, m.ID, tc.enabled); err != nil {
			t.Fatal(err)
		}
		var ids []int64
		if tc.visible {
			ids = []int64{m.ID}
		}
		if err := pg.SetAgentVisibilityKind(worker.ID, "mcp", ids); err != nil {
			t.Fatal(err)
		}
		if got := s.sharedBrowserMCPReady(); got != (tc.enabled && tc.visible) {
			t.Fatalf("enabled %v, visible %v: ready %v", tc.enabled, tc.visible, got)
		}
	}
}

// With traffic capture off and the sandbox not required no proxy guards the browser:
// a task with the option gets none, neither the shared nor a private one, and says why.
func TestSharedBrowserRefusesToRunUnguarded(t *testing.T) {
	g := newGateServer(t)
	now := time.Now()
	unguarded := true
	b := fakeRunningWithConfig(sharedBrowserConfig{
		ProfileDir: t.TempDir(),
		Now:        func() time.Time { return now },
		Unguarded:  func() bool { return unguarded },
		TaskProxy:  g.s.browserProxyForTask,
		Task:       g.m.sharedBrowserTask,
	})
	g.s.browser = b
	task := g.newTask(t, db.TaskCreateOptions{UseBrowser: true})
	id := mustTaskID(t, task.ID)
	b.profileScope = taskProfileScope(id)

	row := &db.MCPServer{Name: browserMCPName, Transport: "stdio", Command: "npx", Args: []byte(`["@playwright/mcp"]`)}
	if dial, shared, revoke := b.taskMCP(t.Context(), row, agent.RunInfo{TaskID: id}, "t/worker"); dial != nil || shared || revoke != nil {
		t.Errorf("the run got a browser: %v shared=%t", dial, shared)
	}
	if err := b.EnsureTask(t.Context(), taskProfileScope(id), "", "", "", task.ID); err == nil || err.Error() != sharedBrowserUnguarded {
		t.Errorf("EnsureTask: %v", err)
	}
	if r := b.TaskGate(id); r != sharedBrowserUnguarded {
		t.Errorf("a run that had the browser: %q", r)
	}
	if code, body := g.do(t, "POST", "/api/browser/start", `{"task_id":`+task.ID+`}`); code != 409 || body["error"] != sharedBrowserUnguarded {
		t.Errorf("start: %d %v", code, body)
	}
	if code, body := g.do(t, "GET", "/api/browser/status", ""); code != 200 || body["unguarded"] != true {
		t.Errorf("status: %d %v", code, body)
	}
	unguarded = false
	if r := b.TaskGate(id); r != "" {
		t.Errorf("guarded again: %q", r)
	}
	if b.Status().Unguarded {
		t.Error("status still unguarded")
	}
}

// The state is read from the server: capture on guards, capture off does not,
// unless the sandbox is required.
func TestBrowserUnguarded(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	agent.SetSandboxExecutor(nil)
	s := &Server{m: &Manager{traffic: &traffic.Traffic{}, trafficOn: true}}
	if s.browserUnguarded() {
		t.Error("capture on")
	}
	s.m.trafficOn = false
	if !s.browserUnguarded() {
		t.Error("capture off, no sandbox")
	}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	if s.browserUnguarded() {
		t.Error("the required sandbox has its policy proxy")
	}
}

// The URL rules of a task hold for what its pages request, not only for the URL
// the agent opens.
func TestBrowserURLRulesHoldForPages(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	if _, err := g.m.pg.Assets().CreateTaskInterceptRule(mustTaskID(t, task.ID), "block", "fuzzy_url", "/blocked/", "", true); err != nil {
		t.Fatal(err)
	}
	check := g.m.browserTaskURLCheck(task.ID)
	if err := check(t.Context(), "http://shop.example.com/"); err != nil {
		t.Errorf("another path: %v", err)
	}
	if err := check(t.Context(), "http://shop.example.com/blocked/admin"); err == nil || !strings.Contains(err.Error(), intercept.TargetRuleBlocked) {
		t.Errorf("blocked path: %v", err)
	}
	if err := g.m.browserTaskURLCheck("999999999")(t.Context(), "http://shop.example.com/"); err == nil {
		t.Error("a browser of no task may request pages")
	}
}
