package server

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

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
// a task with the option gets none, neither its own nor a private one, and says why.
func TestSharedBrowserRefusesToRunUnguarded(t *testing.T) {
	g := newGateServer(t)
	unguarded := true
	p := newBrowserPool(t.Context(), sharedBrowserConfig{
		ProfileDir: filepath.Join(t.TempDir(), "p"),
		Unguarded:  func() bool { return unguarded },
		TaskProxy:  g.s.browserProxyForTask,
		Task:       g.m.sharedBrowserTask,
	})
	g.s.browser = p
	task := g.newTask(t, db.TaskCreateOptions{UseBrowser: true})
	id := mustTaskID(t, task.ID)
	b := openFake(t, p, id)

	row := &db.MCPServer{Name: browserMCPName, Transport: "stdio", Command: "npx", Args: []byte(`["@playwright/mcp"]`)}
	if dial, got, revoke := p.taskMCP(t.Context(), row, agent.RunInfo{TaskID: id}, "t/worker"); dial != nil || got != nil || revoke != nil {
		t.Errorf("the run got a browser: %v %v", dial, got)
	}
	if err := b.EnsureTask(t.Context(), taskProfileScope(id), "", "", "", task.ID); err == nil || err.Error() != sharedBrowserUnguarded {
		t.Errorf("EnsureTask: %v", err)
	}
	if r := b.TaskGate(t.Context(), id); r != sharedBrowserUnguarded {
		t.Errorf("a run that had the browser: %q", r)
	}
	if code, body := g.do(t, "POST", "/api/browser/start", `{"task_id":`+task.ID+`}`); code != 409 || body["error"] != sharedBrowserUnguarded {
		t.Errorf("start: %d %v", code, body)
	}
	if code, body := g.do(t, "GET", "/api/browser/status", ""); code != 200 || body["unguarded"] != true {
		t.Errorf("status: %d %v", code, body)
	}
	unguarded = false
	if r := b.TaskGate(t.Context(), id); r != "" {
		t.Errorf("guarded again: %q", r)
	}
	if p.Status("").Unguarded {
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
