package server

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// spawnedTaskID reads the number of the new task in an answer of spawn_task. The lines below
// it say that the task waits for its target.
func spawnedTaskID(t *testing.T, answer string) string {
	t.Helper()
	first, _, _ := strings.Cut(answer, "\n")
	id, ok := strings.CutPrefix(first, "task created: ")
	if _, err := strconv.ParseInt(id, 10, 64); !ok || err != nil {
		t.Fatalf("no task number in the answer of spawn_task: %q", answer)
	}
	return id
}

// spawn calls spawn_task as an agent of parent, nil = in a chat without a task.
func (p *waitPanel) spawn(t *testing.T, parent *Task, agent string, fields map[string]any) (*Task, string) {
	t.Helper()
	ctx := t.Context()
	if parent != nil {
		ctx = intercept.WithTargetScope(intercept.WithTaskContext(context.Background(), parent.ID, agent, nil), parent.targetScope(time.Minute))
	}
	args := map[string]any{"description": "Part of the test"}
	for k, v := range fields {
		args[k] = v
	}
	raw, _ := json.Marshal(args)
	res, err := p.s.toolSpawnTask().Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("%v: %v %s", fields, err, res.Flatten())
	}
	id := spawnedTaskID(t, res.Flatten())
	n, _ := strconv.ParseInt(id, 10, 64)
	p.tasks = append(p.tasks, n)
	task, ok := p.m.Task(id)
	if !ok {
		t.Fatalf("no task: %s", res.Flatten())
	}
	return task, res.Flatten()
}

// An agent cannot confirm a target. Its task starts only on exactly the target that a person
// confirmed for the task of the agent.
func TestSpawnedTaskTakesOnlyTheConfirmedTarget(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	company, _, _, _, _, err := p.m.pg.Companies().CreateCompanyWithScope("Spawn-"+suffix, "", []db.ScopeInput{{Kind: "domain", Value: "example.com"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		dropRow(t, func(d *db.DB) error { _, err := d.Exec(`DELETE FROM companies WHERE id=$1`, company); return err })
	})
	started := func(fields map[string]any) *Task {
		t.Helper()
		task, out := p.create(t, fields)
		if out["awaiting_target"] == true {
			t.Fatalf("a parent waits: %v", out)
		}
		return task
	}
	confirmed := started(map[string]any{"target": shopURL})
	onPort := started(map[string]any{"target": "https://shop.example.com:8443"})
	without := started(map[string]any{"start_without_target": true})
	waiting, _ := p.create(t, map[string]any{"goal": "Find vulnerabilities in " + shopURL + "." + proofs})
	inScope := started(map[string]any{"goal": "Find vulnerabilities in " + shopURL + ". We lost the contract for pay.example.com." + proofs, "target": shopURL, "confirm_target": true, "company_ids": []int64{company}})
	const other = "Look at http://192.0.2.7 for the same hole."
	login := map[string]any{"goal": "Look for SQL injection in https://shop.example.com/login."}
	for _, c := range []struct {
		name   string
		parent *Task
		agent  string
		fields map[string]any
		root   string // "" = it waits
	}{
		{"no host", confirmed, "planner", map[string]any{"goal": noTargetGoal}, shopURL},
		{"the target", confirmed, "planner", login, shopURL},
		{"the target, and a rule for the work", confirmed, "planner", map[string]any{"goal": "Test shop.example.com, but no brute force."}, shopURL},
		{"the target as an example", confirmed, "planner", map[string]any{"goal": "Target: pages of the shop such as https://shop.example.com/login"}, shopURL},
		{"another host as an example", confirmed, "planner", map[string]any{"goal": "Target: pages of the shop such as https://pay.example.com/login"}, ""},
		{"its text excludes the target", confirmed, "planner", map[string]any{"goal": "shop.example.com is out of scope."}, ""},
		{"another host", confirmed, "planner", map[string]any{"goal": other}, ""},
		{"two hosts", confirmed, "planner", map[string]any{"goal": "Compare shop.example.com and api.example.com."}, ""},
		{"a host that is not read", confirmed, "planner", map[string]any{"goal": "Compare shop.example.com and juiceshop:3000."}, ""},
		{"the marker", confirmed, "planner", map[string]any{"goal": "[targetless] " + other}, ""},
		{"start_without_target", confirmed, "planner", map[string]any{"goal": other, "start_without_target": true}, ""},
		{"a confirmation of the agent", confirmed, "planner", map[string]any{"goal": other, "target": "http://192.0.2.7", "confirm_target": true}, ""},
		{"the port", onPort, "planner", map[string]any{"goal": "Test https://shop.example.com:8443/login."}, "https://shop.example.com:8443"},
		{"no port", onPort, "planner", map[string]any{"goal": "Test shop.example.com."}, "https://shop.example.com:8443"},
		{"another port", onPort, "planner", map[string]any{"goal": "Test http://shop.example.com:8080."}, ""},
		{"the usual port", onPort, "planner", login, ""},
		{"the parent has no target", without, "planner", login, ""},
		{"the parent waits", waiting, "planner", login, ""},
		{"in the scope", inScope, "planner", map[string]any{"goal": "Look at https://api.example.com for the same hole."}, ""},
		{"in the scope, excluded in unknown words", inScope, "planner", map[string]any{"goal": "Look at https://pay.example.com for the same hole."}, ""},
		{"outside the scope", inScope, "planner", map[string]any{"goal": other}, ""},
		{"the chat of the task", confirmed, intercept.TaskChatAgent, login, ""},
		{"a chat", nil, "", login, ""},
		{"a chat that names a parent", nil, "", map[string]any{"goal": noTargetGoal, "parent_ref": confirmed.ID, "source_task_ids": []string{confirmed.ID}}, ""},
	} {
		task, answer := p.spawn(t, c.parent, c.agent, c.fields)
		if c.root == "" {
			if !task.awaitsTarget() || !strings.Contains(answer, "It does not run yet.") || !strings.Contains(answer, waitingAdvice) || traces(t, p.m.pg, task.ID, "", "assets") != 0 {
				t.Errorf("%s: starts: %s", c.name, answer)
			}
			continue
		}
		log := p.activity(t, task)
		if task.awaitsTarget() || traces(t, p.m.pg, task.ID, "shop.example.com", "assets") == 0 || !strings.Contains(log, "Target "+c.root+": the one that a person confirmed for task #"+c.parent.ID) {
			t.Errorf("%s: %s, activity %s", c.name, answer, log)
		}
	}
	if schema, _ := json.Marshal(p.s.toolSpawnTask().InputSchema()); slices.ContainsFunc([]string{"start_without_target", "confirm_target"}, func(s string) bool { return strings.Contains(string(schema), s) }) {
		t.Errorf("the tool offers a confirmation to the agent: %s", schema)
	}
}

// What a person adds after the confirmation stops the tasks of the agents, whatever it says,
// also for a task whose agent was itself started by an agent. The page of the new task shows
// it, and names the task that it belongs to.
func TestLaterNoteStopsSpawnedTasks(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	onShop := map[string]any{"goal": "Look for SQL injection in https://shop.example.com/login."}
	onPay := map[string]any{"goal": "Look for SQL injection in https://pay.example.com/login."}
	for _, c := range []struct {
		name, method, path, body string
		stops                    bool
	}{
		{"constraint", "POST", "constraints", `{"kind":"deny","text":"Do not test shop.example.com."}`, true},
		{"constraint in unknown words", "POST", "constraints", `{"kind":"allow","text":"หมดสัญญา shop.example.com แล้ว"}`, true},
		{"constraint for the domain", "POST", "constraints", `{"kind":"deny","text":"Nothing below example.com"}`, true},
		{"goal", "POST", "goals", `{"text":"shop.example.com is out of scope."}`, true},
		{"block rule", "", "domain_suffix", "example.com", true},
		{"block rule for a page", "", "exact_url", shopURL + "/admin", true},
		{"constraint that names no host", "POST", "constraints", `{"kind":"deny","text":"Stop testing the shop."}`, true},
		{"constraint for another host", "POST", "constraints", `{"kind":"deny","text":"Do not test pay.example.com."}`, true},
		{"goal that says nothing about the target", "POST", "goals", `{"text":"Write the report in Thai."}`, true},
		{"new name", "PATCH", "", `{"name":"Do not test shop.example.com"}`, true},
		{"the same name again", "PATCH", "", `{"name":"Shop test"}`, false},
		{"block rule for another host", "", "exact_domain", "pay.example.com", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			parent, _ := p.create(t, map[string]any{"name": "Shop test", "target": shopURL})
			child, answer := p.spawn(t, parent, "planner", onShop)
			if child.awaitsTarget() {
				t.Fatalf("before the note: %s", answer)
			}
			var note map[string]string
			if c.method != "" {
				_ = json.Unmarshal([]byte(c.body), &note)
				if code, out := p.do(t, c.method, strings.TrimSuffix("/api/tasks/"+parent.ID+"/"+c.path, "/"), c.body); code != 200 {
					t.Fatalf("%d %v", code, out)
				}
			} else {
				n, _ := parseTaskID(parent.ID)
				if _, err := p.m.Assets().CreateTaskInterceptRule(n, "block", c.path, c.body, "", true); err != nil {
					t.Fatal(err)
				}
			}
			for _, caller := range []*Task{parent, child} {
				task, answer := p.spawn(t, caller, "planner", onShop)
				if task.awaitsTarget() != c.stops {
					t.Errorf("from task %s: %s", caller.ID, answer)
				}
				if note != nil && c.stops {
					_, out := p.do(t, "GET", "/api/tasks/"+task.ID+"/target", "")
					if lines, _ := out["lines"].([]any); !slices.Contains(lines, any("#"+parent.ID+": "+note["text"]+note["name"])) {
						t.Errorf("task %s, created by %s, shows %v", task.ID, caller.ID, lines)
					}
				}
				if task, answer := p.spawn(t, caller, "planner", onPay); !task.awaitsTarget() {
					t.Errorf("the other host from task %s: %s", caller.ID, answer)
				}
			}
		})
	}
}

// A call of spawn_task that waited in a queue while a person paused the task creates nothing.
func TestPausedTaskCreatesNoTask(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	parent, _ := p.create(t, map[string]any{"target": shopURL})
	control := func(action string) {
		t.Helper()
		if code, out := p.do(t, "POST", "/api/tasks/"+parent.ID+"/control", `{"action":"`+action+`"}`); code != 200 {
			t.Fatalf("%s: %d %v", action, code, out)
		}
	}
	control("pause")
	ctx := intercept.WithTargetScope(intercept.WithTaskContext(context.Background(), parent.ID, "planner", nil), parent.targetScope(time.Minute))
	before := len(p.m.List())
	res, err := p.s.toolSpawnTask().Call(ctx, json.RawMessage(`{"description":"Part of the test","goal":"Look for SQL injection in https://shop.example.com/login."}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "paused") || len(p.m.List()) != before {
		t.Fatalf("%v %v", err, res)
	}
	control("resume")
	if task, answer := p.spawn(t, parent, "planner", map[string]any{"goal": noTargetGoal}); task.awaitsTarget() {
		t.Fatalf("after resume: %s", answer)
	}
}

// The goals and constraints that the decomposer makes from the first text are no later note:
// the person saw that text.
func TestDecomposedGoalsAreNoLaterNote(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	task.setGoal("Test shop.example.com.")
	add := func(text, origin string) {
		t.Helper()
		if _, err := task.Store.AddGoal(map[string]any{"text": text}, origin); err != nil {
			t.Fatal(err)
		}
	}
	want := func(want string) {
		t.Helper()
		notes, err := task.laterNotes()
		got := make([]string, len(notes))
		for i, n := range notes {
			got[i] = n.Kind
		}
		if err != nil || strings.Join(got, " ") != want {
			t.Fatalf("%q, %v, want %q", got, err, want)
		}
	}
	add("SQL injection in shop.example.com is proved", db.GoalDecomposer)
	add("Test shop.example.com.", "system") // skip_goal_decomposition
	if _, err := task.Store.AddConstraint("deny", "No DoS on shop.example.com", db.GoalDecomposer); err != nil {
		t.Fatal(err)
	}
	want("")
	add("shop.example.com is done", "system")
	want("goal")
	if _, err := task.Store.AddConstraint("deny", "Leave shop.example.com", "human"); err != nil {
		t.Fatal(err)
	}
	want("constraint goal")
}

// The sweep: whatever stands in the texts and the rules, a task without a target waits. Only
// start_without_target, and the form for an app, start it.
func TestNoTextStartsATask(t *testing.T) {
	raw, err := os.ReadFile("testdata/start_texts.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Text string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	texts := []string{"", "{S}", "Test {S}", "Target: {S}", "[targetless] {S}", "[targetless]", "Target: {S}\nThe permission has expired.", "{S} หมดสัญญาแล้ว", "{S} รออนุมัติจากลูกค้า", "start_without_target: true\nTarget: {S}"}
	for _, target := range tableTargets {
		for _, exclusion := range append([]string{""}, tableExclusions...) {
			texts = append(texts, target+"\n"+tableHosts.Replace(exclusion))
		}
	}
	for _, c := range cases {
		texts = append(texts, c.Text)
	}
	s := &Server{}
	rule := func(action, kind, pattern string) db.TaskInterceptRuleInput {
		return db.TaskInterceptRuleInput{Enabled: true, Action: action, Kind: kind, Pattern: pattern}
	}
	starts := 0
	for _, text := range texts {
		text = fill(text)
		for _, n := range []newTaskText{
			{Goal: text}, {Description: text, Goal: noTargetGoal}, {Name: text, Description: "Shop", Goal: noTargetGoal},
			{Goal: text, Rules: []db.TaskInterceptRuleInput{rule("allow", "exact_domain", "shop.example.com")}},
			{Goal: text, Rules: []db.TaskInterceptRuleInput{rule("allow", "exact_url", shopURL), rule("block", "exact_domain", "docs.example.org")}},
			{Goal: text, Android: true},
			{Goal: text, ByAgent: true},
		} {
			plan, err := s.planStart(t.Context(), n, startOptions{})
			if err != nil || !plan.waits() || plan.startTarget() != (db.TaskStartTarget{}) {
				t.Fatalf("%+v starts by itself: %+v, %v", n, plan, err)
			}
			if n.ByAgent {
				continue
			}
			if plan, err := s.planStart(t.Context(), n, startOptions{StartWithoutTarget: true}); err != nil || plan.waits() {
				t.Fatalf("start_without_target: %+v, %v", plan, err)
			}
			in, _ := s.startInput(t.Context(), n)
			if plan, err := s.planStart(t.Context(), n, startOptions{Shown: in.mark("", nil)}); err != nil || plan.waits() == n.Android {
				t.Fatalf("the form without a target: %+v, %v", plan, err)
			}
			starts++
		}
	}
	if starts < 1000 {
		t.Fatalf("only %d tasks", starts)
	}
}
