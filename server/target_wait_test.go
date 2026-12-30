package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

const noTargetGoal = "Find vulnerabilities in our web shop and report each of them with a proof that can be repeated by the developers."

// waitPanel is a running panel (its tasks really start) whose LLM, resolver and dialer
// count what they are asked. A second one over the same dir is a restart.
type waitPanel struct {
	*gateServer
	model    *startModel
	resolver *countingResolver
	dialer   *routeDialer
	profile  int64
	tasks    []int64
	stop     func()
}

func newWaitPanel(t *testing.T, dir string, profile int64, model *startModel) *waitPanel {
	t.Helper()
	skipWithoutDSN(t)
	t.Setenv("ARTEX_START_FINGERPRINT", "on") // the start would request the target if it could
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, dir, dir, dir)
	s.allowLoopbackModels = true
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	p := &waitPanel{gateServer: &gateServer{s: s, m: m, token: token}, model: model, profile: profile}
	stopped := false
	p.stop = func() {
		if !stopped {
			stopped = true
			stopTestServer(t, s, cancel)
			_ = m.Close()
		}
	}
	p.resolver = &countingResolver{answers: map[string][]string{"shop.example.com": {"203.0.113.8"}}}
	m.interceptor.SetResolver(p.resolver)
	p.dialer = newRouteDialer(p.gateServer)
	if profile == 0 {
		if p.profile, err = m.pg.SaveProfile(&db.LLMProfile{Name: "target-wait", Format: "openai", Model: "start", BaseURL: model.URL + "/v1", APIKey: "test-key"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dropRow(t, func(d *db.DB) error { return d.DeleteProfile(p.profile) }) })
	}
	t.Cleanup(func() {
		p.stop() // first: the tasks end before their rows go
		dropRow(t, func(d *db.DB) error {
			for _, id := range p.tasks {
				_ = d.DeleteTask(id)
			}
			return nil
		})
	})
	return p
}

// dropRow cleans up over a connection of its own: the panel is stopped by then.
func dropRow(t *testing.T, drop func(*db.DB) error) {
	dsn, _, _ := db.DSN()
	d, err := db.Open(dsn)
	if err != nil {
		t.Error(err)
		return
	}
	defer d.Close()
	_ = drop(d)
}

// create creates a task over HTTP and removes it at the end.
func (p *waitPanel) create(t *testing.T, fields map[string]any) (*Task, map[string]any) {
	t.Helper()
	body := map[string]any{"description": "Shop", "goal": noTargetGoal, "llm_profile_ids": []int64{p.profile}}
	for k, v := range fields {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	code, out := p.do(t, http.MethodPost, "/api/tasks", string(raw))
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	id, _ := out["id"].(string)
	n, _ := strconv.ParseInt(id, 10, 64)
	p.tasks = append(p.tasks, n)
	task, ok := p.m.Task(id)
	if !ok {
		t.Fatalf("no task %q", id)
	}
	return task, out
}

// silent fails when the task ran, asked the LLM, or made a request or a lookup.
func (p *waitPanel) silent(t *testing.T, id, after string) {
	t.Helper()
	time.Sleep(150 * time.Millisecond)
	var paused bool
	var mode string
	var ran int
	if err := p.m.pg.QueryRow(`SELECT paused, queue_mode, (first_run_at IS NOT NULL OR queued OR deadline_at IS NOT NULL)::int FROM tasks WHERE id=$1::bigint`, id).Scan(&paused, &mode, &ran); err != nil {
		t.Fatal(err)
	}
	if !paused || mode != db.QueueModeTarget || ran != 0 {
		t.Fatalf("after %s: paused %v, mode %q, ran or queued %d", after, paused, mode, ran)
	}
	if task, _ := p.m.Task(id); task == nil || !task.awaitsTarget() || p.s.engine.Started(id) {
		t.Fatalf("after %s: the task does not wait", after)
	}
	if p.model.asked.Load() || len(p.dialer.calls()) != 0 || p.resolver.lookups() != 0 {
		t.Fatalf("after %s: LLM asked %v, dialled %v, %d lookups", after, p.model.asked.Load(), p.dialer.calls(), p.resolver.lookups())
	}
}

func (p *waitPanel) activity(t *testing.T, task *Task) string {
	t.Helper()
	var b strings.Builder
	rows, err := p.m.pg.Query(`SELECT to_jsonb(a)::text FROM activity a WHERE exploration_id=$1 ORDER BY id`, task.ExpID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var line string
		_ = rows.Scan(&line)
		b.WriteString(line + "\n")
	}
	return b.String()
}

// A task without a root waits through everything that starts another task, also through a
// restart, and starts when a person chooses.
func TestTaskWithoutTargetWaits(t *testing.T) {
	model := newStartModel(t, "http://shop.example.com/")
	dir := t.TempDir()
	p := newWaitPanel(t, dir, 0, model)
	task, out := p.create(t, map[string]any{"timeout_seconds": 3600})
	id := task.ID
	if out["awaiting_target"] != true || out["paused"] != true || !strings.Contains(fmt.Sprint(out["waiting_reason"]), "no request goes out") {
		t.Fatalf("the answer does not say that the task waits: %v", out)
	}
	p.silent(t, id, "the creation")
	if log := p.activity(t, task); !strings.Contains(log, startPlan{reason: noTargetRead}.message()) {
		t.Fatalf("the activity does not say why it waits: %s", log)
	}

	goalID := ""
	for _, c := range []struct {
		name, method, path, body string
		code                     int
	}{
		{"resume", "POST", "/api/tasks/" + id + "/control", `{"action":"resume"}`, 409},
		{"resume_planning", "POST", "/api/tasks/" + id + "/control", `{"action":"resume_planning"}`, 409},
		{"resume all", "POST", "/api/tasks/control/batch", `{"task_ids":["` + id + `"],"action":"resume"}`, 0},
		{"pause", "POST", "/api/tasks/" + id + "/control", `{"action":"pause"}`, 0},
		{"a new goal", "POST", "/api/tasks/" + id + "/goals", `{"text":"Look at http://shop.example.com/ first"}`, 200},
		{"a changed goal", "PATCH", "/api/tasks/" + id + "/goals/%s", `{"text":"Look at http://shop.example.com/login first"}`, 200},
		{"a waived goal", "PATCH", "/api/tasks/" + id + "/goals/%s", `{"state":"abandoned","reason":"not needed for this test any more"}`, 200},
		{"the chat", "POST", "/api/chat?task=" + id, `{"message":"Start with http://shop.example.com/"}`, 0},
		{"retarget", "POST", "/api/tasks/" + id + "/retarget", `{"old_host":"a.example.com","new_base_url":"http://shop.example.com"}`, 409},
		{"another LLM profile", "PUT", "/api/tasks/" + id + "/llm", fmt.Sprintf(`{"llm_profile_ids":[%d]}`, p.profile), 200},
		{"more time", "POST", "/api/tasks/" + id + "/extend", `{"seconds":60}`, 0},
		{"rerun blocked", "POST", "/api/tasks/" + id + "/intents/rerun-blocked", `{}`, 0},
	} {
		path := c.path
		if strings.Contains(path, "%s") {
			path = fmt.Sprintf(path, goalID)
		}
		code, answer := p.do(t, c.method, path, c.body)
		if c.code != 0 && code != c.code {
			t.Fatalf("%s: %d %v", c.name, code, answer)
		}
		if c.name == "a new goal" {
			goalID = strings.TrimSuffix(fmt.Sprint(answer["id"]), ".0")
		}
		p.silent(t, id, c.name)
	}
	_, answer := p.do(t, "POST", "/api/tasks/control/batch", `{"task_ids":["`+id+`"],"action":"resume"}`)
	if raw, _ := json.Marshal(answer); !strings.Contains(string(raw), errTaskAwaitsTarget.Error()) {
		t.Fatalf("resume all does not say why the task stays: %s", raw)
	}

	p.stop()
	p = newWaitPanel(t, dir, p.profile, model)
	p.silent(t, id, "a restart")
	// The restart built the runtime before allowLoopbackModels was set.
	if code, out := p.do(t, "PUT", "/api/tasks/"+id+"/llm", fmt.Sprintf(`{"llm_profile_ids":[%d]}`, p.profile)); code != 200 {
		t.Fatalf("LLM profile: %d %v", code, out)
	}
	p.silent(t, id, "another LLM profile after the restart")

	task, _ = p.m.Task(id)
	code, answer := p.do(t, "POST", "/api/tasks/"+id+"/target", `{"target":"http://shop.example.com/"}`)
	if code != 200 || answer["awaiting_target"] != nil || answer["start_error"] != nil {
		t.Fatalf("choose: %d %v", code, answer)
	}
	waitUntil(t, "first question to the model", model.asked.Load)
	if goal := task.goalSnapshot(); !strings.HasPrefix(goal, noTargetGoal) || !strings.Contains(goal, "Target (chosen by the operator): http://shop.example.com/") {
		t.Fatalf("goal: %q", goal)
	}
	if traces(t, p.m.pg, id, "shop.example.com", "assets") == 0 {
		t.Fatal("the chosen target is no root asset")
	}
	if log := p.activity(t, task); !strings.Contains(log, "Target http://shop.example.com/ chosen by ") {
		t.Fatalf("the activity does not say who chose: %s", log)
	}
	if code, _ := p.do(t, "POST", "/api/tasks/"+id+"/target", `{"start_without_target":true}`); code != 409 {
		t.Fatalf("a second choice: %d", code)
	}
	close(model.release)
	p.stop()
}

// What the form shows is what the start does.
func TestTargetPreviewIsTheStart(t *testing.T) {
	model := newStartModel(t, "")
	p := newWaitPanel(t, t.TempDir(), 0, model)
	p.s.cfgMu.Lock()
	p.s.llmCfg.BaseURL = "https://llm.example.com/v1"
	p.s.cfgMu.Unlock()
	pad := " Report every finding with a proof that can be repeated by the developers of the shop."
	block := []map[string]any{{"enabled": true, "action": "block", "kind": "exact_domain", "pattern": "shop.example.com"}}
	allow := []map[string]any{{"enabled": true, "action": "allow", "kind": "exact_domain", "pattern": "app.example.com"}}
	for _, c := range []struct {
		name, goal     string
		fields         map[string]any
		target, reason string
		waits          bool
	}{
		{"named", "Find vulnerabilities in http://shop.example.com:8080/." + pad, nil, "http://shop.example.com:8080", "", false},
		{"none", noTargetGoal, nil, "", noTargetRead, true},
		{"excluded", "Never test http://shop.example.com/, it is out of scope." + pad, nil, "", noTargetRead, true},
		{"blocked", "Find vulnerabilities in http://shop.example.com/." + pad, map[string]any{"intercept_rules": block}, "", noTargetBlocked, true},
		{"allow rule", noTargetGoal, map[string]any{"intercept_rules": allow}, "https://app.example.com", "", false},
		{"gateway", "Find vulnerabilities in https://llm.example.com/." + pad, nil, "", noTargetGateway, true},
		{"marker", "[targetless] " + noTargetGoal, nil, "", noTargetRead, false},
		{"without a target", noTargetGoal, map[string]any{"start_without_target": true}, "", noTargetRead, false},
		{"android", noTargetGoal, map[string]any{"task_mode": "coverage", "coverage_profile": "android_apk"}, "", noTargetAndroid, false},
		{"android, blocked", "Find vulnerabilities in http://shop.example.com/." + pad, map[string]any{"task_mode": "coverage", "coverage_profile": "android_apk", "intercept_rules": block}, "", noTargetAndroid, false},
		{"android, gateway", "Find vulnerabilities in https://llm.example.com/." + pad, map[string]any{"task_mode": "coverage", "coverage_profile": "android_apk"}, "", noTargetAndroid, false},
		{"blocked, not in a plain form", "ทดสอบ https://shop.example.com ห้ามลบข้อมูล" + pad, map[string]any{"intercept_rules": block}, "", noTargetBlocked, true},
		{"typed", noTargetGoal, map[string]any{"target": "Shop.Example.com."}, "https://shop.example.com", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fields := map[string]any{"goal": c.goal}
			for k, v := range c.fields {
				fields[k] = v
			}
			raw, _ := json.Marshal(fields)
			code, preview := p.do(t, "POST", "/api/tasks/target-preview", string(raw))
			if code != 200 || preview["target"] != c.target || preview["waits"] != c.waits || c.reason != "" && preview["reason"] != c.reason {
				t.Fatalf("preview: %d %v", code, preview)
			}
			task, out := p.create(t, fields)
			if (out["awaiting_target"] == true) != c.waits {
				t.Fatalf("created: %v", out)
			}
			host := strings.TrimPrefix(strings.TrimPrefix(c.target, "http://"), "https://")
			host, _, _ = strings.Cut(host, ":")
			if got := traces(t, p.m.pg, task.ID, "example.com", "assets"); (got > 0) != (host != "") || host != "" && traces(t, p.m.pg, task.ID, host, "assets") == 0 {
				t.Fatalf("root assets: %d, want one of %q", got, host)
			}
			if !c.waits {
				if state := task.lifecycleSnapshot(); state.Paused {
					t.Fatalf("it did not start: %+v", state)
				}
			}
			if by := strings.Contains(p.activity(t, task), "Started without a target by "); by != (!c.waits && c.target == "" && c.reason != noTargetAndroid) {
				t.Fatalf("record of a start without a target: %v", by)
			}
		})
	}
}

// A block rule is final. A host that the text excludes, or that is outside the scope,
// needs a confirmation, and that is recorded.
func TestChosenTargetIsChecked(t *testing.T) {
	excluding := "Find vulnerabilities in our web shop and report each with a proof. Never test docs.example.org, it is out of scope."
	block := map[string]any{"enabled": true, "action": "block", "kind": "domain_suffix", "pattern": "example.net"}
	allow := map[string]any{"enabled": true, "action": "allow", "kind": "domain_suffix", "pattern": "example.com"}
	for _, c := range []struct {
		name, goal string
		rules      []map[string]any
		target     string
		code       int
		want       string
		reasons    string
	}{
		{"no host", noTargetGoal, nil, "our shop", 400, "target_invalid", ""},
		{"a list", noTargetGoal, nil, "a.example.com,b.example.com", 400, "target_invalid", ""},
		{"a network", noTargetGoal, nil, "192.0.2.0/24", 400, "target_invalid", ""},
		{"a number", noTargetGoal, nil, "3221225985", 400, "target_invalid", ""},
		{"another scheme", noTargetGoal, nil, "ftp://shop.example.com", 400, "target_invalid", ""},
		{"a password", noTargetGoal, nil, "https://a:b@shop.example.com", 400, "target_invalid", ""},
		{"blocked", noTargetGoal, []map[string]any{block}, "www.example.net", 409, "target_blocked", ""},
		{"excluded", excluding, nil, "https://docs.example.org/", 409, "target_confirm", "[excluded]"},
		{"outside the scope", noTargetGoal, []map[string]any{allow}, "shop.example.org", 409, "target_confirm", "[out_of_scope]"},
		{"both", excluding, []map[string]any{allow}, "docs.example.org", 409, "target_confirm", "[excluded out_of_scope]"},
		{"excluded on the line below", "Targets:\n- docs.example.org\n  Out of scope\n- shop.example.com", nil, "docs.example.org", 409, "target_confirm", "[excluded]"},
		{"an unknown word on the line below", "Targets:\n- docs.example.org\n  florbed\n- shop.example.com", nil, "docs.example.org", 409, "target_confirm", "[excluded]"},
		{"in an excluded range", "Test our servers. Out of scope: 192.0.2.1 to 192.0.2.9", nil, "192.0.2.5", 409, "target_confirm", "[excluded]"},
		{"below an excluded suffix", "Test our sites. Out of scope: .example.org", nil, "docs.example.org", 409, "target_confirm", "[excluded]"},
		{"one of two targets", "Targets: docs.example.org, shop.example.com", nil, "docs.example.org", 200, "", ""},
		{"in the scope", noTargetGoal, []map[string]any{allow}, "shop.example.com", 200, "", ""},
		{"an address", noTargetGoal, nil, "2001:db8::1", 200, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, "")) // its own: a started task of another case makes requests
			if c.goal != noTargetGoal && c.goal != excluding {
				c.goal += "\n\nReport every finding with a proof that can be repeated by the developers of the shop."
			}
			fields := map[string]any{"goal": c.goal}
			if c.rules != nil {
				fields["intercept_rules"] = c.rules
			}
			task, out := p.create(t, fields)
			if out["awaiting_target"] != true {
				t.Skipf("the rules or the text give a root: %v", out)
			}
			send := func(confirm bool) (int, map[string]any) {
				raw, _ := json.Marshal(map[string]any{"target": c.target, "confirm_target": confirm})
				return p.do(t, "POST", "/api/tasks/"+task.ID+"/target", string(raw))
			}
			// The form asks the same before the task exists.
			fields["target"] = c.target
			raw, _ := json.Marshal(fields)
			if code, got := p.do(t, "POST", "/api/tasks/target-preview", string(raw)); code != c.code || c.want != "" && got["code"] != c.want {
				t.Fatalf("preview: %d %v", code, got)
			}
			code, got := send(false)
			if code != c.code || c.want != "" && got["code"] != c.want || c.reasons != "" && fmt.Sprint(got["reasons"]) != c.reasons {
				t.Fatalf("%d %v", code, got)
			}
			if code == 200 {
				return
			}
			p.silent(t, task.ID, "a refused choice")
			if traces(t, p.m.pg, task.ID, "example", "assets") != 0 {
				t.Fatal("a refused target is an asset")
			}
			code, got = send(true)
			if c.want != "target_confirm" {
				if code != c.code {
					t.Fatalf("confirmation lifts a final refusal: %d %v", code, got)
				}
				return
			}
			if code != 200 || !strings.Contains(p.activity(t, task), "confirmed although the text may exclude it or it is outside the scope") {
				t.Fatalf("confirmed: %d %v", code, got)
			}
			if strings.Contains(c.reasons, "excluded") != strings.Contains(task.goalSnapshot(), "The operator confirmed that this is the target. Every other rule of the text above stays in force.") {
				t.Fatalf("goal: %s", task.goalSnapshot())
			}
		})
	}
}

// start_without_target, over the API and in the banner, runs the task like before.
func TestStartWithoutTarget(t *testing.T) {
	model := newStartModel(t, "")
	p := newWaitPanel(t, t.TempDir(), 0, model)
	task, _ := p.create(t, nil)
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{}`); code != 400 {
		t.Fatalf("no choice: %d %v", code, out)
	}
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"target":"shop.example.com","start_without_target":true}`); code != 400 {
		t.Fatalf("both choices: %d %v", code, out)
	}
	p.silent(t, task.ID, "an unclear choice")
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"start_without_target":true}`); code != 200 {
		t.Fatalf("start: %d %v", code, out)
	}
	waitUntil(t, "first question to the model", model.asked.Load)
	if task.goalSnapshot() != noTargetGoal || !strings.Contains(p.activity(t, task), "Started without a target by ") {
		t.Fatalf("goal %q, activity %s", task.goalSnapshot(), p.activity(t, task))
	}
	close(model.release)
	waitUntil(t, "the goals from the decomposition", func() bool {
		goals, _ := task.Store.ListByKind(db.KindGoal, 10)
		return len(goals) > 0
	})
}

// The switches of the creation still apply when the wait ends.
func TestWaitKeepsTheStartSwitches(t *testing.T) {
	model := newStartModel(t, "")
	p := newWaitPanel(t, t.TempDir(), 0, model)
	task, _ := p.create(t, map[string]any{"seed_first_intent": true, "skip_goal_decomposition": true})
	intents := func() int {
		list, err := task.Store.ListByKind(db.KindIntent, 10)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	p.silent(t, task.ID, "the creation")
	if intents() != 0 {
		t.Fatal("an intent while the task waits")
	}
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"target":"http://shop.example.com/"}`); code != 200 {
		t.Fatalf("choose: %d %v", code, out)
	}
	if intents() != 1 {
		t.Fatalf("%d first intents", intents())
	}
	if goals, _ := task.Store.ListByKind(db.KindGoal, 10); len(goals) == 0 {
		t.Fatal("skip_goal_decomposition was lost")
	}
}

// A paused task from before this change has no mark: resume starts it as it always did.
func TestOldPausedTaskWithoutTargetResumes(t *testing.T) {
	model := newStartModel(t, "")
	p := newWaitPanel(t, t.TempDir(), 0, model)
	task, _ := p.create(t, map[string]any{"start_without_target": true})
	waitUntil(t, "first question to the model", model.asked.Load)
	close(model.release)
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/control", `{"action":"pause"}`); code != 200 {
		t.Fatalf("pause: %d %v", code, out)
	}
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"target":"shop.example.com"}`); code != 409 {
		t.Fatalf("a target for a task that does not wait: %d %v", code, out)
	}
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/control", `{"action":"resume"}`); code != 200 || out["paused"] != false {
		t.Fatalf("resume: %d %v", code, out)
	}
}

func TestSpawnedTaskWithoutTargetWaits(t *testing.T) {
	model := newStartModel(t, "")
	p := newWaitPanel(t, t.TempDir(), 0, model)
	spawn := func(extra string) (string, *Task) {
		t.Helper()
		res, err := p.s.toolSpawnTask().Call(t.Context(), json.RawMessage(`{"description":"Shop","goal":"`+noTargetGoal+`"`+extra+`}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(res)
		list := p.m.List()
		var last *Task
		for _, task := range list {
			if last == nil || len(task.ID) > len(last.ID) || len(task.ID) == len(last.ID) && task.ID > last.ID {
				last = task
			}
		}
		if last == nil {
			t.Fatalf("no task: %s", raw)
		}
		n, _ := strconv.ParseInt(last.ID, 10, 64)
		p.tasks = append(p.tasks, n)
		return string(raw), last
	}
	answer, task := spawn("")
	if !strings.Contains(answer, "does not run yet") || !strings.Contains(answer, startPlan{reason: noTargetRead}.message()) {
		t.Fatalf("the answer does not say that the task waits: %s", answer)
	}
	p.silent(t, task.ID, "spawn_task")
	answer, task = spawn(`,"start_without_target":true`)
	if strings.Contains(answer, "does not run yet") || task.awaitsTarget() {
		t.Fatalf("start_without_target waits: %s", answer)
	}
	close(model.release)
}

// An archive keeps the wait.
func TestArchiveKeepsTheWaitForATarget(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{AwaitTarget: true})
	n, _ := strconv.ParseInt(task.ID, 10, 64)
	d := g.m.pg
	archive, err := d.QueueTaskArchive(n)
	if err != nil {
		t.Fatal(err)
	}
	step := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err = d.ClaimTaskArchiveJob(t.Context())
	step(err)
	snapshot, err := d.SnapshotTaskArchive(n)
	step(err)
	step(d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/target-wait-test.tar.zst", "fixture", 1, 1))
	_, err = d.QueueTaskArchiveRestore(archive.ID)
	step(err)
	_, err = d.ClaimTaskArchiveJob(t.Context())
	step(err)
	_, err = d.RestoreTaskArchive(archive.ID, snapshot, 0)
	step(err)
	var paused bool
	var mode string
	step(d.QueryRow(`SELECT paused, queue_mode FROM tasks WHERE id=$1`, n).Scan(&paused, &mode))
	if !paused || mode != db.QueueModeTarget {
		t.Fatalf("restored: paused %v, mode %q", paused, mode)
	}
}

// The hosts of an unclear text are offered, before the start and while the task waits. None
// is taken by itself, and one that the text excludes needs the confirmation.
func TestWaitOffersTheHostsOfTheText(t *testing.T) {
	model := newStartModel(t, "")
	p := newWaitPanel(t, t.TempDir(), 0, model)
	const goal = "Do not test docs.example.org, test shop.example.com instead. Report every finding with a proof that the developers can repeat. The wiki is wiki.example.net."
	fields := map[string]any{"goal": goal, "intercept_rules": []map[string]any{{"enabled": true, "action": "block", "kind": "domain_suffix", "pattern": "example.net"}}}
	want := `[{"restricted":true,"target":"https://shop.example.com"},{"restricted":true,"target":"https://docs.example.org"}]`
	offered := func(out map[string]any) string { raw, _ := json.Marshal(out["suggestions"]); return string(raw) }

	raw, _ := json.Marshal(fields)
	if code, out := p.do(t, "POST", "/api/tasks/target-preview", string(raw)); code != 200 || out["waits"] != true || out["target"] != "" || offered(out) != want {
		t.Fatalf("preview: %d %v", code, out)
	}
	task, out := p.create(t, fields)
	if out["awaiting_target"] != true {
		t.Fatalf("created: %v", out)
	}
	if code, out := p.do(t, "GET", "/api/tasks/"+task.ID+"/target", ""); code != 200 || offered(out) != want {
		t.Fatalf("suggestions: %d %v", code, out)
	}
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"target":"https://docs.example.org"}`); code != 409 || out["code"] != "target_confirm" {
		t.Fatalf("the excluded host: %d %v", code, out)
	}
	// "Do not test" stands near this one as well: in doubt a person confirms.
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"target":"https://shop.example.com"}`); code != 409 || out["code"] != "target_confirm" {
		t.Fatalf("the host next to it: %d %v", code, out)
	}
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"target":"https://shop.example.com","confirm_target":true}`); code != 200 || out["awaiting_target"] == true {
		t.Fatalf("the offered host: %d %v", code, out)
	}
	if code, out := p.do(t, "GET", "/api/tasks/"+task.ID+"/target", ""); code != 200 || offered(out) != "[]" {
		t.Fatalf("suggestions behind the choice: %d %v", code, out)
	}
}

// The preview, the activity, the API of the task and the refusal of a target name the rule
// that covers it. A rule that goes away leaves the target to the person.
func TestBlockedTargetNamesItsRule(t *testing.T) {
	model := newStartModel(t, "")
	p := newWaitPanel(t, t.TempDir(), 0, model)
	const goal, why = "Find vulnerabilities in https://shop.example.com/. Report every finding with a proof that the developers can repeat.",
		`The target in the goal, https://shop.example.com, is covered by the block rule domain_suffix "example.com" of the task.`
	fields := map[string]any{"goal": goal, "intercept_rules": []map[string]any{{"enabled": true, "action": "block", "kind": "domain_suffix", "pattern": "example.com"}}}
	check := func(what string, out map[string]any) {
		t.Helper()
		rule, _ := json.Marshal(out["rule"])
		if out["waits"] != true || out["reason"] != noTargetBlocked || out["refused"] != "https://shop.example.com" || out["message"] != why ||
			string(rule) != `{"global":false,"kind":"domain_suffix","pattern":"example.com"}` {
			t.Fatalf("%s: %v", what, out)
		}
	}
	raw, _ := json.Marshal(fields)
	_, out := p.do(t, "POST", "/api/tasks/target-preview", string(raw))
	check("preview", out)
	task, out := p.create(t, fields)
	if got := fmt.Sprint(out["waiting_reason"]); out["awaiting_target"] != true || strings.Contains(got, "no target") {
		t.Fatalf("created: %v", out)
	}
	if !strings.Contains(strings.ReplaceAll(p.activity(t, task), `\"`, `"`), why) {
		t.Fatal("the activity does not name the rule")
	}
	_, out = p.do(t, "GET", "/api/tasks/"+task.ID+"/target", "")
	check("waiting task", out)
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"target":"shop.example.com"}`); code != 409 || out["code"] != "target_blocked" ||
		!strings.Contains(fmt.Sprint(out["error"]), `the block rule domain_suffix "example.com" of the task covers shop.example.com`) {
		t.Fatalf("refusal: %d %v", code, out)
	}
	if _, err := p.m.pg.Exec("DELETE FROM task_intercept_rules WHERE task_id=$1", task.ID); err != nil {
		t.Fatal(err)
	}
	if _, out = p.do(t, "GET", "/api/tasks/"+task.ID+"/target", ""); out["waits"] != true || out["reason"] != "" || fmt.Sprint(out["suggestions"]) != "[map[target:https://shop.example.com]]" {
		t.Fatalf("without the rule: %v", out)
	}
	if !task.awaitsTarget() {
		t.Fatal("the task started by itself")
	}
}

// The only host of a text is filled in beforehand and never started by itself. With only a
// restriction near it, the start with the warning in sight is the confirmation, and the
// activity has the text of the warning. A text that excludes it asks once more.
func TestOnlyHostOfTheTextIsFilledIn(t *testing.T) {
	const pad = " Report every finding with a proof that the developers can repeat."
	const shop = "https://shop.example.com"
	for _, c := range []struct{ name, goal, mark string }{
		{"restriction", "ทดสอบ " + shop + " ห้ามลบข้อมูล" + pad, `[{"restricted":true,"target":"` + shop + `"}]`},
		{"excluded", "ห้ามทดสอบ " + shop + pad, `[{"excluded":true,"restricted":true,"target":"` + shop + `"}]`},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
			fields := map[string]any{"goal": c.goal}
			filled := func(what string, out map[string]any) {
				t.Helper()
				if marks, _ := json.Marshal(out["suggestions"]); out["fill"] != shop || out["waits"] != true || out["target"] != "" || string(marks) != c.mark {
					t.Fatalf("%s: %v", what, out)
				}
			}
			raw, _ := json.Marshal(fields)
			_, out := p.do(t, "POST", "/api/tasks/target-preview", string(raw))
			filled("preview", out)
			fields["target"] = shop
			raw, _ = json.Marshal(fields)
			code, out := p.do(t, "POST", "/api/tasks/target-preview", string(raw))
			if c.name == "restriction" && (code != 200 || !strings.HasPrefix(fmt.Sprint(out["warning"]), "A restriction stands near "+shop)) || c.name == "excluded" && (code != 409 || fmt.Sprint(out["reasons"]) != "[excluded]") {
				t.Fatalf("preview of the typed target: %d %v", code, out)
			}
			// A new task with this target but without the warning in sight is refused as well.
			if code, out := p.do(t, "POST", "/api/tasks", string(raw)); code != 409 {
				t.Fatalf("a new task without a confirmation: %d %v", code, out)
			}
			delete(fields, "target")
			task, _ := p.create(t, fields)
			p.silent(t, task.ID, "the creation")
			_, out = p.do(t, "GET", "/api/tasks/"+task.ID+"/target", "")
			filled("waiting task", out)
			if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"target":"`+shop+`"}`); code != 409 || fmt.Sprint(out["reasons"]) != map[string]string{"restriction": "[restriction]", "excluded": "[excluded]"}[c.name] {
				t.Fatalf("a start without the warning: %d %v", code, out)
			}
			code, out = p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"target":"`+shop+`","warning_shown":true}`)
			if c.name == "excluded" {
				if code != 409 {
					t.Fatalf("the warning is no confirmation for an excluded host: %d %v", code, out)
				}
				p.silent(t, task.ID, "the refused starts")
				return
			}
			if log := p.activity(t, task); code != 200 || !strings.Contains(log, "Target "+shop+" chosen by ") || !strings.Contains(log, "Warning shown: ") || !strings.Contains(log, "A restriction stands near "+shop+" in the text of the task. Check that") {
				t.Fatalf("start with the warning: %d %v, activity %s", code, out, log)
			}
		})
	}
}

func TestOnlyDomainOfACompanyIsOffered(t *testing.T) {
	for _, c := range []struct {
		domains, cidrs []string
		want           int
	}{
		{[]string{"example.com"}, nil, 1}, {[]string{"example.com", "example.net"}, nil, 0}, {[]string{"example.com"}, []string{"192.0.2.0/24"}, 0}, {nil, []string{"192.0.2.0/24"}, 0},
	} {
		if got := onlyDomain(c.domains, c.cidrs); len(got) != c.want || c.want == 1 && got[0].Target != "https://example.com" {
			t.Errorf("%v %v: %v", c.domains, c.cidrs, got)
		}
	}
}

// A block rule stops the target in every form of the rule.
func TestBlockRuleForms(t *testing.T) {
	s := &Server{}
	for _, c := range []struct{ kind, pattern string }{
		{"exact_url", docsURL}, {"exact_url", docsURL + "/"}, {"exact_url", docsURL + ":443"}, {"exact_url", docsURL + ":443/"}, {"fuzzy_url", "docs.example.org/"}, {"fuzzy_url", "docs.example.org"},
		{"exact_domain", "docs.example.org"}, {"domain_suffix", "example.org"}, {"fuzzy_domain", "docs"},
	} {
		block := []db.AssetInterceptRule{{ID: 1, Enabled: true, Action: "block", Kind: c.kind, Pattern: c.pattern}}
		for _, target := range []string{docsURL, docsURL + ":443", docsURL + "/"} {
			if s.blockedByRules("docs.example.org", target, block) == nil {
				t.Errorf("%s %s does not stop %s", c.kind, c.pattern, target)
			}
		}
		if s.blockedByRules("shop.example.com", shopURL, block) != nil {
			t.Errorf("%s %s stops the shop", c.kind, c.pattern)
		}
	}
	for _, c := range []struct{ kind, pattern string }{{"exact_ip", "10.0.0.5"}, {"cidr", "10.0.0.0/24"}, {"exact_url", "http://10.0.0.5"}, {"exact_url", "http://10.0.0.5:80/"}} {
		if s.blockedByRules("10.0.0.5", "http://10.0.0.5:80", []db.AssetInterceptRule{{ID: 1, Enabled: true, Action: "block", Kind: c.kind, Pattern: c.pattern}}) == nil {
			t.Errorf("%s %s does not stop the address", c.kind, c.pattern)
		}
	}
}
