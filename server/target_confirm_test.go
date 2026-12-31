package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

const proofs = "\n\nReport every finding with a proof that the developers of the shop can repeat, and say how to repair it."

func (p *waitPanel) post(t *testing.T, path string, fields map[string]any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(fields)
	code, out := p.do(t, "POST", path, string(raw))
	if id, _ := out["id"].(string); code == 201 && path == "/api/tasks" {
		n, _ := strconv.ParseInt(id, 10, 64)
		p.tasks = append(p.tasks, n)
	}
	return code, out
}

// The form shows the target and the lines that may speak against it, and "Create" confirms
// what was shown: not a text that was changed since, and not a host that the text excludes.
func TestShownTargetIsConfirmedByTheStart(t *testing.T) {
	for _, c := range []struct {
		name, description, goal, lines string
		fill                           string
		reasons                        string // of the second confirmation
	}{
		{"one host", "Shop", "Find vulnerabilities in {S}.", "", shopURL, "[]"},
		{"a restriction", "Shop", "ทดสอบ {S} ห้ามลบข้อมูล", "ทดสอบ {S} ห้ามลบข้อมูล", shopURL, "[]"},
		{"a note that is about nothing named", "Shop", "Target: {S}\n\nThis is cancelled.\n\nOut of scope: {D}", "This is cancelled.|Out of scope: {D}|Target: {S}", "", "[]"},
		{"a refusal in another field", "Target: {S}\nOut of scope: {D}", "This is cancelled.", "Out of scope: {D}|This is cancelled.", shopURL, "[]"},
		{"a range in a form that no list has", "Shop", "Target: 10.0.0.5\nExclusions: 10.0.0.1 -- 10.0.0.9", "Exclusions: 10.0.0.1 -- 10.0.0.9", "http://10.0.0.5", "[]"},
		{"excluded", "Shop", "ห้ามทดสอบ {S}", "ห้ามทดสอบ {S}", shopURL, "[excluded]"},
		{"refused in another field", "Target: {S}", "do not test", "do not test", shopURL, "[excluded]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
			fields := map[string]any{"description": fill(c.description), "goal": fill(c.goal) + proofs, "llm_profile_ids": []int64{p.profile}}
			code, out := p.post(t, "/api/tasks/target-preview", fields)
			var lines []string
			for _, line := range out["lines"].([]any) {
				lines = append(lines, line.(string))
			}
			if code != 200 || out["fill"] != c.fill || strings.Join(lines, "|") != fill(c.lines) || c.fill != "" && fmt.Sprint(out["reasons"]) != c.reasons {
				t.Fatalf("preview: %d %v", code, out)
			}
			if c.fill == "" {
				return
			}
			fields["target"], fields["target_shown"] = c.fill, out["target_shown"]
			goal := fields["goal"]
			fields["goal"] = goal.(string) + " Use " + docsURL + "."
			if code, out := p.post(t, "/api/tasks", fields); code != 409 || out["code"] != "target_changed" {
				t.Fatalf("a text that was changed: %d %v", code, out)
			}
			fields["goal"] = goal
			fields["intercept_rules"] = []map[string]any{{"enabled": true, "action": "allow", "kind": "domain_suffix", "pattern": "example.com"}}
			if code, out := p.post(t, "/api/tasks", fields); code != 409 || out["code"] != "target_changed" {
				t.Fatalf("a rule that was added: %d %v", code, out)
			}
			delete(fields, "intercept_rules")
			if c.reasons != "[]" {
				if code, out := p.post(t, "/api/tasks", fields); code != 409 || out["code"] != "target_confirm" || fmt.Sprint(out["reasons"]) != c.reasons {
					t.Fatalf("without the second confirmation: %d %v", code, out)
				}
				fields["confirm_target"] = true
			}
			task, out := p.create(t, fields)
			if out["awaiting_target"] == true || traces(t, p.m.pg, task.ID, hostOf(c.fill), "assets") == 0 || traces(t, p.m.pg, task.ID, "docs.example.org", "assets") != 0 {
				t.Fatalf("created: %v", out)
			}
			log := p.activity(t, task)
			if !strings.Contains(log, "Target "+c.fill+" chosen by ") || len(lines) > 0 && !strings.Contains(log, "shown") || strings.Contains(log, "not shown") {
				t.Fatalf("activity: %s", log)
			}
			for _, line := range lines {
				if raw, _ := json.Marshal(line); !strings.Contains(log, strings.Trim(string(raw), `"`)) {
					t.Fatalf("the activity does not hold %q: %s", line, log)
				}
			}
		})
	}
}

// A person who empties the field starts nothing by the text.
func TestClearedTargetWaits(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	fields := map[string]any{"description": "Shop", "goal": "Find vulnerabilities in " + shopURL + "." + proofs}
	_, out := p.post(t, "/api/tasks/target-preview", fields)
	fields["target_shown"] = out["none_shown"]
	fields["llm_profile_ids"] = []int64{p.profile}
	code, out := p.post(t, "/api/tasks", fields)
	if code != 201 || out["awaiting_target"] != true {
		t.Fatalf("%d %v", code, out)
	}
	fields["target_shown"] = "old"
	if code, out := p.post(t, "/api/tasks", fields); code != 409 || out["code"] != "target_changed" {
		t.Fatalf("an old mark: %d %v", code, out)
	}
}

// Without the form a task starts by itself only when all fields together name one host and
// refuse nothing. A target in the request is taken, with the flag where a person would be
// asked again.
func TestStartWithoutTheForm(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	for _, c := range []struct{ name, description, goal string }{
		{"", "Shop", "Target: {S}\n\nThis is cancelled.\n\nOut of scope: docs.example.org"},
		{"", "Shop", "The first target is out of scope.\n\nTarget: {S}\n\nOut of scope: docs.example.org"},
		{"", "Target: {S}\nOut of scope: docs.example.org", "This is cancelled."},
		{"", "Target: {S}", "do not test"},
		{"do not test", "Shop", "Target: {S}"},
		{"docs.example.org", "Shop", "Target: {S}"},
		{"", "Shop", "เป้าหมาย: {S} และทุก subdomain ของ example.com (asset อื่นที่เจอระหว่าง recon จดใน ledger ว่า out-of-scope ห้ามทดสอบ)"},
		{"", "Shop", "เป้าหมาย: {S}\n\nใช้ docs.example.org แทน (ยกเลิกเป้าหมายข้างต้น)"},
		{"", "Shop", "Target: {S}\n\nOut of scope: shop[.]example[.]com"},
		{"", "Shop", "Target: 10.0.0.5\nOut of scope: 10.0.0.0 /24"},
		{"", "Shop", "Target: 10.0.0.5, not 10.0.0.1 and up"},
		{"", "Shop", "Target: {S}\nExclusions: any host below example.com"},
		{"", "Shop", "Targets: {D}, {S}"},
	} {
		task, out := p.create(t, map[string]any{"name": c.name, "description": fill(c.description), "goal": fill(c.goal) + proofs})
		if out["awaiting_target"] != true || traces(t, p.m.pg, task.ID, "example", "assets") != 0 {
			t.Errorf("%q, %q, %q starts by itself: %v", c.name, c.description, c.goal, out)
		}
	}
	task, out := p.create(t, map[string]any{"goal": "Target: " + shopURL + "\nNo DoS." + proofs, "target": shopURL})
	if out["awaiting_target"] == true || !strings.Contains(p.activity(t, task), "not shown (the target came with the request)") {
		t.Fatalf("a target in the request: %v, %s", out, p.activity(t, task))
	}
	fields := map[string]any{"description": "Shop", "goal": "Targets: " + docsURL + ", " + shopURL + ".\nNote: the first one is out of scope." + proofs, "target": docsURL, "llm_profile_ids": []int64{p.profile}}
	if code, out := p.post(t, "/api/tasks", fields); code != 409 || out["code"] != "target_confirm" || !strings.Contains(fmt.Sprint(out["error"]), "docs.example.org") || !strings.Contains(fmt.Sprint(out["lines"]), "the first one is out of scope") {
		t.Fatalf("without the flag: %d %v", code, out)
	}
}

// A linked task gives its root when the new text speaks of no other host and refuses nothing.
func TestSourceTaskGivesItsTarget(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	source := func(host string) string {
		task, _ := p.create(t, map[string]any{"goal": "Targets: shop.example.com, docs.example.org" + proofs, "target": host})
		return task.ID
	}
	shop, docs := source("shop.example.com"), source("docs.example.org")
	for _, c := range []struct {
		name, goal string
		sources    []string
		root, fill string
	}{
		{"no host", noTargetGoal, []string{shop}, "shop.example.com", ""},
		{"the same host", "Look at shop.example.com again." + proofs, []string{shop}, "shop.example.com", ""},
		{"another host", "Look at docs.example.org." + proofs, []string{shop}, "", docsURL},
		{"a refusal", noTargetGoal + " No DoS.", []string{shop}, "", shopURL},
		{"two sources", noTargetGoal, []string{shop, docs}, "", ""},
	} {
		fields := map[string]any{"goal": c.goal, "source_task_ids": c.sources}
		_, preview := p.post(t, "/api/tasks/target-preview", fields)
		task, out := p.create(t, fields)
		if (out["awaiting_target"] == true) != (c.root == "") || c.root != "" && traces(t, p.m.pg, task.ID, c.root, "assets") == 0 || c.root == "" && preview["fill"] != c.fill {
			t.Errorf("%s: %v, preview %v", c.name, out, preview)
		}
		if c.root != "" && !strings.Contains(p.activity(t, task), "No person confirmed it") {
			t.Errorf("%s: activity %s", c.name, p.activity(t, task))
		}
	}
}

// An agent cannot confirm a target. Its task starts on the target or in the scope that a
// person confirmed for the task of the agent, and waits in every other case.
func TestSpawnedTaskStaysInsideTheConfirmation(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	spawn := func(parent *Task, fields map[string]any) (*Task, string) {
		t.Helper()
		ctx := t.Context()
		if parent != nil {
			ctx = intercept.WithTargetScope(intercept.WithTaskContext(context.Background(), parent.ID, "planner", nil), parent.targetScope(time.Minute))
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
		id, _, _ := strings.Cut(strings.TrimPrefix(res.Flatten(), "task created: "), "\n")
		n, _ := strconv.ParseInt(id, 10, 64)
		p.tasks = append(p.tasks, n)
		task, ok := p.m.Task(id)
		if !ok {
			t.Fatalf("no task: %s", res.Flatten())
		}
		return task, res.Flatten()
	}
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	company, _, _, _, _, err := p.m.pg.Companies().CreateCompanyWithScope("Spawn-"+suffix, "", []db.ScopeInput{{Kind: "domain", Value: "example.com"}}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		dropRow(t, func(d *db.DB) error { _, err := d.Exec(`DELETE FROM companies WHERE id=$1`, company); return err })
	})
	confirmed, _ := p.create(t, map[string]any{"target": shopURL})
	byText, _ := p.create(t, map[string]any{"goal": "Find vulnerabilities in " + shopURL + "." + proofs})
	inScope, out := p.create(t, map[string]any{"goal": "Find vulnerabilities in " + shopURL + ". Never test docs.example.com." + proofs, "target": shopURL, "confirm_target": true, "company_ids": []int64{company}})
	if out["awaiting_target"] == true || byText.awaitsTarget() {
		t.Fatalf("the parents wait: %v", out)
	}
	const other = "Look at http://192.0.2.7 for the same hole."
	for _, c := range []struct {
		name   string
		parent *Task
		fields map[string]any
		root   string // "" = it waits
	}{
		{"no host", confirmed, map[string]any{"goal": noTargetGoal}, "shop.example.com"},
		{"the target", confirmed, map[string]any{"goal": "Look for SQL injection in https://shop.example.com/login."}, "shop.example.com"},
		{"another host", confirmed, map[string]any{"goal": other}, ""},
		{"two hosts", confirmed, map[string]any{"goal": "Compare shop.example.com and api.example.com."}, ""},
		{"a refusal", confirmed, map[string]any{"goal": "Test shop.example.com, but no brute force."}, ""},
		{"the marker", confirmed, map[string]any{"goal": "[targetless] " + other}, ""},
		{"start_without_target", confirmed, map[string]any{"goal": other, "start_without_target": true}, ""},
		{"a confirmation of the agent", confirmed, map[string]any{"goal": other, "target": "http://192.0.2.7", "confirm_target": true}, ""},
		{"the parent took its host from the text", byText, map[string]any{"goal": "Look for SQL injection in https://shop.example.com/login."}, ""},
		{"the parent took its host from the text, no host", byText, map[string]any{"goal": noTargetGoal}, ""},
		{"in the scope", inScope, map[string]any{"goal": "Look at https://api.example.com for the same hole."}, "api.example.com"},
		{"in the scope, but excluded in the text of the parent", inScope, map[string]any{"goal": "Look at https://docs.example.com for the same hole."}, ""},
		{"outside the scope", inScope, map[string]any{"goal": other}, ""},
		{"a chat", nil, map[string]any{"goal": "Look for SQL injection in https://shop.example.com/login."}, ""},
		{"a chat that names a parent", nil, map[string]any{"goal": noTargetGoal, "parent_ref": confirmed.ID, "source_task_ids": []string{confirmed.ID}}, ""},
	} {
		task, answer := spawn(c.parent, c.fields)
		if c.root == "" {
			if !task.awaitsTarget() || !strings.Contains(answer, "It does not run yet.") || traces(t, p.m.pg, task.ID, "", "assets") != 0 {
				t.Errorf("%s: starts: %s", c.name, answer)
			}
			continue
		}
		if task.awaitsTarget() || traces(t, p.m.pg, task.ID, c.root, "assets") == 0 || !strings.Contains(p.activity(t, task), "inside what a person confirmed") {
			t.Errorf("%s: %s, activity %s", c.name, answer, p.activity(t, task))
		}
	}
	// The task of an agent hands on what the person confirmed, no more.
	child, _ := spawn(confirmed, map[string]any{"goal": noTargetGoal})
	if grandchild, answer := spawn(child, map[string]any{"goal": noTargetGoal}); grandchild.awaitsTarget() || traces(t, p.m.pg, grandchild.ID, "shop.example.com", "assets") == 0 {
		t.Errorf("a task of the child: %s", answer)
	}
	if schema, _ := json.Marshal(p.s.toolSpawnTask().InputSchema()); slices.ContainsFunc([]string{"start_without_target", "confirm_target"}, func(s string) bool { return strings.Contains(string(schema), s) }) {
		t.Errorf("the tool offers a confirmation to the agent: %s", schema)
	}
}
