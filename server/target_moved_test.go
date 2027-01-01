package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// After a person moves a task to another host, its agents start nothing on the old one and
// nothing on the new one. The task itself goes on, also after a pause and a restart.
func TestMovedTaskStartsNoFurtherTask(t *testing.T) {
	const oldHost, newHost = "10.0.0.5", "10.0.0.77"
	children := map[string]string{"no host": noTargetGoal, "the old host": "Look for SQL injection in http://10.0.0.5/login.", "the new host": "Look for SQL injection in http://10.0.0.77/login."}
	for _, c := range []struct {
		name    string
		fields  map[string]any
		oldName string // as the operator names the old host
	}{
		{"in the name", map[string]any{"name": "Web test of 10.0.0.5"}, oldHost},
		{"in the description", map[string]any{"description": "Web test of 10.0.0.5"}, oldHost},
		{"in both", map[string]any{"name": "Shop on 10.0.0.5", "description": "Web test of 10.0.0.5"}, oldHost},
		{"in the goal", map[string]any{"goal": "Find vulnerabilities in http://10.0.0.5." + proofs}, oldHost},
		{"under another name", map[string]any{"description": "Web test of 10.0.0.5"}, "shop.example.com"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			model := newStartModel(t, "")
			p := newWaitPanel(t, dir, 0, model)
			c.fields["target"] = "http://" + oldHost
			parent, _ := p.create(t, c.fields)
			child, answer := p.spawn(t, parent, "planner", map[string]any{"goal": children["no host"]})
			if parent.awaitsTarget() || child.awaitsTarget() {
				t.Fatalf("before the move: %s", answer)
			}
			if code, out := p.do(t, "POST", "/api/tasks/"+parent.ID+"/retarget", fmt.Sprintf(`{"old_host":%q,"new_base_url":"http://%s"}`, c.oldName, newHost)); code != 200 {
				t.Fatalf("move: %d %v", code, out)
			}
			wait := func(when string) {
				t.Helper()
				for name, goal := range children {
					for _, caller := range []string{parent.ID, child.ID} {
						by, ok := p.m.Task(caller)
						if !ok {
							t.Fatalf("%s: no task %s", when, caller)
						}
						if task, answer := p.spawn(t, by, "planner", map[string]any{"goal": goal}); !task.awaitsTarget() || traces(t, p.m.pg, task.ID, "", "assets") != 0 {
							t.Errorf("%s, %s from task %s: %s", when, name, caller, answer)
						}
					}
				}
				linked, out := p.create(t, map[string]any{"source_task_ids": []string{parent.ID}})
				if raw, _ := json.Marshal(out); !linked.awaitsTarget() || strings.Contains(string(raw), "http://"+oldHost) {
					t.Errorf("%s: a linked task is offered the old host: %s", when, raw)
				}
			}
			goesOn := func(when string) {
				t.Helper()
				task, ok := p.m.Task(parent.ID)
				if !ok || task.awaitsTarget() || task.lifecycleSnapshot().Paused {
					t.Fatalf("%s: the moved task does not go on", when)
				}
			}
			wait("after the move")
			goesOn("after the move")
			for _, action := range []string{"pause", "resume"} {
				if code, out := p.do(t, "POST", "/api/tasks/"+parent.ID+"/control", `{"action":"`+action+`"}`); code != 200 {
					t.Fatalf("%s: %d %v", action, code, out)
				}
			}
			goesOn("after resume")
			p.stop()
			p = newWaitPanel(t, dir, p.profile, model)
			goesOn("after a restart")
			wait("after a restart")
		})
	}
}

// A confirmed host that is blocked or taken out of the scope is confirmed no more, also when
// that is taken back later. What is about another host changes nothing.
func TestHostTakenOutIsConfirmedNoMore(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	d, assets := p.m.pg, p.m.Assets()
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	company := func(t *testing.T) int64 {
		id, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Moved-"+strconv.FormatInt(time.Now().UnixNano(), 36), "", []db.ScopeInput{{Kind: "domain", Value: "example.com"}}, "test", true)
		must(t, err)
		t.Cleanup(func() {
			dropRow(t, func(d *db.DB) error { _, err := d.Exec(`DELETE FROM companies WHERE id=$1`, id); return err })
		})
		return id
	}
	allow := []map[string]any{{"enabled": true, "action": "allow", "kind": "exact_domain", "pattern": "shop.example.com"}}
	rule := func(t *testing.T, id int64) db.AssetInterceptRule {
		rules, err := assets.ListTaskInterceptRules(id)
		must(t, err)
		if len(rules) != 1 {
			t.Fatalf("rules %v", rules)
		}
		return rules[0]
	}
	scope := func(t *testing.T, id int64, kind, value string) {
		_, err := assets.AddOperatorScope(id, kind, value, "test")
		must(t, err)
		rows, err := assets.ListTaskScope(id)
		must(t, err)
		deleted := false
		for _, row := range rows {
			if row.Domain == value {
				deleted, err = assets.DeleteTaskScope(id, row.ID)
				must(t, err)
			}
		}
		if !deleted {
			t.Fatalf("no scope row: %+v", rows)
		}
	}
	for _, c := range []struct {
		name   string
		fields map[string]any
		change func(t *testing.T, id int64)
		stays  bool
	}{
		{"block rule, deleted again", nil, func(t *testing.T, id int64) {
			r, err := assets.CreateTaskInterceptRule(id, "block", "domain_suffix", "example.com", "", true)
			must(t, err)
			_, err = assets.DeleteTaskInterceptRule(id, r.ID)
			must(t, err)
		}, false},
		{"block rule, switched on and off", nil, func(t *testing.T, id int64) {
			r, err := assets.CreateTaskInterceptRule(id, "block", "exact_url", shopURL+"/admin", "", false)
			must(t, err)
			must(t, assets.ToggleTaskInterceptRule(id, r.ID, true))
			must(t, assets.ToggleTaskInterceptRule(id, r.ID, false))
		}, false},
		{"global block rule, deleted again", nil, func(t *testing.T, id int64) {
			r, err := d.CreateAssetInterceptRule("exact_domain", "shop.example.com", "", true)
			must(t, err)
			must(t, d.DeleteAssetInterceptRule(r.ID))
		}, false},
		{"global block rule, changed", nil, func(t *testing.T, id int64) {
			r, err := d.CreateAssetInterceptRule("exact_domain", "pay.example.com", "", false)
			must(t, err)
			_, err = d.UpdateAssetInterceptRule(r.ID, "exact_domain", "shop.example.com", "", true)
			must(t, err)
			must(t, d.DeleteAssetInterceptRule(r.ID))
		}, false},
		{"allow rule deleted", map[string]any{"intercept_rules": allow}, func(t *testing.T, id int64) {
			_, err := assets.DeleteTaskInterceptRule(id, rule(t, id).ID)
			must(t, err)
		}, false},
		{"allow rule switched off", map[string]any{"intercept_rules": allow}, func(t *testing.T, id int64) {
			must(t, assets.ToggleTaskInterceptRule(id, rule(t, id).ID, false))
		}, false},
		{"allow rule moved", map[string]any{"intercept_rules": allow}, func(t *testing.T, id int64) {
			_, err := assets.UpdateTaskInterceptRule(id, rule(t, id).ID, "allow", "exact_domain", "pay.example.com", "", true)
			must(t, err)
		}, false},
		{"scope row", nil, func(t *testing.T, id int64) { scope(t, id, "subdomain", "shop.example.com") }, false},
		{"scope row of the domain", nil, func(t *testing.T, id int64) { scope(t, id, "root_domain", "example.com") }, false},
		{"company deleted", map[string]any{"company": true}, func(t *testing.T, id int64) {
			ids, err := d.TaskCompanyIDs(id)
			must(t, err)
			for _, c := range ids {
				must(t, d.Companies().DeleteCompany(c))
			}
		}, false},
		{"another company deleted", nil, func(t *testing.T, id int64) { must(t, d.Companies().DeleteCompany(company(t))) }, true},
		{"block rule for another host", nil, func(t *testing.T, id int64) {
			_, err := assets.CreateTaskInterceptRule(id, "block", "exact_domain", "pay.example.com", "", true)
			must(t, err)
		}, true},
		{"note of the allow rule", map[string]any{"intercept_rules": allow}, func(t *testing.T, id int64) {
			_, err := assets.UpdateTaskInterceptRule(id, rule(t, id).ID, "allow", "exact_domain", "shop.example.com", "agreed", true)
			must(t, err)
		}, true},
		{"scope row of another host", nil, func(t *testing.T, id int64) { scope(t, id, "subdomain", "pay.example.com") }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			fields := map[string]any{"target": shopURL, "description": "Test of shop.example.com"}
			for k, v := range c.fields {
				fields[k] = v
			}
			if fields["company"] == true {
				delete(fields, "company")
				fields["company_ids"] = []int64{company(t)}
			}
			parent, _ := p.create(t, fields)
			child := map[string]any{"goal": noTargetGoal}
			if task, answer := p.spawn(t, parent, "planner", child); task.awaitsTarget() {
				t.Fatalf("before: %s", answer)
			}
			n, _ := parseTaskID(parent.ID)
			c.change(t, n)
			if task, answer := p.spawn(t, parent, "planner", child); task.awaitsTarget() == c.stays {
				t.Errorf("after: %s", answer)
			}
			if parent.awaitsTarget() || parent.lifecycleSnapshot().Paused {
				t.Error("the task itself does not go on")
			}
		})
	}
}

// What changed while a task was in the archive is not known, so a restored task gives its
// agents no confirmed target. It still offers its target to a person.
func TestRestoredTaskHasNoConfirmedTarget(t *testing.T) {
	g := newGateServer(t)
	var opts db.TaskCreateOptions
	opts.Launch.TaskStartTarget = db.TaskStartTarget{StartTarget: shopURL, TargetConfirmed: true}
	task := g.newTask(t, opts)
	launch, err := task.Store.LaunchOptions(t.Context())
	if err != nil || !launch.TargetConfirmed {
		t.Fatalf("%+v %v", launch, err)
	}
	n, _ := parseTaskID(task.ID)
	d := g.m.pg
	step := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err = d.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, n)
	step(err)
	archive, err := d.QueueTaskArchive(n)
	step(err)
	_, err = d.ClaimTaskArchiveJob(t.Context())
	step(err)
	snapshot, err := d.SnapshotTaskArchive(n)
	step(err)
	step(d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/target-moved-test.tar.zst", "fixture", 1, 1))
	_, err = d.QueueTaskArchiveRestore(archive.ID)
	step(err)
	_, err = d.ClaimTaskArchiveJob(t.Context())
	step(err)
	_, err = d.RestoreTaskArchive(archive.ID, snapshot, 0)
	step(err)
	launch, err = task.Store.LaunchOptions(t.Context())
	if err != nil || launch.TargetConfirmed || launch.StartTarget != shopURL {
		t.Fatalf("restored: %+v %v", launch, err)
	}
}
