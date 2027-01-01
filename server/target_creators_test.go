package server

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

const payURL = "https://pay.example.com"

// What a task refuses counts for every task that its agents led to, over the whole chain, like
// the text of that task itself: the same mark, the same second confirmation. It stays known
// when a task of the chain is deleted or archived, in any order.
func TestRefusalOfACreatorCounts(t *testing.T) {
	g := newGateServer(t)
	d := g.m.pg
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	remove := func(t *testing.T, id int64) {
		t.Helper()
		_, err := g.m.DeleteTask(fmt.Sprint(id), DeleteTaskOptions{})
		must(err)
	}
	type archived struct {
		id       int64
		snapshot *db.TaskArchiveSnapshot
	}
	archive := func(t *testing.T, id int64) archived {
		t.Helper()
		_, err := d.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, id)
		must(err)
		a, err := d.QueueTaskArchive(id)
		must(err)
		_, err = d.ClaimTaskArchiveJob(t.Context())
		must(err)
		snapshot, err := d.SnapshotTaskArchive(id)
		must(err)
		must(d.CompleteTaskArchive(a.ID, snapshot, "/tmp/target-creators-test.tar.zst", "fixture", 1, 1))
		return archived{a.ID, snapshot}
	}
	restore := func(t *testing.T, a archived) {
		t.Helper()
		_, err := d.QueueTaskArchiveRestore(a.id)
		must(err)
		_, err = d.ClaimTaskArchiveJob(t.Context())
		must(err)
		_, err = d.RestoreTaskArchive(a.id, a.snapshot, 0)
		must(err)
	}
	for _, c := range []struct {
		name, goal, constraint, added string
		reasons                       string
		excluded                      bool
	}{
		{"first text", "Test shop.example.com. Do not test pay.example.com.", "", "", "[excluded]", true},
		{"first text, a wildcard", "Target: " + shopURL + "\nOut of scope: *.example.com except shop.example.com", "", "", "[excluded]", true},
		{"constraint", "Test shop.example.com.", "Do not test pay.example.com.", "", "[excluded creator_note]", true},
		{"goal", "Test shop.example.com.", "", "pay.example.com is out of scope.", "[excluded creator_note]", true},
		{"unknown words", "Test shop.example.com.", "", "หมดสัญญา pay.example.com แล้ว", "[creator_note]", false},
		{"another restriction", "Test shop.example.com. Do not delete data.", "", "", "[restricted]", false},
		{"no restriction", "Test shop.example.com.", "", "", "[]", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			// root -> middle -> task; the task waits for a person.
			newTask := func(goal string, by int64, waits bool) int64 {
				t.Helper()
				opts := db.TaskCreateOptions{AwaitTarget: waits}
				opts.Launch.CreatedByTask = by
				task, err := g.m.CreateTaskWithOptions("Part of the test", goal, opts)
				must(err)
				g.cleanupTask(t, task.ID)
				id, _ := parseTaskID(task.ID)
				return id
			}
			chain := func(t *testing.T) (root, middle, last int64) {
				t.Helper()
				root = newTask(c.goal, 0, false)
				middle = newTask("Look for SQL injection.", root, false)
				last = newTask("Look at "+payURL+" for the same hole.", middle, true)
				task, _ := g.m.Task(fmt.Sprint(root))
				if c.constraint != "" {
					_, err := task.Store.AddConstraint("deny", c.constraint, "human")
					must(err)
				}
				if c.added != "" {
					_, err := task.Store.AddGoal(map[string]any{"text": c.added}, "human")
					must(err)
				}
				return root, middle, last
			}
			check := func(t *testing.T, root, last int64, after string) {
				t.Helper()
				path := fmt.Sprintf("/api/tasks/%d/target", last)
				_, out := g.do(t, "GET", path, "")
				hosts, _ := out["suggestions"].([]any)
				if len(hosts) != 1 {
					t.Fatalf("%s: offers %v", after, out)
				}
				// The copies are for this page alone, not for who reads the nodes.
				for _, view := range []string{"graph", "nodes"} {
					code, out := g.do(t, "GET", fmt.Sprintf("/api/exploration/%s?task=%d", view, last), "")
					if raw, _ := json.Marshal(out); code != 200 || !strings.Contains(string(raw), "created_by_task") || strings.Contains(string(raw), "creators") {
						t.Errorf("%s: %s: %d %s", after, view, code, raw)
					}
				}
				if marked := hosts[0].(map[string]any)["excluded"] == true; marked != c.excluded || (out["fill"] == "") != c.excluded {
					t.Errorf("%s: mark %v, fills %v", after, hosts, out["fill"])
				}
				code, out := g.do(t, "GET", path+"?target="+payURL, "")
				if c.reasons == "[]" {
					if code != 200 {
						t.Errorf("%s: %d %v", after, code, out)
					}
					return
				}
				if code != 409 || out["code"] != "target_confirm" || fmt.Sprint(out["reasons"]) != c.reasons {
					t.Errorf("%s: %d %v", after, code, out)
				}
				if word := c.constraint + c.added; word != "" {
					if lines, _ := out["lines"].([]any); !slices.Contains(lines, any(fmt.Sprintf("#%d: %s", root, word))) {
						t.Errorf("%s: lines %v", after, lines)
					}
				} else if c.excluded && !strings.Contains(fmt.Sprint(out["lines"]), fmt.Sprintf("#%d: ", root)) {
					t.Errorf("%s: lines %v", after, out["lines"])
				}
				if code, out := g.do(t, "POST", path, `{"target":"`+payURL+`"}`); code != 409 || out["code"] != "target_confirm" {
					t.Errorf("%s: starts with one click: %d %v", after, code, out)
				}
				if code, out := g.do(t, "GET", path+"?confirm_target=true&target="+payURL, ""); code != 200 {
					t.Errorf("%s: confirmed: %d %v", after, code, out)
				}
			}
			for name, change := range map[string]func(t *testing.T, root, middle int64){
				"nothing":                  func(*testing.T, int64, int64) {},
				"root deleted":             func(t *testing.T, root, _ int64) { remove(t, root) },
				"middle deleted":           func(t *testing.T, _, middle int64) { remove(t, middle) },
				"root, middle deleted":     func(t *testing.T, root, middle int64) { remove(t, root); remove(t, middle) },
				"middle, root deleted":     func(t *testing.T, root, middle int64) { remove(t, middle); remove(t, root) },
				"root archived":            func(t *testing.T, root, _ int64) { archive(t, root) },
				"middle, root archived":    func(t *testing.T, root, middle int64) { archive(t, middle); archive(t, root) },
				"middle back, root gone":   func(t *testing.T, root, middle int64) { a := archive(t, middle); remove(t, root); restore(t, a) },
				"root archived, then back": func(t *testing.T, root, _ int64) { restore(t, archive(t, root)) },
			} {
				root, middle, last := chain(t)
				change(t, root, middle)
				check(t, root, last, name)
			}
		})
	}

	// The waiting task itself was in the archive while its creator was deleted: nobody knows
	// what stood there, so a person confirms.
	var opts db.TaskCreateOptions
	root, err := g.m.CreateTaskWithOptions("Shop", "Test shop.example.com.", opts)
	must(err)
	rootID, _ := parseTaskID(root.ID)
	opts.AwaitTarget, opts.Launch.CreatedByTask = true, rootID
	task, err := g.m.CreateTaskWithOptions("Shop", "Look at "+payURL+" for the same hole.", opts)
	must(err)
	g.cleanupTask(t, task.ID)
	id, _ := parseTaskID(task.ID)
	a := archive(t, id)
	remove(t, rootID)
	restore(t, a)
	if code, out := g.do(t, "GET", "/api/tasks/"+task.ID+"/target?target="+payURL, ""); code != 409 || fmt.Sprint(out["reasons"]) != "[creator_lost]" {
		t.Errorf("lost: %d %v", code, out)
	}
}

// The same over a running panel: the task of an agent, and the change of a creator between
// the look and the click.
func TestSpawnedTaskShowsTheRefusalOfItsCreator(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	parent, _ := p.create(t, map[string]any{"target": shopURL})
	child, _ := p.spawn(t, parent, "planner", map[string]any{"goal": "Look for SQL injection in https://shop.example.com/login."})
	task, _ := p.spawn(t, child, "planner", map[string]any{"goal": "Look at " + payURL + " for the same hole."})
	if child.awaitsTarget() || !task.awaitsTarget() {
		t.Fatal("the wrong task waits")
	}
	path := "/api/tasks/" + task.ID + "/target"
	_, before := p.do(t, "GET", path, "")
	if before["fill"] != payURL || fmt.Sprint(before["reasons"]) != "[]" {
		t.Fatalf("before: %v", before)
	}
	if code, out := p.do(t, "POST", "/api/tasks/"+parent.ID+"/constraints", `{"kind":"deny","text":"Do not test pay.example.com."}`); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if code, out := p.post(t, path, map[string]any{"target": payURL, "target_shown": before["target_shown"], "confirm_target": true}); code != 409 || out["code"] != "target_changed" {
		t.Fatalf("the old mark: %d %v", code, out)
	}
	if code, out := p.do(t, "DELETE", "/api/tasks/"+parent.ID, ""); code != 200 {
		t.Fatalf("delete: %d %v", code, out)
	}
	code, out := p.post(t, path, map[string]any{"target": payURL})
	if code != 409 || fmt.Sprint(out["reasons"]) != "[excluded creator_note]" || !strings.Contains(fmt.Sprint(out["lines"]), "#"+parent.ID+": Do not test pay.example.com.") {
		t.Fatalf("one click: %d %v", code, out)
	}
	if code, out := p.post(t, path, map[string]any{"target": payURL, "target_shown": out["target_shown"], "confirm_target": true}); code != 200 {
		t.Fatalf("confirmed: %d %v", code, out)
	}
	if log := p.activity(t, task); !strings.Contains(log, "confirmed although the text of the task may exclude pay.example.com and goals or constraints were added to task #"+parent.ID) {
		t.Errorf("activity %s", log)
	}
}
