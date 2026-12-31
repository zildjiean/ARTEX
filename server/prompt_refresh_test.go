package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestPlannerDefaultHasTheFirstRequestRule(t *testing.T) {
	if !strings.Contains(defaultPrompts()["planner"], firstRequestRule) {
		t.Error("the default planner prompt lacks the sentence about the first request")
	}
}

// A start gives every agent whose prompt nobody edited the current default as a new
// version. A prompt that a person saved stays, whatever its text and whatever the flags of
// earlier versions say, and the log names it.
func TestPromptRefresh(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	start := func() string { // a start of the server, returns what it logged about prompts
		t.Helper()
		var logged bytes.Buffer
		prev := log.Writer()
		log.SetOutput(&logged)
		ctx, cancel := context.WithCancel(context.Background())
		s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
		stopTestServer(t, s, cancel)
		log.SetOutput(prev)
		var lines []string
		for line := range strings.Lines(logged.String()) {
			if strings.Contains(line, "[prompts]") {
				lines = append(lines, line)
			}
		}
		return strings.Join(lines, "")
	}
	start()
	defaults := defaultPrompts()
	keys := slices.Sorted(maps.Keys(defaults))
	ids := map[string]int64{}
	for _, key := range keys {
		a, err := m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatal(key, a, err)
		}
		before, err := m.pg.CurrentPrompt(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		ids[key] = a.ID
		t.Cleanup(func() { _, _ = m.pg.SavePrompt(a.ID, before, "restore test fixture", "system") })
	}

	const keptLine = "are kept: "
	for _, c := range []struct {
		name, by  string
		text      func(def string) string
		refreshed bool
		listed    bool
	}{
		{"earlier default", "system", func(string) string { return "The default prompt of an earlier build." }, true, false},
		{"current default", "system", func(def string) string { return def }, false, false},
		{"edited", "ui", func(string) string { return "The default prompt of an earlier build.\nMy rule." }, false, true},
		{"current default with an edit", "ui", func(def string) string { return def + "\nMy rule." }, false, true},
		{"current default saved by a person", "ui", func(def string) string { return def }, false, false},
		{"nobody knows who wrote it", "", func(string) string { return "Another prompt" }, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			// As on a database of an earlier version: no flag of a later one is set.
			if _, err := m.pg.Exec(`DELETE FROM settings WHERE key ~ '_prompt_.*v[0-9]+$'`); err != nil {
				t.Fatal(err)
			}
			versions := map[string]int{}
			for _, key := range keys {
				if versions[key], err = m.pg.SavePrompt(ids[key], c.text(defaults[key]), "test", c.by); err != nil {
					t.Fatal(err)
				}
			}
			for n := range 2 { // the second start has nothing to do
				got := start()
				listed := got[strings.Index(got, keptLine)+1:]
				for _, key := range keys {
					want, version := c.text(defaults[key]), versions[key]
					if c.refreshed {
						want, version = defaults[key], version+1
					}
					all, err := m.pg.ListPromptVersions(ids[key])
					if err != nil {
						t.Fatal(err)
					}
					if text, _ := m.pg.CurrentPrompt(ids[key]); text != want || all[0].Version != version {
						t.Errorf("start %d, %s: version %d, want %d; right text: %v", n+1, key, all[0].Version, version, text == want)
					}
					if c.refreshed && all[1].Template != c.text(defaults[key]) {
						t.Errorf("%s: the former prompt is not in the history", key)
					}
					if said := strings.Contains(got, "] "+key+" prompt: nobody had edited"); said != (c.refreshed && n == 0) {
						t.Errorf("start %d, %s: the log says refreshed: %v", n+1, key, said)
					}
					if said := strings.Contains(got, keptLine) && strings.Contains(listed, key); said != c.listed {
						t.Errorf("start %d, %s: the log says kept: %v, want %v: %s", n+1, key, said, c.listed, got)
					}
				}
			}
		})
	}
}

// The editor gets the built-in default beside an edited prompt, for every agent that has
// one. Reading it changes nothing; "Restore default" works for the same agents.
func TestPromptDefaultInTheEditor(t *testing.T) {
	g := newGateServer(t)
	for key, def := range defaultPrompts() {
		a, err := g.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatal(key, a, err)
		}
		before, err := g.m.pg.CurrentPrompt(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = g.m.pg.SavePrompt(a.ID, before, "restore test fixture", "system") })
		edited := def + "\nMy rule."
		version, err := g.m.pg.SavePrompt(a.ID, edited, "test", "ui")
		if err != nil {
			t.Fatal(err)
		}
		code, out := g.do(t, "GET", "/api/agents/"+key, "")
		if code != 200 || out["prompt"] != edited || out["prompt_default"] != def {
			t.Errorf("%s: %d, right prompt: %v, right default: %v", key, code, out["prompt"] == edited, out["prompt_default"] == def)
		}
		if all, err := g.m.pg.ListPromptVersions(a.ID); err != nil || all[0].Version != version {
			t.Errorf("%s: reading made version %d, %v", key, all[0].Version, err)
		}
		if code, out := g.do(t, "POST", "/api/agents/"+key+"/prompt/reset", "{}"); code != 200 {
			t.Errorf("%s: restore: %d %v", key, code, out)
		}
		if text, _ := g.m.pg.CurrentPrompt(a.ID); text != def {
			t.Errorf("%s: the default was not restored", key)
		}
	}
}

// The description and the goal are separate lines: a rule at the end of the
// description does not swallow the label at the start of the goal.
func TestDescriptionAndGoalAreSeparateLines(t *testing.T) {
	g := newGateServer(t)
	in := map[string]any{"description": "Report in English", "goal": "Target https://shop.example.com\nFind every vulnerability of the shop and prove each one with a request and its response."}
	body, _ := json.Marshal(in)
	code, out := g.do(t, "POST", "/api/tasks", string(body))
	created, _ := out["id"].(string)
	if code != 201 || created == "" {
		t.Fatalf("create: %d %v", code, out)
	}
	g.cleanupTask(t, created)
	if choice, _ := out["target_choice"].(map[string]any); choice["fill"] != "https://shop.example.com" {
		t.Errorf("the target of the text: %v", out)
	}
	parent := g.newTask(t, db.TaskCreateOptions{Launch: db.TaskLaunchOptions{TaskStartTarget: db.TaskStartTarget{StartTarget: "https://shop.example.com", TargetConfirmed: true}}})
	parent.Goal = "Test https://shop.example.com"
	caller := intercept.WithTargetScope(context.Background(), parent.targetScope(time.Minute))
	res, err := g.s.toolSpawnTask().Call(caller, body, nil)
	if err != nil || res.IsError {
		t.Fatalf("spawn_task: %v %s", err, res.Flatten())
	}
	spawned := strings.TrimSpace(strings.TrimPrefix(res.Flatten(), "task created:"))
	g.cleanupTask(t, spawned)
	if traces(t, g.m.pg, spawned, "shop.example.com", "assets") == 0 {
		t.Errorf("task %s has no root asset", spawned)
	}
}
