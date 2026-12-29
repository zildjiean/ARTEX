package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// The defaults of this build. When one changes, put its former sum into
// shippedPrompts and the new one here; else databases keep the old text.
func TestDefaultPromptSums(t *testing.T) {
	defaults := agent.BuiltinPromptSeeds()
	defaults["reporter"] = agent.ReporterDefaultPrompt
	defaults["retester"] = agent.RetesterDefaultPrompt
	for key, want := range map[string]string{
		"auto":      "0ebc29209d98a3d79d17d93ec613e52f2393dbff1b5d03abd158d99a0b9ea18b",
		"goals":     "cf51a95afa3b88aefb3ccf842fab84bcc3f0e4016c275a1bd2fcc86a88e31ad4",
		"mainagent": "df1221b3c91778b351945d9bc8ef36a8d46fcb3e1235ed74e75fafc8e8abbf17",
		"pentest":   "4d1468e0212389049ddeca46f2ed60516ad169888e4ed053d7f7e27e6bca6c2b",
		"planner":   "78b5f2dc74106bbff0dbe34a7ac880a88a2cd3421f162eee902d531837b1b6c3",
		"worker":    "ff3ecdf9ecc94ad5fb3e538ebd7e916d323b18a5f0ba6b39bb3c1f11b1f642ca",
		"reporter":  "93b8f52e170f2281765fd692765169755d3d300e3eca8bcccfa559e674650837",
		"retester":  "0a218222cb487d1a439f8ae3c790f7a0bdbbbe2c0068f0637b61d67d1d786c98",
	} {
		if got := fmt.Sprintf("%x", sha256.Sum256([]byte(defaults[key]))); got != want {
			t.Errorf("the default %s prompt changed: its sum is %s, not %s", key, got, want)
		}
		if shippedPrompts[key][want] {
			t.Errorf("the current default %s prompt is listed as an earlier one", key)
		}
	}
	if !strings.Contains(defaults["planner"], firstRequestRule) {
		t.Error("the default planner prompt lacks the sentence about the first request")
	}
}

// A start with an earlier default in the database brings the current one as a
// new version; a prompt that a person saved stays, whatever its text.
func TestPromptRefresh(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	start := func(key string) string { // a start of the server, returns what it logged about the prompt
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
			if strings.Contains(line, "] "+key+" prompt") {
				lines = append(lines, line)
			}
		}
		return strings.Join(lines, "")
	}
	defaults := agent.BuiltinPromptSeeds()
	defaults["reporter"] = agent.ReporterDefaultPrompt
	defaults["retester"] = agent.RetesterDefaultPrompt
	start("planner")
	for _, key := range []string{"planner", "worker", "reporter", "retester"} {
		a, err := m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatal(key, a, err)
		}
		before, err := m.pg.CurrentPrompt(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.pg.SavePrompt(a.ID, before, "restore test fixture", "system") })
		// The real earlier texts are known by their sums only; this one stands for them.
		current, old := defaults[key], "The default "+key+" prompt of an earlier build."
		sum := fmt.Sprintf("%x", sha256.Sum256([]byte(old)))
		shippedPrompts[key][sum] = true
		t.Cleanup(func() { delete(shippedPrompts[key], sum) })

		for _, c := range []struct {
			name, text, by, want string
			logs                 string
		}{
			{"earlier default", old, "system", current, "replaced the unchanged earlier default"},
			{"current default", current, "system", current, ""},
			{"edited", old + "\nMy rule.", "ui", old + "\nMy rule.", "was edited and is kept"},
			{"current default with an edit", current + "\nMy rule.", "ui", current + "\nMy rule.", "was edited and is kept"},
			{"earlier default brought back in the UI", old, "ui", old, "was edited and is kept"},
			{"unknown text of the system", "Another prompt", "system", "Another prompt", "was edited and is kept"},
			{"reset by the earlier build after a downgrade", old, "system", current, "replaced the unchanged earlier default"},
		} {
			t.Run(key+"/"+c.name, func(t *testing.T) {
				version, err := m.pg.SavePrompt(a.ID, c.text, "test", c.by)
				if err != nil {
					t.Fatal(err)
				}
				replaced := 0
				if c.want != c.text {
					replaced = 1
				}
				for i, logs := range []string{c.logs, c.logs} {
					if i == 1 && replaced == 1 {
						logs = "" // the second start has nothing to do
					}
					got := start(key)
					if (logs == "") != (got == "") || !strings.Contains(got, logs) || strings.Count(got, "\n") > 1 {
						t.Errorf("start %d logged %q, want one line with %q", i+1, got, logs)
					}
					versions, err := m.pg.ListPromptVersions(a.ID)
					if err != nil {
						t.Fatal(err)
					}
					if text, _ := m.pg.CurrentPrompt(a.ID); text != c.want || versions[0].Version != version+replaced {
						t.Errorf("start %d: version %d, want %d; right text: %v", i+1, versions[0].Version, version+replaced, text == c.want)
					}
					if versions[replaced].Template != c.text {
						t.Errorf("start %d: the former prompt is not in the history", i+1)
					}
				}
			})
		}
	}
}

// The description and the goal are separate lines: a rule at the end of the
// description does not swallow the label at the start of the goal.
func TestDescriptionAndGoalAreSeparateLines(t *testing.T) {
	g := newGateServer(t)
	in := map[string]any{"description": "Do not run DoS", "goal": "Target https://shop.example.com\nFind every vulnerability of the shop and prove each one with a request and its response."}
	body, _ := json.Marshal(in)
	code, out := g.do(t, "POST", "/api/tasks", string(body))
	created, _ := out["id"].(string)
	if code != 201 || created == "" {
		t.Fatalf("create: %d %v", code, out)
	}
	g.cleanupTask(t, created)
	res, err := g.s.toolSpawnTask().Call(context.Background(), body, nil)
	if err != nil || res.IsError {
		t.Fatalf("spawn_task: %v %s", err, res.Flatten())
	}
	spawned := strings.TrimSpace(strings.TrimPrefix(res.Flatten(), "task created:"))
	g.cleanupTask(t, spawned)
	for _, id := range []string{created, spawned} {
		if traces(t, g.m.pg, id, "shop.example.com", "assets") == 0 {
			t.Errorf("task %s has no root asset", id)
		}
	}
}
