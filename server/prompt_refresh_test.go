package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// oldPlannerPrompt is the default of the builds before the start stopped
// contacting the target: the current one with the former sentence.
func oldPlannerPrompt(t *testing.T) string {
	t.Helper()
	text := agent.BuiltinPromptSeeds()["planner"]
	i := strings.Index(text, "Nobody has contacted the target before the agents")
	if i < 0 || !strings.Contains(text, firstRequestRule) || strings.Contains(text, "target_fingerprint") {
		t.Fatal("the default planner prompt lacks the sentence about the first request, or still names target_fingerprint")
	}
	line, rest, _ := strings.Cut(text[i:], "\n")
	old := text[:i] + "Also check target_fingerprint warnings at task start for vhost/console mismatches.\n" + rest
	if sum := sha256.Sum256([]byte(old)); !shippedPlannerPrompts[hex.EncodeToString(sum[:])] {
		t.Fatalf("the default planner prompt changed: add the sum of its former text to shippedPlannerPrompts and adapt this test (%q)", line)
	}
	return old
}

// A start with an earlier default in the database brings the current one as a
// new version; a prompt that a person saved stays, whatever its text.
func TestPlannerPromptRefresh(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	start := func() string { // a start of the server, returns what it logged about the prompt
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
			if strings.Contains(line, "planner prompt") {
				lines = append(lines, line)
			}
		}
		return strings.Join(lines, "")
	}
	start()
	a, err := m.pg.GetAgentByKey("planner")
	if err != nil || a == nil {
		t.Fatal(a, err)
	}
	before, err := m.pg.CurrentPrompt(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.SavePrompt(a.ID, before, "restore test fixture", "system") })
	current, old := agent.BuiltinPromptSeeds()["planner"], oldPlannerPrompt(t)

	for _, c := range []struct {
		name, text, by, want string
		logs                 string
	}{
		{"earlier default", old, "system", current, "replaced the unchanged earlier default"},
		{"current default", current, "system", current, ""},
		{"edited", old + "\nMy rule.", "ui", old + "\nMy rule.", "was edited and is kept"},
		{"edited, with the sentence", current + "\nMy rule.", "ui", current + "\nMy rule.", ""},
		{"earlier default brought back in the UI", old, "ui", old, "was edited and is kept"},
		{"unknown text of the system", "Another prompt", "system", "Another prompt", "was edited and is kept"},
		{"reset by the earlier build after a downgrade", old, "system", current, "replaced the unchanged earlier default"},
	} {
		t.Run(c.name, func(t *testing.T) {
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
				got := start()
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
