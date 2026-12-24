package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// startModes are the three ways a task meets a new target.
var startModes = []struct {
	name        string
	gate, turbo bool
}{{"gate off", false, false}, {"gate on with Turbo", true, true}, {"gate on without Turbo", true, false}}

// startModel is an LLM that goes through a start: it sets one goal, plans one
// intent, and has the worker request the shop.
type startModel struct {
	*httptest.Server
	mu    sync.Mutex
	calls []string // the tools it called
	read  string   // the first planning request
}

func newStartModel(t *testing.T) *startModel {
	m := &startModel{}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
			Messages []json.RawMessage `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		has := func(name string) bool {
			for _, tool := range req.Tools {
				if tool.Function.Name == name {
					return true
				}
			}
			return false
		}
		body, _ := json.Marshal(req.Messages)
		m.mu.Lock()
		defer m.mu.Unlock()
		name, args := "", ""
		switch {
		case has("set_goals"):
			name, args = "set_goals", `{"goals":[{"text":"Find vulnerabilities in the shop"}]}`
		case has("add_intent"):
			name, args = "add_intent", `{"intents":[{"summary":"Open the shop"}]}`
			if m.read == "" {
				m.read = string(body)
			}
		case has("WebFetch"):
			name, args = "WebFetch", `{"url":"http://shop.example.com/","prompt":"Describe the page"}`
		}
		message, finish := map[string]any{"role": "assistant", "content": "Done."}, "stop"
		if name != "" && !slices.Contains(m.calls, name) {
			m.calls = append(m.calls, name)
			finish = "tool_calls"
			message = map[string]any{"role": "assistant", "tool_calls": []map[string]any{{
				"id": "call_" + name, "type": "function", "function": map[string]any{"name": name, "arguments": args}}}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "c", "object": "chat.completion", "created": time.Now().Unix(), "model": "start",
			"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}})
	}))
	t.Cleanup(m.Close)
	return m
}

func (m *startModel) called(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Contains(m.calls, name)
}

// A task whose text names no clear target starts without a root and without a
// request, and then runs like any other: goals, planner, worker. The first
// contact is the agent's own and meets the gate of the task.
func TestUnclearTargetTaskStartsAndRuns(t *testing.T) {
	const goal = "Give https://docs.example.org a miss, we do not own it. The shop at http://shop.example.com/ is ours."
	for _, mode := range startModes {
		t.Run(mode.name, func(t *testing.T) {
			skipWithoutDSN(t)
			model := newStartModel(t)
			m, err := NewManager(t.TempDir(), "")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.Close() })
			ctx, cancel := context.WithCancel(context.Background())
			s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
			s.allowLoopbackModels = true
			defer stopTestServer(t, s, cancel) // before the cleanups delete the task
			token, err := signJWT(s.jwtKey)
			if err != nil {
				t.Fatal(err)
			}
			g := &gateServer{s: s, m: m, token: token}
			m.interceptor.SetResolver(&countingResolver{answers: map[string][]string{
				"docs.example.org": {"203.0.113.7"}, "shop.example.com": {"203.0.113.8"}}})
			dialer := newRouteDialer(g)
			profile, err := m.pg.SaveProfile(&db.LLMProfile{Name: "restricted-start", Format: "openai", Model: "start", BaseURL: model.URL + "/v1", APIKey: "test-key"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.pg.DeleteProfile(profile) })

			body, _ := json.Marshal(map[string]any{"description": "Shop", "goal": goal, "target_gate": mode.gate, "turbo": mode.turbo, "llm_profile_ids": []int64{profile}})
			code, out := g.do(t, http.MethodPost, "/api/tasks", string(body))
			if code != http.StatusCreated {
				t.Fatalf("create: %d %v", code, out)
			}
			id, _ := out["id"].(string)
			g.cleanupTask(t, id)
			task, ok := m.Task(id)
			if !ok {
				t.Fatalf("no task %q", id)
			}
			waitUntil(t, "request by the worker", func() bool { return model.called("WebFetch") })
			key := "shop.example.com:80"
			if mode.gate && !mode.turbo {
				waitUntil(t, "approval request for the shop", func() bool { _, _, _, ok := openTargetRequest(t, m.pg, id, key); return ok })
			} else {
				waitUntil(t, "connection to the shop", func() bool { return len(dialer.calls()) > 0 })
			}
			if got := task.lifecycleSnapshot().Status; isTerminalStatus(got) {
				t.Fatalf("task status %q, want it running", got)
			}
			for _, addr := range dialer.calls() {
				if strings.Contains(addr, "docs.example.org") || strings.HasPrefix(addr, "203.0.113.7:") {
					t.Fatalf("dialled the excluded host: %v", dialer.calls())
				}
			}
			assertNoTrace(t, m.pg, id, "docs.example.org")
			model.mu.Lock()
			defer model.mu.Unlock()
			if !strings.Contains(model.read, "Give https://docs.example.org a miss") {
				t.Fatalf("the planner did not read the whole goal: %.600s", model.read)
			}
		})
	}
}

// assertNoTrace fails when the start pinned host, asked for its approval or
// recorded it as an asset of the task.
func assertNoTrace(t *testing.T, pg *db.DB, taskID, host string) {
	t.Helper()
	for _, q := range []string{
		`SELECT count(*) FROM target_pins WHERE task_id=$1::bigint AND host LIKE '%'||$2||'%'`,
		`SELECT count(*) FROM intercept_pending WHERE task_id=$1 AND target_key LIKE '%'||$2||'%'`,
		`SELECT count(*) FROM assets a WHERE $1::bigint = ANY(task_ids) AND to_jsonb(a)::text LIKE '%'||$2||'%'`,
	} {
		var n int
		if err := pg.QueryRow(q, taskID, host).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%s left a trace: %s", host, q)
		}
	}
}
