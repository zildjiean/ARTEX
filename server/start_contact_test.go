package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// startModel is an LLM that goes through a start: it sets one goal, plans one
// intent, and has the worker request the shop and record what came back. It
// answers nothing before release.
type startModel struct {
	*httptest.Server
	release chan struct{}
	asked   atomic.Bool
	mu      sync.Mutex
	calls   []string // the tools it called
	read    string   // the first planning request
}

func newStartModel(t *testing.T, page string) *startModel {
	m := &startModel{release: make(chan struct{})}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.asked.Store(true)
		var req struct {
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		select {
		case <-m.release:
		case <-r.Context().Done():
			return
		}
		has := func(name string) bool {
			for _, tool := range req.Tools {
				if tool.Function.Name == name {
					return true
				}
			}
			return false
		}
		output := "" // of the last tool
		if n := len(req.Messages); n > 0 && req.Messages[n-1].Role == "tool" {
			b, _ := json.Marshal(req.Messages[n-1].Content)
			_ = json.Unmarshal(b, &output)
			if output == "" {
				output = string(b)
			}
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		name, args, again := "", any(nil), false
		switch {
		case has("set_goals"):
			name, args = "set_goals", map[string]any{"goals": []any{map[string]any{"text": "Find vulnerabilities in the shop"}}}
		case has("add_intent"):
			name, args = "add_intent", map[string]any{"intents": []any{map[string]any{"summary": "Open the shop"}}}
			if m.read == "" {
				b, _ := json.Marshal(req.Messages)
				m.read = string(b)
			}
		case has("WebFetch") && strings.Contains(output, "Server: "):
			name, args = "record_fact", map[string]any{"facts": []any{map[string]any{"summary": "First response of the shop", "detail": output, "source": "target_response"}}}
		case has("WebFetch"):
			name, args = "WebFetch", map[string]any{"url": page, "extract": true}
			again = strings.Contains(output, "TARGET_APPROVAL_PENDING")
		}
		message, finish := map[string]any{"role": "assistant", "content": "Done."}, "stop"
		if name != "" && (again || !slices.Contains(m.calls, name)) {
			m.calls = append(m.calls, name)
			finish = "tool_calls"
			b, _ := json.Marshal(args)
			message = map[string]any{"role": "assistant", "tool_calls": []map[string]any{{
				"id": "call_" + name, "type": "function", "function": map[string]any{"name": name, "arguments": string(b)}}}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "c", "object": "chat.completion", "created": time.Now().Unix(), "model": "start",
			"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
			"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}})
	}))
	t.Cleanup(m.Close)
	return m
}

// Before an agent acts, the server requests and resolves nothing, whatever the
// text and the mode; the root comes from the text alone. Then the first worker
// makes the first contact, under the gate of the task, and learns from it what
// the start fingerprint used to record.
func TestStartContactsNothing(t *testing.T) {
	const real = "เป้าหมาย: http://shop.example.com/\n\nข้อห้าม:\n- ห้ามทำ DoS\n- ห้ามลบหรือแก้ไขข้อมูล\n\nห้ามทดสอบ:\n- http://docs.example.org/"
	const unclear = "Give http://docs.example.org/ a miss, we do not own it. The shop at http://shop.example.com/ is ours."
	const plain = "Target: http://shop.example.com/\n\nLog in with the test account and report every finding with a proof."
	for _, c := range []struct {
		name, goal  string
		gate, turbo bool
		setting     string
		root        bool
		contact     bool // at start
	}{
		{"gate off", real, false, false, "", true, false},
		{"gate on with Turbo", real, true, true, "", true, false},
		{"gate on without Turbo", real, true, false, "", true, false},
		{"gate off, unclear text", unclear, false, false, "", false, false},
		{"gate on with Turbo, unclear text", unclear, true, true, "", false, false},
		{"gate on without Turbo, unclear text", unclear, true, false, "", false, false},
		{"gate off, no restriction", plain, false, false, "", true, false},
		{"gate on with Turbo, no restriction", plain, true, true, "", true, false},
		{"gate on without Turbo, no restriction", plain, true, false, "", true, false},
		{"setting on, restriction", real, false, false, "on", true, false},
		{"setting on, no restriction", plain, false, false, "on", true, true}, // the counters do see a contact
	} {
		t.Run(c.name, func(t *testing.T) {
			skipWithoutDSN(t)
			t.Setenv("ARTEX_START_FINGERPRINT", c.setting)
			var hits atomic.Int64
			shop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Server", "shop-server/1.2")
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<html><head><title>Example shop</title><link rel="canonical" href="http://www.example.net/"></head><body><a href="http://www.example.net/login">Log in</a></body></html>`))
			}))
			t.Cleanup(shop.Close)
			model := newStartModel(t, "http://shop.example.com/")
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
			resolver := &countingResolver{answers: map[string][]string{"docs.example.org": {"203.0.113.7"}, "shop.example.com": {"203.0.113.8"}}}
			m.interceptor.SetResolver(resolver)
			dialer := newRouteDialer(g)
			dialer.route("203.0.113.8:80", shop.Listener.Addr().String())
			dialer.route("shop.example.com:80", shop.Listener.Addr().String())
			profile, err := m.pg.SaveProfile(&db.LLMProfile{Name: "start-contact", Format: "openai", Model: "start", BaseURL: model.URL + "/v1", APIKey: "test-key"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.pg.DeleteProfile(profile) })

			fields := map[string]any{"description": "Shop", "goal": c.goal, "target_gate": c.gate, "turbo": c.turbo, "llm_profile_ids": []int64{profile}}
			if c.root {
				fields["target"], fields["confirm_target"] = "http://shop.example.com", true
			} else {
				fields["start_without_target"] = true // the task would wait
			}
			body, _ := json.Marshal(fields)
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
			waitUntil(t, "first question to the model", model.asked.Load)
			if c.contact {
				waitUntil(t, "contact at start", func() bool { return hits.Load() > 0 })
				close(model.release)
				return
			}
			time.Sleep(500 * time.Millisecond)
			if hits.Load() != 0 || len(dialer.calls()) != 0 || resolver.lookups() != 0 {
				t.Fatalf("before any agent acted: %d requests, dialled %v, %d lookups", hits.Load(), dialer.calls(), resolver.lookups())
			}
			if n := traces(t, m.pg, id, "example", "target_pins", "intercept_pending"); n != 0 {
				t.Fatalf("%d pins or approval requests before any agent acted", n)
			}
			if got := traces(t, m.pg, id, "shop.example.com", "assets") > 0; got != c.root {
				t.Fatalf("root asset: %v, want %v", got, c.root)
			}
			close(model.release)

			if c.gate && !c.turbo {
				var request int64
				waitUntil(t, "approval request for the shop", func() (ok bool) {
					request, _, _, ok = openTargetRequest(t, m.pg, id, "shop.example.com:80")
					return ok
				})
				if hits.Load() != 0 {
					t.Fatal("request before the approval")
				}
				decide(t, g, request, "allowed")
			}
			var fact string
			waitUntil(t, "fact of the first worker", func() bool {
				facts, _ := task.Store.ListByKind(db.KindFact, 100)
				for _, n := range facts {
					if strings.Contains(string(n.Payload), "First response") {
						fact = string(n.Payload)
					}
				}
				return fact != ""
			})
			for _, want := range []string{"[200 OK]", "Server: shop-server/1.2", "Example shop", "www.example.net"} {
				if !strings.Contains(fact, want) {
					t.Errorf("the fact lacks %q: %s", want, fact)
				}
			}
			if traces(t, m.pg, id, "docs.example.org", "target_pins", "intercept_pending", "assets") != 0 ||
				slices.ContainsFunc(dialer.calls(), regexp.MustCompile(`docs|203\.0\.113\.7`).MatchString) {
				t.Errorf("the excluded host left a trace, dialled %v", dialer.calls())
			}
			model.mu.Lock()
			defer model.mu.Unlock()
			if !strings.Contains(model.read, strings.Fields(c.goal)[len(strings.Fields(c.goal))-1]) {
				t.Errorf("the planner did not read the whole goal: %.600s", model.read)
			}
			if !strings.Contains(model.read, firstRequestRule) {
				t.Error("the planner was not told to have the first request recorded")
			}
		})
	}
}

// traces counts the rows of the task in the tables that hold host.
func traces(t *testing.T, pg *db.DB, taskID, host string, tables ...string) (sum int) {
	t.Helper()
	for _, table := range tables {
		where := map[string]string{
			"target_pins":       `task_id=$1::bigint AND host LIKE '%'||$2||'%'`,
			"intercept_pending": `task_id=$1::text AND target_key LIKE '%'||$2||'%'`,
			"assets":            `$1::bigint = ANY(task_ids) AND to_jsonb(x)::text LIKE '%'||$2||'%'`,
		}[table]
		var n int
		if err := pg.QueryRow(`SELECT count(*) FROM `+table+` x WHERE `+where, taskID, host).Scan(&n); err != nil {
			t.Fatal(table, err)
		}
		sum += n
	}
	return sum
}
