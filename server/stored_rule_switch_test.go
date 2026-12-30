package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// A stored block rule that cannot be enforced closes the egress scope once it is on, so
// the switch refuses it. One that can be enforced is switched and its note edited, also
// when a new rule like it would be refused.
func TestStoredBlockRuleSwitchAndEditPG(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}, jwtKey: []byte("stored-rule-switch-test-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path string, body map[string]any) (int, string) {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	task, err := pg.CreateTaskWithOptions("rule switch", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	if _, err := pg.Assets().AddOperatorScope(task.ID, "root_domain", "example.com", "approved"); err != nil {
		t.Fatal(err)
	}

	for _, level := range []string{"global", "task"} {
		base := "/api/asset-intercept/rules"
		store := func(kind, pattern string) int64 {
			t.Helper()
			r, err := pg.CreateAssetInterceptRule(kind, pattern, "", false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pg.DeleteAssetInterceptRule(r.ID) })
			return r.ID
		}
		if level == "task" {
			base = fmt.Sprintf("/api/tasks/%d/intercept-rules", task.ID)
			store = func(kind, pattern string) int64 {
				t.Helper()
				r, err := pg.Assets().CreateTaskInterceptRule(task.ID, "block", kind, pattern, "", false)
				if err != nil {
					t.Fatal(err)
				}
				return r.ID
			}
		}
		for _, r := range []struct {
			kind, pattern string
			ok            bool
		}{
			{"fuzzy_domain", "*.test", false},
			{"exact_domain", "*.localhost", false},
			{"cidr", "192.0.2.0/33", false},
			{"domain_suffix", "*.localhost", true},
			{"domain_suffix", "*.com", true},
			{"exact_url", "https://example.com/logout", true},
		} {
			name := level + " " + r.kind + " " + r.pattern
			rule := fmt.Sprintf("%s/%d", base, store(r.kind, r.pattern))
			code, body := send("POST", rule+"/toggle", map[string]any{"enabled": true})
			if r.ok != (code == 200) || !r.ok && (code != 400 || !strings.Contains(body, "cannot be enforced")) {
				t.Errorf("%s: switch on = %d %s", name, code, body)
			}
			_, err := taskSandboxRunInfoChecked(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
			if err != nil {
				t.Errorf("%s: the scope is closed after the switch: %v", name, err)
			}
			if code, body := send("POST", rule+"/toggle", map[string]any{"enabled": false}); code != 200 {
				t.Errorf("%s: switch off = %d %s", name, code, body)
			}
			if !r.ok {
				continue
			}
			edit := map[string]any{"enabled": false, "action": "block", "kind": r.kind, "pattern": r.pattern, "note": "new note"}
			if code, body := send("PUT", rule, edit); code != 200 || !strings.Contains(body, "new note") {
				t.Errorf("%s: edit of the note = %d %s", name, code, body)
			}
		}
		// Another pattern is a new rule, and an unchanged one does not become an allow rule.
		rule := fmt.Sprintf("%s/%d", base, store("domain_suffix", "*.com"))
		if code, _ := send("PUT", rule, map[string]any{"kind": "domain_suffix", "pattern": "*.net"}); code != 400 {
			t.Errorf("%s: edit to *.net = %d, want 400", level, code)
		}
		if level == "task" {
			if code, _ := send("PUT", rule, map[string]any{"action": "allow", "kind": "domain_suffix", "pattern": "*.com"}); code != 400 {
				t.Errorf("edit of the block rule *.com to allow = %d, want 400", code)
			}
		}
	}
}

// A running retest follows a block rule that is switched on, and closes when the rules
// cannot be read.
func TestRunningRetestFollowsBlockRules(t *testing.T) {
	s, fid, _ := newSandboxRetestServer(t)
	pg := s.m.pg
	task, err := pg.CreateTaskWithOptions("retest rules", "", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	if _, err := pg.Exec("UPDATE findings SET task_id=$1 WHERE id=$2", task.ID, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Assets().AddOperatorScope(task.ID, "root_domain", "example.com", "approved"); err != nil {
		t.Fatal(err)
	}
	conv := int64(1)
	ctx, _, err := s.retestSandboxContext(t.Context(), &db.FindingRetest{FindingID: fid, ConversationID: &conv})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := pg.CreateAssetInterceptRule("domain_suffix", "*.shop.example.com", "", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteAssetInterceptRule(rule.ID) })
	info, err := agent.CurrentSandboxRunInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.TaskID != "retest-1" || !slices.Contains(info.ScopeDomains, "example.com") || !runInfoHasDeny(info, "domain_suffix", "shop.example.com") {
		t.Errorf("running retest: id %s, scope %v, block rules %v", info.TaskID, info.ScopeDomains, info.DenyRules)
	}
	bad, err := pg.CreateAssetInterceptRule("fuzzy_domain", "*.test", "", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteAssetInterceptRule(bad.ID) })
	if info, err := agent.CurrentSandboxRunInfo(ctx); err == nil {
		t.Errorf("a rule that cannot be enforced left the retest open: %v", info.ScopeDomains)
	}
}
