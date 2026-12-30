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
	"github.com/Autumn-27/artex/sandbox"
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
			{"exact_domain", "192.0.2.0x1", false},
			{"domain_suffix", "*.localhost", true},
			{"domain_suffix", "*.com", true},
			{"exact_url", "https://example.com/logout", true},
		} {
			name := level + " " + r.kind + " " + r.pattern
			id := store(r.kind, r.pattern)
			rule := fmt.Sprintf("%s/%d", base, id)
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
			// The edit form switches a rule off too, also one that is on from before the checks.
			if level == "task" {
				err = pg.Assets().ToggleTaskInterceptRule(task.ID, id, true)
			} else {
				err = pg.ToggleAssetInterceptRule(id, true)
			}
			if err != nil {
				t.Fatal(err)
			}
			edit := map[string]any{"enabled": false, "action": "block", "kind": r.kind, "pattern": r.pattern, "note": "new note"}
			if code, body := send("PUT", rule, edit); code != 200 || !strings.Contains(body, "new note") || !strings.Contains(body, `"enabled":false`) {
				t.Errorf("%s: switch off by the edit form = %d %s", name, code, body)
			}
			edit["enabled"] = true
			code, body = send("PUT", rule, edit)
			if r.ok != (code == 200) {
				t.Errorf("%s: switch on by the edit form = %d %s", name, code, body)
			}
			if r.ok { // the form shows the pattern as it was stored
				var saved db.AssetInterceptRule
				if err := json.Unmarshal([]byte(body), &saved); err != nil {
					t.Fatal(err)
				}
				edit["pattern"] = saved.Pattern
			}
			edit["enabled"] = false
			if code, body := send("PUT", rule, edit); code != 200 {
				t.Errorf("%s: second switch off by the edit form = %d %s", name, code, body)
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

// A stored allow rule must pass the check for new ones when it is switched on. One that is
// on already and cannot be read opens nothing and leaves the rest of the scope open.
func TestStoredAllowRuleSwitchAndScopePG(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	task, err := pg.CreateTaskWithOptions("allow switch", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	if _, err := pg.Assets().AddOperatorScope(task.ID, "root_domain", "example.com", "approved"); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: pg, interceptor: intercept.New(pg)}}
	for _, r := range []struct {
		kind, pattern string
		ok            bool
		domains       []string // the scope while the rule is on
		cidrs         []string
	}{
		{"domain_suffix", "*.example.net", true, []string{"example.com", "example.net"}, nil},
		{"exact_ip", "192.0.2.1", true, []string{"example.com"}, []string{"192.0.2.1"}},
		{"cidr", "192.0.2.0/24", true, []string{"example.com"}, []string{"192.0.2.0/24"}},
		// Readable, so a rule that is on keeps its meaning.
		{"domain_suffix", "*.com", false, []string{"example.com", "com"}, nil},
		{"domain_suffix", "*.*.com", false, []string{"example.com"}, nil},
		{"domain_suffix", "*..com", false, []string{"example.com"}, nil},
		{"exact_domain", "192.0.2.0x1", false, []string{"example.com"}, nil},
		{"cidr", "192.0.2.0/33", false, []string{"example.com"}, nil},
		{"exact_ip", "nope", false, []string{"example.com"}, nil},
	} {
		name := r.kind + " " + r.pattern
		rule, err := pg.Assets().CreateTaskInterceptRule(task.ID, "allow", r.kind, r.pattern, "", false)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/", strings.NewReader(`{"enabled":true}`))
		req.SetPathValue("id", strconv.FormatInt(task.ID, 10))
		req.SetPathValue("rid", strconv.FormatInt(rule.ID, 10))
		rec := httptest.NewRecorder()
		s.taskInterceptToggleRule(rec, req)
		if r.ok != (rec.Code == 200) || !r.ok && (rec.Code != 400 || !strings.Contains(rec.Body.String(), "not switched on")) {
			t.Errorf("%s: switch on = %d %s", name, rec.Code, rec.Body)
		}
		if err := pg.Assets().ToggleTaskInterceptRule(task.ID, rule.ID, true); err != nil {
			t.Fatal(err)
		}
		info, err := taskSandboxRunInfoChecked(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
		if err != nil || !slices.Equal(info.ScopeDomains, r.domains) || !slices.Equal(info.ScopeCIDRs, r.cidrs) {
			t.Errorf("%s on: domains %v, CIDRs %v, %v", name, info.ScopeDomains, info.ScopeCIDRs, err)
		}
		if _, err := sandbox.NewEgressPolicy("t", info.ScopeDomains, info.ScopeCIDRs, nil); err != nil {
			t.Errorf("%s on: the egress policy refuses the scope: %v", name, err)
		}
		if _, err := pg.Assets().DeleteTaskInterceptRule(task.ID, rule.ID); err != nil {
			t.Fatal(err)
		}
	}
}

// A host that the target gate reads as an IP address is refused in every rule for a name:
// the gate would compare it with IP rules only.
func TestNameRuleRefusesWhatTheGateReadsAsAnAddress(t *testing.T) {
	for _, host := range []string{
		"192.0.2.1", "192.0.2.0x1", "0xC0.0x0.0x2.0x1", "192.0.0x201", "0xc0.0x201", "0xC0000201",
		"3221225985", "0300.0.2.1", "192.0.2.0X1.", "192.0.513", "0xc0.0.2.01",
	} {
		if target, ok := intercept.NormalizeTarget("http://" + host + "/"); !ok || target.Host != "192.0.2.1" {
			t.Errorf("the gate reads %s as %+v", host, target)
		}
		for _, r := range []assetInterceptRuleReq{{Kind: "exact_domain", Pattern: host}, {Kind: "domain_suffix", Pattern: "*." + host}} {
			for name, check := range map[string]func(*assetInterceptRuleReq) error{
				"new":    validateAssetInterceptRuleReq,
				"stored": validateStoredBlockRule,
				"allow":  func(r *assetInterceptRuleReq) error { return normalizeInterceptRule(r, db.ValidInterceptDomain) },
			} {
				if req := r; check(&req) == nil {
					t.Errorf("%s rule %s %s is accepted", name, r.Kind, r.Pattern)
				}
			}
		}
	}
	for _, host := range []string{"0xcafe.example.com", "192.0.2.0x1.example.com", "192.0.2.0xg1.com", "a.0xyz"} {
		if err := validateAssetInterceptRuleReq(&assetInterceptRuleReq{Kind: "exact_domain", Pattern: host}); err != nil {
			t.Errorf("name %s: %v", host, err)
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
