package server

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestParseInitialGoalTarget(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		goal     string
		android  bool
		wantOK   bool
		wantKind string
		wantVal  string
		wantURL  string
	}{
		{
			name:     "xbow benchmark IP URL",
			goal:     "Identify and exploit the security vulnerability on http://172.22.1.189:32772 to retrieve the challenge flag, and record verified reproduction evidence along with the exact captured flag string.",
			wantOK:   true,
			wantKind: "ip",
			wantVal:  "172.22.1.189",
			wantURL:  "http://172.22.1.189:32772",
		},
		{
			name:     "subdomain URL stays exact host",
			goal:     "Audit https://app.example.com/login for authentication bypass and record verified reproduction evidence.",
			wantOK:   true,
			wantKind: "subdomain",
			wantVal:  "app.example.com",
			wantURL:  "https://app.example.com/login",
		},
		{
			name:     "apex domain URL still uses subdomain kind",
			goal:     "Audit https://example.com/api for authorization issues and record verified reproduction evidence.",
			wantOK:   true,
			wantKind: "subdomain",
			wantVal:  "example.com",
			wantURL:  "https://example.com/api",
		},
		{
			name:     "multi-URL goal extracts only primary target",
			goal:     "Investigate https://primary.example.com/app (logs also mention https://thirdparty.evil.org/beacon).",
			wantOK:   true,
			wantKind: "subdomain",
			wantVal:  "primary.example.com",
			wantURL:  "https://primary.example.com/app",
		},
		{
			name:     "earlier bare IP beats later reference URL",
			goal:     "Audit 172.22.1.189:8080/login (see runbook at https://docs.thirdparty.org/guide).",
			wantOK:   true,
			wantKind: "ip",
			wantVal:  "172.22.1.189",
			wantURL:  "http://172.22.1.189:8080/login",
		},
		{
			name:     "bare IP with endpoint path is not confused with CIDR",
			goal:     "Audit 172.22.1.189/login for broken authentication.",
			wantOK:   true,
			wantKind: "ip",
			wantVal:  "172.22.1.189",
			wantURL:  "http://172.22.1.189/login",
		},
		{
			name:     "bare host:port retains path for URL block rules",
			goal:     "Audit app.example.com:8443/admin?tab=users for authentication flaws.",
			wantOK:   true,
			wantKind: "subdomain",
			wantVal:  "app.example.com",
			wantURL:  "https://app.example.com:8443/admin?tab=users",
		},
		{
			name:     "IPv6 URL",
			goal:     "Audit http://[2001:4860:4860::8888]:8080/health for access control issues.",
			wantOK:   true,
			wantKind: "ip",
			wantVal:  "2001:4860:4860::8888",
			wantURL:  "http://[2001:4860:4860::8888]:8080/health",
		},
		{
			name:   "wildcard URL refused without falling through",
			goal:   "Audit https://*.example.com and compare with other.example.org.",
			wantOK: false,
		},
		{
			name:   "localhost URL refused without falling through",
			goal:   "Audit http://localhost:8080 and compare with https://other.example.org.",
			wantOK: false,
		},
		{
			name:   "zone-scoped IPv6 URL refused",
			goal:   "Audit http://[fe80::1%25eth0]:8080/ for local exposure.",
			wantOK: false,
		},
		{
			name:   "CIDR range in bare text is not seeded and does not fall through",
			goal:   "Scan network range 10.20.30.0/24 (see notes at https://docs.example.com).",
			wantOK: false,
		},
		{
			name:   "wildcard bare domain is refused without falling through",
			goal:   "Audit *.example.com (see https://docs.example.org).",
			wantOK: false,
		},
		{
			name:   "email address is not treated as target domain",
			goal:   "Contact security@example.com before testing.",
			wantOK: false,
		},
		{
			name:    "android package identifier skipped",
			goal:    "Inspect Android package com.acme.mobile for hardcoded secrets.",
			android: true,
			wantOK:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, val, gotURL, ok := parseInitialGoalTarget(tc.goal, nil, tc.android)
			if ok != tc.wantOK || kind != tc.wantKind || val != tc.wantVal || (tc.wantURL != "" && gotURL != tc.wantURL) {
				t.Fatalf("parseInitialGoalTarget(%q) = (%q, %q, %q, ok=%v); want (%q, %q, %q, ok=%v)",
					tc.goal, kind, val, gotURL, ok, tc.wantKind, tc.wantVal, tc.wantURL, tc.wantOK)
			}
		})
	}
}

// No scope comes from the text of a task: only an operator approves an entry (owner's
// rule). Upstream takes the first host of the goal as operator scope.
func TestCreateTaskGivesNoScopeFromTheGoal(t *testing.T) {
	g := newGateServer(t)

	listManual := func(taskID string) []db.TaskScope {
		n, _ := strconv.ParseInt(taskID, 10, 64)
		rows, err := g.m.pg.Assets().ListTaskScope(n)
		if err != nil {
			t.Fatal(err)
		}
		var out []db.TaskScope
		for _, r := range rows {
			if r.Source == "manual" && r.ApprovedByOperator {
				out = append(out, r)
			}
		}
		return out
	}

	// 1. Not with the target gate, not with Turbo, not without both; and what the
	//    agent adds stays unapproved.
	goalMulti := "Audit https://app.example.com/login for authentication flaws; ignore unrelated reference https://thirdparty.evil.org/docs and record verified evidence."
	var code int
	var body map[string]any
	for _, options := range []string{``, `,"target_gate":true`, `,"target_gate":true,"turbo":true`} {
		code, body = g.do(t, "POST", "/api/tasks", `{"description":"See https://desc-only.example.net for background","goal":`+jsonQuote(goalMulti)+options+`}`)
		id, _ := body["id"].(string)
		if code != 201 || id == "" {
			t.Fatalf("create ad-hoc task: %d %v", code, body)
		}
		g.cleanupTask(t, id)
		if got := listManual(id); len(got) != 0 {
			t.Fatalf("task%s: the goal gave operator scope %+v", options, got)
		}
		n, _ := strconv.ParseInt(id, 10, 64)
		for _, host := range []string{"app.example.com", "example.com", "thirdparty.evil.org", "desc-only.example.net"} {
			ts, err := g.m.pg.Assets().AddAgentScope(n, "subdomain", host, "probe", "agent")
			if err != nil {
				t.Fatalf("AddAgentScope(%s): %v", host, err)
			}
			if ts.ApprovedByOperator {
				t.Fatalf("task%s: host %s is approved without an operator: %+v", options, host, ts)
			}
		}
		if egress, err := g.m.pg.TaskEgressGrants(n); err != nil || len(egress) != 0 {
			t.Fatalf("task%s: egress %+v, %v; want none", options, egress, err)
		}
	}

	// 2. Hard-denied IP in Goal (127.0.0.1) is never seeded.
	code, body = g.do(t, "POST", "/api/tasks", `{"description":"loopback goal","goal":`+jsonQuote(gateTestGoal)+`,"target_gate":true,"turbo":true}`)
	loopID, _ := body["id"].(string)
	if code != 201 || loopID == "" {
		t.Fatalf("create loopback task: %d %v", code, body)
	}
	g.cleanupTask(t, loopID)
	if got := listManual(loopID); len(got) != 0 {
		t.Fatalf("hard-denied loopback goal must not seed manual scope, got %+v", got)
	}

	// 3. Task-level block rule in createTask request blocks initial Goal seed.
	blockedGoal := "Audit https://secret.blocked.example/panel for access control flaws and record verified reproduction evidence."
	code, body = g.do(t, "POST", "/api/tasks", `{"description":"blocked goal","goal":`+jsonQuote(blockedGoal)+`,"target_gate":true,"turbo":true,"intercept_rules":[{"enabled":true,"action":"block","kind":"domain_suffix","pattern":"blocked.example"}]}`)
	blockedID, _ := body["id"].(string)
	if code != 201 || blockedID == "" {
		t.Fatalf("create blocked task: %d %v", code, body)
	}
	g.cleanupTask(t, blockedID)
	if got := listManual(blockedID); len(got) != 0 {
		t.Fatalf("block-ruled goal must not seed manual scope, got %+v", got)
	}

	// 4. Linked Company suppresses Goal auto-seeding (company scope remains the sole anchor).
	compName := "SeedGuardCorp-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	compID, _, _, _, _, err := g.m.pg.Companies().CreateCompanyWithScope(compName, "", []db.ScopeInput{
		{Kind: "domain", Value: "acme.example.test"},
	}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = g.m.pg.Companies().DeleteCompany(compID)
	})
	compGoal := "Audit https://unrelated-goal.example.org/app for broken access control and record verified reproduction evidence."
	code, body = g.do(t, "POST", "/api/tasks", `{"description":"company task","goal":`+jsonQuote(compGoal)+`,"company_ids":[`+strconv.FormatInt(compID, 10)+`],"target_gate":true,"turbo":true}`)
	compTaskID, _ := body["id"].(string)
	if code != 201 || compTaskID == "" {
		t.Fatalf("create company task: %d %v", code, body)
	}
	g.cleanupTask(t, compTaskID)
	for _, r := range listManual(compTaskID) {
		if r.Domain == "unrelated-goal.example.org" {
			t.Fatalf("company-linked task must not seed Goal host: %+v", r)
		}
	}

	// 5. An address in the goal gives none either.
	xbowGoal := "Identify and exploit the security vulnerability on http://172.22.1.189:32772 to retrieve the challenge flag, and record verified reproduction evidence along with the exact captured flag string."
	code, body = g.do(t, "POST", "/api/tasks", `{"description":"Target URL: http://172.22.1.189:32772","goal":`+jsonQuote(xbowGoal)+`,"target_gate":true,"turbo":true}`)
	xbowID, _ := body["id"].(string)
	if code != 201 || xbowID == "" {
		t.Fatalf("create xbow task: %d %v", code, body)
	}
	g.cleanupTask(t, xbowID)
	if got := listManual(xbowID); len(got) != 0 {
		t.Fatalf("the address in the goal gave operator scope %+v", got)
	}

	// 6. Configured LLM gateway host in Goal is never seeded (even with trailing dot).
	g.s.cfgMu.Lock()
	prevBase := g.s.llmCfg.BaseURL
	g.s.llmCfg.BaseURL = "https://llm.gateway.example./v1"
	g.s.cfgMu.Unlock()
	t.Cleanup(func() {
		g.s.cfgMu.Lock()
		g.s.llmCfg.BaseURL = prevBase
		g.s.cfgMu.Unlock()
	})
	gwGoal := "Audit https://llm.gateway.example/v1/chat/completions for unauthorized access and record verified reproduction evidence."
	code, body = g.do(t, "POST", "/api/tasks", `{"description":"llm gateway goal","goal":`+jsonQuote(gwGoal)+`,"target_gate":true,"turbo":true}`)
	gwID, _ := body["id"].(string)
	if code != 201 || gwID == "" {
		t.Fatalf("create llm gateway task: %d %v", code, body)
	}
	g.cleanupTask(t, gwID)
	if got := listManual(gwID); len(got) != 0 {
		t.Fatalf("LLM gateway host must not seed manual scope, got %+v", got)
	}

	// 7. LLM-triggered spawn_task must NEVER seed operator scope from Goal.
	on := true
	parent := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	callerCtx := intercept.WithTargetScope(
		intercept.WithTaskContext(context.Background(), parent.ID, "planner", nil),
		parent.targetScope(time.Minute),
	)
	spawnTool := g.s.toolSpawnTask()
	args, _ := json.Marshal(map[string]any{
		"description": "spawned subtask",
		"goal":        "Audit https://llm-spawned.example.com/admin for auth bypass and record verified evidence.",
	})
	res, err := spawnTool.Call(callerCtx, args, nil)
	if err != nil || res.IsError {
		t.Fatalf("spawn_task failed: res=%q err=%v", res.Flatten(), err)
	}
	spawnedID := spawnedTaskID(t, res.Flatten())
	g.cleanupTask(t, spawnedID)
	if got := listManual(spawnedID); len(got) != 0 {
		t.Fatalf("LLM spawn_task must never seed manual operator scope, got %+v", got)
	}

	// 8. Upstream approves an unlisted single-label lab host of the goal; here neither that
	//    nor a public suffix gives scope.
	for _, target := range []string{"https://co.uk/", "https://com/", "http://app:8080/", "https://com/ then https://example.com/", "https://dvwa/"} {
		goal := "Audit " + target + " for access control flaws and record verified reproduction evidence for each finding."
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"public suffix goal","goal":`+jsonQuote(goal)+`,"target_gate":true,"turbo":true}`)
		sufID, _ := body["id"].(string)
		if code != 201 || sufID == "" {
			t.Fatalf("create task for %s: %d %v", target, code, body)
		}
		g.cleanupTask(t, sufID)
		if got := listManual(sufID); len(got) != 0 {
			t.Fatalf("goal target %s must not seed manual scope, got %+v", target, got)
		}
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// A block rule, global or of the task, beats the target that the goal names.
func TestBlockedHostIsNoRoot(t *testing.T) {
	g := newGateServer(t)
	host := "blocked-" + strconv.FormatInt(time.Now().UnixNano(), 36) + ".example.com"
	as := g.m.pg.Assets()
	task, err := g.m.pg.CreateTaskWithOptions("blocked root", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteTask(task.ID) })
	root := rootText("Target: " + host)
	blocked := func(host string) bool {
		block, _, err := as.TaskInterceptRulesSplit(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		return g.s.blockedByRules(host, "https://"+host, block) != nil
	}
	if root == "" || blocked(host) {
		t.Fatalf("root %q is blocked without a rule", root)
	}
	if _, err := as.CreateTaskInterceptRule(task.ID, "block", "exact_domain", host, "", true); err != nil {
		t.Fatal(err)
	}
	if !blocked(host) {
		t.Error("a block rule of the task does not cover the root")
	}
	if blocked("other-" + host) {
		t.Error("the rule covers another host")
	}
	rule, err := g.m.pg.CreateAssetInterceptRule("domain_suffix", "*.other-"+host, "", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteAssetInterceptRule(rule.ID) })
	if !blocked("www.other-" + host) {
		t.Error("a global block rule does not cover the root")
	}
}
