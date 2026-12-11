package agent

import (
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"testing"
)

// Patch M: the assessment rules are a code tail of the worker system prompt, so
// they apply with the built-in body and with a DB-edited (overridden) body.
func TestWorkerAssessmentRulesTail(t *testing.T) {
	prev := PromptOverride()
	t.Cleanup(func() { SetPromptOverride(prev) })

	markers := []string{
		"Assessment rules (code-owned; [operation constraints] take priority",
		"re-confirmed at least once",
		"is POE L1",
		"Never raise poe_level to get verified",
		"check known CVEs and EOL status",
		"confidence likely, POE L1",
		"never set your own request quota",
		"written as blocked (reason), never as not-found",
	}
	check := func(name string, sys string) {
		t.Helper()
		if n := strings.Count(sys, workerAssessmentRules); n != 1 {
			t.Errorf("%s: assessment rules rendered %d times, want 1", name, n)
		}
		for _, m := range markers {
			if !strings.Contains(sys, m) {
				t.Errorf("%s: worker system missing %q", name, m)
			}
		}
	}

	SetPromptOverride(nil)
	check("builtin", workerSystem("", "", "/data", "/run"))
	check("builtin+traffic", workerSystem("127.0.0.1:8080", "/ca.pem", "/data", "/run"))

	SetPromptOverride(func(key string) (string, bool) {
		if key == "worker" {
			return "DB EDITED WORKER BODY", true
		}
		return "", false
	})
	sys := workerSystem("", "", "/data", "/run")
	if !strings.HasPrefix(sys, "DB EDITED WORKER BODY") {
		t.Fatalf("override body not honored: %q", sys[:min(80, len(sys))])
	}
	check("db-edited", sys)

	static, _ := workerSystemParts("", "", "/data", "/run")
	if !strings.Contains(static, workerAssessmentRules) {
		t.Error("assessment rules must sit in the static (cacheable) part")
	}
	if strings.Contains(workerDefaultTmpl, workerAssessmentRules) {
		t.Error("assessment rules must not be in the editable seed body")
	}
}

// The role-proof rule rides on the finding guidance, and only while traffic
// binding is on (the binding tools exist).
func TestFindingRoleProofRuleFollowsBinding(t *testing.T) {
	tools := []actool.CoreTool{dummyTool("report_finding"), dummyTool("bind_finding_traffic")}

	prev := FindingTrafficBindingEnabled()
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(prev) })

	SetFindingTrafficBindingEnabled(func() bool { return true })
	if _, g := findingWorkflowTools("worker", tools); !strings.Contains(g, findingRoleProofRule) {
		t.Errorf("binding on: guidance missing the role-proof rule: %q", g)
	}
	SetFindingTrafficBindingEnabled(func() bool { return false })
	if _, g := findingWorkflowTools("worker", tools); strings.Contains(g, "role proof") {
		t.Errorf("binding off: guidance must not carry the role-proof rule: %q", g)
	}
}
