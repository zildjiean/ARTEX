package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestPlannerDefaultHasTheScopeRules(t *testing.T) {
	t.Parallel()
	for _, rule := range []string{"verified_scope", "endpoint_state_digests", "UNCOVERED_FRONTIER_GATE"} {
		if !strings.Contains(agent.BuiltinPromptSeeds()["planner"], rule) {
			t.Errorf("the built-in planner prompt lacks %s", rule)
		}
	}
}
