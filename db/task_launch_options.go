package db

import (
	"context"
	"encoding/json"
)

// TaskLaunchOptions are the opt-in launch settings of a task. They live in the
// payload of the task's origin node: that node is written in the transaction
// that creates the task, and archive and restore carry it whole.
type TaskLaunchOptions struct {
	// EscalationLLMProfileID is the LLM profile of stall escalation. nil = the
	// deployment default (ARTEX_ESCALATION_LLM_PROFILE), 0 = off for this task.
	EscalationLLMProfileID *int64 `json:"escalation_llm_profile_id,omitempty"`
	// BootstrapGraceSeconds keeps the planner asleep on the first writes of the seed
	// intent for this long. 0 = off.
	BootstrapGraceSeconds int `json:"bootstrap_grace_seconds,omitempty"`
	// HypothesisBranches is how many workers a tournament puts on a stuck objective,
	// MinBranches to MaxBranches. nil = the deployment default
	// (ARTEX_HYPOTHESIS_TOURNAMENT), 0 = off for this task.
	HypothesisBranches *int `json:"hypothesis_branches,omitempty"`
	// WaitingSeedIntent and WaitingSkipGoals keep seed_first_intent and
	// skip_goal_decomposition of a task that waits for its target (AwaitTarget).
	WaitingSeedIntent bool `json:"waiting_seed_intent,omitempty"`
	WaitingSkipGoals  bool `json:"waiting_skip_goals,omitempty"`
	// CreatedByTask is the task whose agent created this one, 0 = none.
	CreatedByTask int64 `json:"created_by_task,omitempty"`
	// Renamed tells that a person changed the name after the task started.
	Renamed bool `json:"renamed,omitempty"`
	TaskStartTarget
}

// TaskStartTarget is the target that a task started with. A task that waits for its target
// has none yet; EndTargetWait of the server adds it.
type TaskStartTarget struct {
	StartTarget string `json:"start_target,omitempty"`
	// TargetConfirmed tells that a person confirmed it, for this task or for the task that
	// started this one. Who that was and what was shown stands in the activity. It is taken
	// back when the task moves or the host is taken out (withdrawConfirmedTargets).
	TargetConfirmed bool `json:"start_target_confirmed,omitempty"`
	// ConfirmedFor is the task whose agent started this one, 0 when a person confirmed the
	// target for this task itself.
	ConfirmedFor int64 `json:"start_target_confirmed_for,omitempty"`
}

// MaxBootstrapGraceSeconds bounds TaskLaunchOptions.BootstrapGraceSeconds.
const MaxBootstrapGraceSeconds = 600

// LaunchOptions reads the launch settings of the task. A task that sets none has the
// zero value.
func (s *ExplorationStore) LaunchOptions(ctx context.Context) (TaskLaunchOptions, error) {
	var raw []byte
	var out TaskLaunchOptions
	if err := s.db.QueryRowContext(ctx, `SELECT payload FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, s.expID).Scan(&raw); err != nil {
		return out, err
	}
	err := json.Unmarshal(raw, &out)
	return out, err
}
