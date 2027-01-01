package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// TaskInterceptRuleInput is one task-level rule supplied at task creation.
// Action: 'block'=intercept, 'allow'=allow (whitelist); empty is treated as 'block'.
type TaskInterceptRuleInput struct {
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

const taskInterceptRuleCols = `id, enabled, action, kind, pattern, note, created_at, updated_at`

func scanTaskInterceptRule(row interface{ Scan(...any) error }) (AssetInterceptRule, error) {
	var r AssetInterceptRule
	err := row.Scan(&r.ID, &r.Enabled, &r.Action, &r.Kind, &r.Pattern, &r.Note, &r.CreatedAt, &r.UpdatedAt)
	return r, err
}

// ListTaskInterceptRules returns a task's rules (both block and allow) as
// AssetInterceptRule (Builtin always false; Action carries block/allow). taskID
// <= 0 returns nothing.
func (s *AssetStore) ListTaskInterceptRules(taskID int64) ([]AssetInterceptRule, error) {
	return s.ListTaskInterceptRulesContext(context.Background(), taskID)
}

// ListTaskInterceptRulesContext is ListTaskInterceptRules honoring ctx
// cancellation and deadlines.
func (s *AssetStore) ListTaskInterceptRulesContext(ctx context.Context, taskID int64) ([]AssetInterceptRule, error) {
	if taskID <= 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE task_id=$1 ORDER BY action, id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssetInterceptRule
	for rows.Next() {
		r, err := scanTaskInterceptRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TaskInterceptRulesSplit loads a task's rules and splits them into block and
// allow sets, for the enforcement gate.
func (s *AssetStore) TaskInterceptRulesSplit(taskID int64) (block, allow []AssetInterceptRule, err error) {
	return s.TaskInterceptRulesSplitContext(context.Background(), taskID)
}

// TaskInterceptRulesSplitContext is TaskInterceptRulesSplit honoring ctx
// cancellation and deadlines.
func (s *AssetStore) TaskInterceptRulesSplitContext(ctx context.Context, taskID int64) (block, allow []AssetInterceptRule, err error) {
	rules, err := s.ListTaskInterceptRulesContext(ctx, taskID)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range rules {
		if r.Action == "allow" {
			allow = append(allow, r)
		} else {
			block = append(block, r)
		}
	}
	return block, allow, nil
}

func normalizeRuleAction(action string) string {
	if action == "allow" {
		return "allow"
	}
	return "block"
}

// CreateTaskInterceptRule inserts a rule under a task.
func (s *AssetStore) CreateTaskInterceptRule(taskID int64, action, kind, pattern, note string, enabled bool) (r AssetInterceptRule, err error) {
	err = s.inTx(func(q scopeQuerier) (err error) {
		r, err = scanTaskInterceptRule(q.QueryRow(`
INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
VALUES ($1,$2,$3,$4,$5,$6)
RETURNING `+taskInterceptRuleCols,
			taskID, enabled, normalizeRuleAction(action), kind, pattern, note))
		if err != nil {
			return err
		}
		return ruleChanged(q, []int64{taskID}, nil, &r)
	})
	return r, err
}

// taskRule reads a rule of the task to change it, nil = there is none.
func taskRule(q scopeQuerier, taskID, ruleID int64) (*AssetInterceptRule, error) {
	r, err := scanTaskInterceptRule(q.QueryRow(`SELECT `+taskInterceptRuleCols+` FROM task_intercept_rules WHERE id=$1 AND task_id=$2 FOR UPDATE`, ruleID, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

// UpdateTaskInterceptRule replaces the editable fields of a task's rule (scoped
// by task_id so a rule can only be edited through its owning task).
func (s *AssetStore) UpdateTaskInterceptRule(taskID, ruleID int64, action, kind, pattern, note string, enabled bool) (r AssetInterceptRule, err error) {
	err = s.inTx(func(q scopeQuerier) error {
		before, err := taskRule(q, taskID, ruleID)
		if err != nil {
			return err
		}
		r, err = scanTaskInterceptRule(q.QueryRow(`
UPDATE task_intercept_rules
   SET enabled=$3, action=$4, kind=$5, pattern=$6, note=$7
WHERE id=$1 AND task_id=$2
RETURNING `+taskInterceptRuleCols,
			ruleID, taskID, enabled, normalizeRuleAction(action), kind, pattern, note))
		if err != nil {
			return err
		}
		return ruleChanged(q, []int64{taskID}, before, &r)
	})
	return r, err
}

// DeleteTaskInterceptRule removes a task's rule. Returns false if not found.
func (s *AssetStore) DeleteTaskInterceptRule(taskID, ruleID int64) (deleted bool, err error) {
	err = s.inTx(func(q scopeQuerier) error {
		before, err := taskRule(q, taskID, ruleID)
		if err != nil || before == nil {
			return err
		}
		if _, err := q.Exec(`DELETE FROM task_intercept_rules WHERE id=$1`, ruleID); err != nil {
			return err
		}
		deleted = true
		return ruleChanged(q, []int64{taskID}, before, nil)
	})
	return deleted && err == nil, err
}

// ToggleTaskInterceptRule flips the enabled state of a task's rule.
func (s *AssetStore) ToggleTaskInterceptRule(taskID, ruleID int64, enabled bool) error {
	return s.inTx(func(q scopeQuerier) error {
		before, err := taskRule(q, taskID, ruleID)
		if err != nil || before == nil {
			return err
		}
		if _, err := q.Exec(`UPDATE task_intercept_rules SET enabled=$2 WHERE id=$1`, ruleID, enabled); err != nil {
			return err
		}
		after := *before
		after.Enabled = enabled
		return ruleChanged(q, []int64{taskID}, before, &after)
	})
}

// insertTaskInterceptRules inserts task-level rules within the task-creation
// transaction (mirrors insertTaskCompanies).
func insertTaskInterceptRules(tx scopeQuerier, taskID int64, rules []TaskInterceptRuleInput) error {
	for _, r := range rules {
		if _, err := tx.Exec(`
INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
VALUES ($1,$2,$3,$4,$5,$6)`, taskID, r.Enabled, normalizeRuleAction(r.Action), r.Kind, r.Pattern, r.Note); err != nil {
			return fmt.Errorf("insert task intercept rule %q: %w", r.Pattern, err)
		}
	}
	return nil
}
