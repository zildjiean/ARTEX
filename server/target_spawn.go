package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// An agent cannot confirm a target. A task that it creates starts by itself only on exactly
// the target that a person confirmed for the task of the agent. The reading of a text can
// only stop this start: another name in the text of the new task does, and so does a later
// note of a person that names the target.

// planSpawn is the plan of a task that an agent of the task parent creates.
func (s *Server) planSpawn(ctx context.Context, in startInput, parent int64) (startPlan, error) {
	target, chain, err := s.confirmedTarget(ctx, parent)
	if err != nil {
		return startPlan{}, err
	}
	held := ""
	scheme, host, port, ok := parseTarget(target)
	host = canonicalTargetHost(host)
	switch {
	case parent <= 0:
		held = "A task that is created from a chat always waits: a person has to confirm its target."
	case !ok:
		held = "No person confirmed a target for your own task, so none can be taken over."
	default:
		target, in.sources = rootTargetURL(scheme, host, port), []foundHost{{Target: rootTargetURL(scheme, host, port)}}
		if held, err = s.spawnHeld(ctx, in, chain, target, host); err != nil {
			return startPlan{}, err
		}
		if held == "" {
			unnamed := len(readText(in.text, []ruleTarget{{host: host}}).mentions) == 0
			return startPlan{target: target, from: parent, unnamed: unnamed}, nil
		}
	}
	p := s.suggest(in)
	p.held = held
	return p, nil
}

// spawnHeld says why a task does not start on the target that a person confirmed for the
// first of chain, "" when nothing speaks against it.
func (s *Server) spawnHeld(ctx context.Context, in startInput, chain []*Task, target, host string) (string, error) {
	_, _, port, _ := parseTarget(target)
	if target == rootTargetURL("http", host, 80) || target == rootTargetURL("https", host, 443) {
		port = 0 // the person named none
	}
	if !readText(in.text, []ruleTarget{{host: host}}).namesOnly(host, port) {
		return "Its text names, or may name, another host or port than " + target + ", the only target that a person confirmed for your task.", nil
	}
	for _, t := range chain {
		id, _ := parseTaskID(t.ID)
		block, _, err := s.m.Assets().TaskInterceptRulesSplitContext(ctx, id)
		if err != nil {
			return "", fmt.Errorf("read the block rules of task #%d: %w", id, err)
		}
		in.block = append(in.block, block...)
		late, err := lateNote(t, host)
		if err != nil {
			return "", fmt.Errorf("read the goals and constraints of task #%d: %w", id, err)
		}
		if late != "" {
			return fmt.Sprintf("A %s of task #%d that was added later may be about %s.", late, id, host), nil
		}
	}
	for _, r := range in.block {
		if r.Enabled && hostOf(r.Pattern) == host { // also a rule for a page of it
			return "The block rule " + r.Kind + " " + strconv.Quote(r.Pattern) + " is about " + host + ".", nil
		}
	}
	_, err := s.check(in, startOptions{Target: target})
	if refusal, ok := err.(*targetRefusal); ok && slices.Equal(refusal.Reasons, []string{confirmLine}) {
		err = nil // "Test shop.example.com, but no brute force": a rule for the work
	}
	if err != nil {
		return "The target " + target + " cannot be taken over: " + err.Error() + ".", nil
	}
	return "", nil
}

// confirmedTarget returns the target that a person confirmed for a task, and the tasks that
// this rests on: the task itself, the one whose agent created it, and so on up to the one
// that the person looked at. "" when any of them is gone or has another target now.
func (s *Server) confirmedTarget(ctx context.Context, id int64) (target string, chain []*Task, err error) {
	for id > 0 {
		t, ok := s.m.Task(strconv.FormatInt(id, 10))
		if !ok || slices.Contains(chain, t) {
			return "", nil, nil
		}
		start, err := s.startTarget(ctx, id)
		if err != nil {
			return "", nil, err
		}
		if !start.TargetConfirmed || target != "" && hostOf(start.StartTarget) != hostOf(target) {
			return "", nil, nil
		}
		if target == "" {
			target = start.StartTarget
		}
		chain, id = append(chain, t), start.ConfirmedFor
	}
	return target, chain, nil
}

// lateNote returns "goal" or "constraint" when one that did not come from the first text of
// the task may name the host. What it says about the host does not count: no list of words
// would be complete.
func lateNote(t *Task, host string) (string, error) {
	notes, err := t.laterNotes()
	for _, n := range notes {
		if readText(n.text, []ruleTarget{{host: host}}).mayName(host) {
			return n.kind, nil
		}
	}
	return "", err
}

// laterNote is a goal or a constraint that did not come from the first text of a task.
type laterNote struct{ kind, text string }

func (t *Task) laterNotes() (out []laterNote, err error) {
	constraints, err := t.Store.ListConstraints()
	if err != nil {
		return nil, err
	}
	for _, c := range constraints {
		if c.Origin != goalDecomposer {
			out = append(out, laterNote{"constraint", c.Text})
		}
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 10000)
	if err != nil {
		return nil, err
	}
	first := t.goalSnapshot()
	for _, g := range goals {
		var p struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(g.Payload, &p); err != nil {
			return nil, err
		}
		// skip_goal_decomposition stores the first text itself, as "system".
		if g.Origin == goalDecomposer || g.Origin == "system" && strings.Contains(first, strings.TrimSpace(p.Text)) {
			continue
		}
		out = append(out, laterNote{"goal", p.Text})
	}
	return out, nil
}

// goalDecomposer is the origin of the goals and constraints that are made from the first
// text of a task (agent.DecomposeGoals).
const goalDecomposer = "goals"
