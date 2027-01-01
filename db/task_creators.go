package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// TaskCreator is a task whose agent led to another one: what people wrote for it. The other
// task does not get this itself, so a person who chooses its target has to see it.
type TaskCreator struct {
	Task        int64      `json:"task"`
	By          int64      `json:"by,omitempty"` // the task whose agent created it, 0 = none
	Name        string     `json:"name,omitempty"`
	Description string     `json:"description,omitempty"`
	Goal        string     `json:"goal,omitempty"`
	Notes       []TaskNote `json:"notes,omitempty"`
}

// TaskNote is a goal or a constraint that did not come from the first text of a task, or the
// name that a person gave the task after its start.
type TaskNote struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// GoalDecomposer is the origin of the goals and constraints that are made from the first
// text of a task (agent.DecomposeGoals).
const GoalDecomposer = "goals"

// LaterNotes returns the goals and constraints that were added to the first text of the task.
func (s *ExplorationStore) LaterNotes(first string) ([]TaskNote, error) {
	return laterNotes(s.db, s.expID, first)
}

func laterNotes(q scopeQuerier, expID int64, first string) (out []TaskNote, err error) {
	rows, err := q.Query(`SELECT kind, text, origin FROM (
  SELECT 0 AS part, (kind='deny')::int AS rank, id, 'constraint' AS kind, text, COALESCE(origin,'') AS origin
  FROM task_constraints WHERE exploration_id=$1
  UNION ALL
  SELECT 1, 0, -id, 'goal', COALESCE(payload->>'text',''), COALESCE(origin,'')
  FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'
) notes WHERE origin<>$2 ORDER BY part, rank, id`, expID, GoalDecomposer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var n TaskNote
		var origin string
		if err := rows.Scan(&n.Kind, &n.Text, &origin); err != nil {
			return nil, err
		}
		// skip_goal_decomposition stores the first text itself, as "system".
		if n.Kind == "goal" && origin == "system" && strings.Contains(first, strings.TrimSpace(n.Text)) {
			continue
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// TaskCreators returns the tasks whose agents led to this one, the nearest first. A task that
// was deleted or archived is read from what keepCreator left. lost is the first task of which
// nothing is left, 0 = none: what stood there, and before it, is not known.
func (d *DB) TaskCreators(id int64) (out []TaskCreator, lost int64, err error) {
	self, known, err := readCreator(d, id)
	if err != nil {
		return nil, 0, err
	}
	for next := self.By; next > 0 && next != id; {
		if slices.ContainsFunc(out, func(c TaskCreator) bool { return c.Task == next }) {
			break
		}
		c, kept, err := readCreator(d, next)
		switch {
		case err == nil:
			known = append(known, kept...)
		case !errors.Is(err, sql.ErrNoRows):
			return nil, 0, err
		default:
			found := false
			for _, k := range known { // the last one is the newest
				if k.Task == next {
					c, found = k, true
				}
			}
			if !found {
				return out, next, nil
			}
		}
		out, next = append(out, c), c.By
	}
	return out, 0, nil
}

// readCreator reads a task that is neither deleted nor archived, and what it keeps of others.
func readCreator(q scopeQuerier, id int64) (c TaskCreator, kept []TaskCreator, err error) {
	var expID int64
	var raw []byte
	var waits bool
	c.Task = id
	if err := q.QueryRow(`SELECT COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(t.goal,''), t.exploration_id, o.payload,
  t.paused AND t.queue_mode=$2
FROM tasks t JOIN exploration_nodes o ON o.exploration_id=t.exploration_id AND o.kind='fact' AND o.state='origin'
WHERE t.id=$1 AND t.deleted_at IS NULL ORDER BY o.id LIMIT 1`, id, QueueModeTarget).Scan(&c.Name, &c.Description, &c.Goal, &expID, &raw, &waits); err != nil {
		return c, nil, err
	}
	var launch struct {
		TaskLaunchOptions
		Creators []TaskCreator `json:"creators"`
	}
	if err := json.Unmarshal(raw, &launch); err != nil {
		return c, nil, err
	}
	c.By = launch.CreatedByTask
	if c.Notes, err = laterNotes(q, expID, c.Goal); err != nil {
		return c, nil, err
	}
	if launch.Renamed && !waits { // the name of a waiting task is a part of its text
		c.Notes = append([]TaskNote{{"name", c.Name}}, c.Notes...)
	}
	return c, launch.Creators, nil
}

// creatorsKey is the field of an origin fact with what keepCreator left. No view, prompt or
// tool result that shows the node has it: see scanNode.
const creatorsKey = "creators"

// keepCreator copies what people wrote for a task into every task that its agents led to,
// before the task is deleted or archived. It stands in the payload of their origin fact, and
// goes with them.
func keepCreator(q scopeQuerier, id int64) error {
	c, kept, err := readCreator(q, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // archived before, or a task of an old version without an origin fact
	}
	if err != nil {
		return err
	}
	entries, err := json.Marshal(append(kept, c))
	if err != nil {
		return err
	}
	link, err := json.Marshal([]map[string]int64{{"by": id}})
	if err != nil {
		return err
	}
	_, err = q.Exec(`WITH led AS (
  SELECT o.id FROM exploration_nodes o JOIN tasks t ON t.exploration_id=o.exploration_id
  WHERE o.kind='fact' AND o.state='origin' AND t.id<>$1
    AND (o.payload->'created_by_task'=to_jsonb($1::bigint) OR o.payload->'creators' @> $3::jsonb)
  ORDER BY o.id FOR UPDATE OF o
)
UPDATE exploration_nodes o SET payload=o.payload||jsonb_build_object('creators', COALESCE(o.payload->'creators','[]'::jsonb)||$2::jsonb)
FROM led WHERE o.id=led.id`, id, string(entries), string(link))
	return err
}
