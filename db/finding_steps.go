package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// FindingStep is one reproduction step. Every field is plain text that a model
// or a target may have written: show it as text, never as HTML, Markdown or a
// link. TrafficID names a captured request; it is a claim until a binding of the
// finding has the same source traffic ID.
type FindingStep struct {
	Action    string `json:"action"`
	URL       string `json:"url,omitempty"`
	Expected  string `json:"expected,omitempty"`
	Seen      string `json:"seen,omitempty"`
	Detail    string `json:"detail,omitempty"`
	TrafficID string `json:"traffic_id,omitempty"`
	// PictureID is a picture of this finding; NoPicture says why the step has none.
	PictureID string `json:"picture_id,omitempty"`
	NoPicture string `json:"no_picture,omitempty"`
}

// MaxFindingSteps and the limits in findingStepFields bound one finding's steps
// (lengths in characters). The edit window uses the same numbers.
const MaxFindingSteps = 20

type findingStepField struct {
	name      string
	max       int
	multiline bool
	get       func(*FindingStep) *string
}

var findingStepFields = []findingStepField{
	{"action", 300, false, func(s *FindingStep) *string { return &s.Action }},
	{"url", 2000, false, func(s *FindingStep) *string { return &s.URL }},
	{"expected", 500, true, func(s *FindingStep) *string { return &s.Expected }},
	{"seen", 500, true, func(s *FindingStep) *string { return &s.Seen }},
	{"detail", 2000, true, func(s *FindingStep) *string { return &s.Detail }},
	{"traffic_id", 200, false, func(s *FindingStep) *string { return &s.TrafficID }},
	{"picture_id", 20, false, func(s *FindingStep) *string { return &s.PictureID }},
	{"no_picture", 200, false, func(s *FindingStep) *string { return &s.NoPicture }},
}

const (
	stepsByAgent    = "agent"
	stepsByOperator = "operator"
)

var ErrFindingStepsConflict = errors.New("the steps have changed, please refresh and retry")

// FindingSteps is the stored list. Version 0 means that nothing was stored yet.
type FindingSteps struct {
	FindingID int64         `json:"finding_id,string"`
	Version   int64         `json:"version"`
	UpdatedBy string        `json:"updated_by,omitempty"`
	UpdatedAt *time.Time    `json:"updated_at,omitempty"`
	Steps     []FindingStep `json:"steps"`
}

// cleanStepText drops control characters and the invisible characters that
// reorder text on screen. A single-line field also loses its line breaks.
func cleanStepText(s string, multiline bool) string {
	s = strings.ReplaceAll(utf8Clean(s), "\r\n", "\n")
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			if multiline {
				return r
			}
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r):
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// ParseFindingSteps reads the steps a model sent. It never fails: what cannot be
// used is dropped or shortened, and notes says so for the model. No usable step
// gives a nil list.
func ParseFindingSteps(raw json.RawMessage) (steps []FindingStep, notes []string) {
	raw = bytes.TrimSpace(raw)
	// Some models send the list as a string of JSON.
	var text string
	if len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &text) == nil {
		raw = bytes.TrimSpace([]byte(text))
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var items []json.RawMessage
	if raw[0] == '{' {
		items = []json.RawMessage{raw}
	} else if json.Unmarshal(raw, &items) != nil {
		return nil, []string{"steps is not a list of objects, so it was dropped"}
	}
	dropped := 0
	for i, item := range items {
		if len(steps) == MaxFindingSteps {
			notes = append(notes, fmt.Sprintf("only the first %d steps were kept", MaxFindingSteps))
			break
		}
		step, ok := parseFindingStep(item)
		if !ok {
			dropped++
			continue
		}
		for _, f := range findingStepFields {
			value := f.get(&step)
			if utf8.RuneCountInString(*value) > f.max {
				*value = string([]rune(*value)[:f.max-1]) + "…"
				notes = append(notes, fmt.Sprintf("step %d: %s was cut to %d characters", i+1, f.name, f.max))
			}
		}
		steps = append(steps, step)
	}
	if dropped > 0 {
		notes = append(notes, fmt.Sprintf("%d without an action dropped", dropped))
	}
	return steps, notes
}

func parseFindingStep(item json.RawMessage) (FindingStep, bool) {
	var step FindingStep
	var text string
	if json.Unmarshal(item, &text) == nil {
		step.Action = cleanStepText(text, false)
		return step, step.Action != ""
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(item, &fields) != nil {
		return step, false
	}
	for _, f := range findingStepFields {
		value := fields[f.name]
		if len(value) == 0 || string(value) == "null" {
			continue
		}
		text = ""
		if json.Unmarshal(value, &text) != nil {
			text = string(value) // a number, or an object with a request in it
		}
		*f.get(&step) = cleanStepText(text, f.multiline)
	}
	return step, step.Action != ""
}

// CheckFindingSteps is the strict form for a person's edit: nothing is dropped
// or shortened, a list that breaks a limit is refused.
func CheckFindingSteps(in []FindingStep) ([]FindingStep, error) {
	if len(in) > MaxFindingSteps {
		return nil, fmt.Errorf("too many steps: %d (at most %d)", len(in), MaxFindingSteps)
	}
	out := make([]FindingStep, 0, len(in))
	for i, step := range in {
		for _, f := range findingStepFields {
			value := f.get(&step)
			*value = cleanStepText(*value, f.multiline)
			if utf8.RuneCountInString(*value) > f.max {
				return nil, fmt.Errorf("step %d: %s is longer than %d characters", i+1, f.name, f.max)
			}
		}
		if step.Action == "" {
			return nil, fmt.Errorf("step %d: action is required", i+1)
		}
		out = append(out, step)
	}
	return out, nil
}

// GetFindingSteps returns an empty list when the finding has no steps.
func (d *DB) GetFindingSteps(ctx context.Context, findingID int64) (*FindingSteps, error) {
	return scanFindingSteps(findingID, d.QueryRowContext(ctx, findingStepsQuery, findingID))
}

const findingStepsQuery = `SELECT version,updated_by,updated_at,steps FROM xfinit_finding_steps WHERE finding_id=$1`

func scanFindingSteps(findingID int64, row *sql.Row) (*FindingSteps, error) {
	out := &FindingSteps{FindingID: findingID, Steps: []FindingStep{}}
	var raw []byte
	err := row.Scan(&out.Version, &out.UpdatedBy, &out.UpdatedAt, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	return out, json.Unmarshal(raw, &out.Steps)
}

// SaveAgentFindingSteps replaces the steps, but never steps that a person
// edited: then it writes nothing and returns false.
func (d *DB) SaveAgentFindingSteps(ctx context.Context, findingID int64, steps []FindingStep) (bool, error) {
	err := d.writeFindingSteps(ctx, findingID, stepsByAgent, steps, func(current *FindingSteps) error {
		if current.UpdatedBy == stepsByOperator && len(current.Steps) > 0 {
			return errKeepFindingSteps
		}
		return nil
	})
	if errors.Is(err, errKeepFindingSteps) {
		return false, nil
	}
	return err == nil, err
}

func (s *ExplorationStore) SaveAgentFindingSteps(ctx context.Context, findingID int64, steps []FindingStep) (bool, error) {
	return s.db.SaveAgentFindingSteps(ctx, findingID, steps)
}

// RequestIsBound reports that the recorded request is bound to the finding as evidence.
func (d *DB) RequestIsBound(ctx context.Context, findingID int64, trafficID string) (bound bool, err error) {
	err = d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id
WHERE b.finding_id=$1 AND s.source_traffic_id=$2)`, findingID, trafficID).Scan(&bound)
	return bound, err
}

func (s *ExplorationStore) RequestIsBound(ctx context.Context, findingID int64, trafficID string) (bool, error) {
	return s.db.RequestIsBound(ctx, findingID, trafficID)
}

var errKeepFindingSteps = errors.New("keep the present steps")

// SaveOperatorFindingSteps stores a person's edit of the given version. steps
// must have passed CheckFindingSteps.
func (d *DB) SaveOperatorFindingSteps(ctx context.Context, findingID, version int64, steps []FindingStep) error {
	return d.writeFindingSteps(ctx, findingID, stepsByOperator, steps, func(current *FindingSteps) error {
		if current.Version != version {
			return ErrFindingStepsConflict
		}
		return nil
	})
}

// writeFindingSteps holds the finding's row, so writes are in order, and refuses
// a finding whose task is being archived. It changes no column of findings:
// steps do not make the traffic evidence or the report out of date. A step can name
// the only copy of a request, so it takes the evidence lock like a binding: the
// clean-up of the traffic either sees the step or is done before it.
func (d *DB) writeFindingSteps(ctx context.Context, findingID int64, by string, steps []FindingStep, check func(*FindingSteps) error) error {
	if steps == nil {
		steps = []FindingStep{}
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		current, err := scanFindingSteps(findingID, tx.QueryRowContext(ctx, findingStepsQuery, findingID))
		if err != nil {
			return err
		}
		if err := check(current); err != nil {
			return err
		}
		if err := linkStepPicturesTx(ctx, tx, findingID, by, current.Steps, steps); err != nil {
			return err
		}
		raw, err := json.Marshal(steps)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO xfinit_finding_steps(finding_id,steps,updated_by) VALUES($1,$2::jsonb,$3)
ON CONFLICT (finding_id) DO UPDATE SET steps=EXCLUDED.steps,updated_by=EXCLUDED.updated_by,version=xfinit_finding_steps.version+1,updated_at=now()`,
			findingID, string(raw), by); err != nil {
			return err
		}
		return pruneHiddenTx(ctx, tx, findingID)
	})
}

// findingStepsArchiveTable is the name of the steps in a task archive.
const findingStepsArchiveTable = "xfinit_finding_steps"

const findingStepsArchiveQuery = `SELECT s.* FROM xfinit_finding_steps s JOIN findings f ON f.id=s.finding_id WHERE f.task_id=$1 ORDER BY s.finding_id`

// ArchiveNamedTraffic returns the ids of the requests that the archived steps and pictures name. Their
// hosts need not belong to the task, so the archive takes them by id.
func ArchiveNamedTraffic(snapshot *TaskArchiveSnapshot) ([]string, error) {
	var out []string
	if raw := snapshot.Tables[findingStepsArchiveTable]; rawRowCount(raw) > 0 {
		var rows []struct {
			Steps json.RawMessage `json:"steps"`
		}
		if err := json.Unmarshal(raw, &rows); err != nil {
			return nil, err
		}
		for _, row := range rows {
			steps, _ := ParseFindingSteps(row.Steps)
			for _, s := range steps {
				out = appendTrafficID(out, s.TrafficID)
			}
		}
	}
	pictures, err := ArchivePictures(snapshot)
	for _, p := range pictures {
		out = appendTrafficID(out, p.TrafficID)
	}
	return out, err
}

// appendTrafficID also adds the id in small letters, as the store writes it.
func appendTrafficID(ids []string, id string) []string {
	for _, id := range []string{strings.TrimSpace(id), strings.ToLower(strings.TrimSpace(id))} {
		if id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// TrafficNamedByOthers returns the ids of the requests that the steps and pictures of other tasks name.
func (d *DB) TrafficNamedByOthers(ctx context.Context, taskID int64) ([]string, error) {
	named, err := queryList(d, scanString, `SELECT DISTINCT btrim(v#>>'{}') FROM xfinit_finding_steps x JOIN findings f ON f.id=x.finding_id, jsonb_path_query(x.steps,'$[*].traffic_id') v
WHERE f.task_id IS DISTINCT FROM $1
UNION SELECT btrim(traffic_id) FROM xfinit_finding_pictures WHERE task_id IS DISTINCT FROM $1`, taskID)
	var out []string
	for _, id := range named {
		out = appendTrafficID(out, id)
	}
	return out, err
}

// restoreFindingStepsTx puts archived steps back. An archive from before this
// table has none. The rows go through the same limits as a model's steps, and
// only findings of the archived task can get them.
func restoreFindingStepsTx(tx *sql.Tx, snapshot *TaskArchiveSnapshot) error {
	raw := snapshot.Tables[findingStepsArchiveTable]
	if rawRowCount(raw) == 0 {
		return nil
	}
	var rows []struct {
		FindingID int64           `json:"finding_id"`
		Steps     json.RawMessage `json:"steps"`
		Version   int64           `json:"version"`
		UpdatedBy string          `json:"updated_by"`
		UpdatedAt *time.Time      `json:"updated_at"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return err
	}
	for _, row := range rows {
		steps, _ := ParseFindingSteps(row.Steps)
		if steps == nil {
			steps = []FindingStep{}
		}
		if row.UpdatedBy != stepsByOperator {
			row.UpdatedBy = stepsByAgent
		}
		clean, err := json.Marshal(steps)
		if err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO xfinit_finding_steps(finding_id,steps,version,updated_by,updated_at)
SELECT id,$3::jsonb,GREATEST($4::bigint,1),$5,COALESCE($6::timestamptz,now()) FROM findings WHERE id=$1 AND task_id=$2`,
			row.FindingID, snapshot.TaskID, string(clean), row.Version, row.UpdatedBy, row.UpdatedAt)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return fmt.Errorf("steps reference a finding outside the archived task: %d", row.FindingID)
		}
	}
	return nil
}
