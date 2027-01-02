package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The server stores an XSS that nobody saw running as Medium at most (agent/finding_xss_rule.go)
// and says so in a line of its counterevidence. That line is also the memory: as long as it
// is there, no person has decided the severity, and a later proof gives back what was
// reported (agent/finding_severity_raise.go).

const (
	// SeverityRemark begins the line.
	SeverityRemark = "Severity check: "
	// severityDecided takes its place once a person set the severity or the CVSS vector.
	severityDecided = "Severity check (a person decided since): "
)

var severityRemarkRe = regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(SeverityRemark) + `reported as (high|critical)( by its CVSS vector)?, stored as (\w+): .*$`)
var severityVectorRe = regexp.MustCompile(`The CVSS vector (CVSS:3\.1/[A-Z:/]+) was left out`)

// SeverityLowered is what the line says.
type SeverityLowered struct {
	Reported string
	ByVector bool // only the vector was above the limit, the severity is as reported
	Stored   string
	Vector   string // "" when none was left out
}

// Text is the line for a finding.
func (l SeverityLowered) Text(why string) string {
	by, left := "", ""
	if l.ByVector {
		by = " by its CVSS vector"
	}
	if l.Vector != "" {
		left = " The CVSS vector " + l.Vector + " was left out."
	}
	return fmt.Sprintf("%sreported as %s%s, stored as %s: %s.%s", SeverityRemark, l.Reported, by, l.Stored, why, left)
}

// ReadSeverityLowered finds the line. ok is false without one, and after a person decided.
func ReadSeverityLowered(counterevidence string) (l SeverityLowered, ok bool) {
	m := severityRemarkRe.FindStringSubmatch(counterevidence)
	if m == nil {
		return l, false
	}
	l = SeverityLowered{Reported: m[1], ByVector: m[2] != "", Stored: m[3]}
	if v := severityVectorRe.FindStringSubmatch(m[0]); v != nil {
		l.Vector = v[1]
	}
	return l, true
}

// SeverityWasChecked also reports a line that a person's decision ended.
func SeverityWasChecked(counterevidence string) bool {
	_, ok := ReadSeverityLowered(counterevidence)
	return ok || strings.Contains(counterevidence, severityDecided)
}

// decideSeverityTx notes that a person set the severity, whatever it is now.
func decideSeverityTx(ctx context.Context, tx *sql.Tx, id int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE findings SET counterevidence=regexp_replace(counterevidence,'(^|\n)'||$2,'\1'||$3,'g') WHERE id=$1 AND strpos(COALESCE(counterevidence,''),$2)>0`, id, SeverityRemark, severityDecided)
	return err
}

// LoweredFinding is one with the line, and its steps.
type LoweredFinding struct {
	NamedFinding
	Steps []FindingStep
}

// LoweredFindings returns the findings of the task whose severity the server lowered and
// nobody set since.
func (d *DB) LoweredFindings(ctx context.Context, taskID int64) ([]LoweredFinding, error) {
	type row struct {
		id      int64
		counter string
		steps   []byte
	}
	rows, err := queryListContext(ctx, d, func(rows *sql.Rows) (r row, err error) {
		return r, rows.Scan(&r.id, &r.counter, &r.steps)
	}, `SELECT f.id,f.counterevidence,COALESCE(s.steps,'[]'::jsonb) FROM findings f LEFT JOIN xfinit_finding_steps s ON s.finding_id=f.id
WHERE f.task_id=$1 AND strpos(COALESCE(f.counterevidence,''),$2)>0 ORDER BY f.id`, taskID, SeverityRemark)
	if err != nil {
		return nil, err
	}
	steps := map[int64][]FindingStep{}
	var ids []int64
	for _, r := range rows {
		if _, ok := ReadSeverityLowered(r.counter); !ok {
			continue
		}
		var list []FindingStep
		if err := json.Unmarshal(r.steps, &list); err != nil {
			return nil, err
		}
		steps[r.id], ids = list, append(ids, r.id)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	// By id of the finding only: NamedFindings also takes the id of a node.
	named, err := d.NamedFindings(ctx, taskID, ids)
	var out []LoweredFinding
	for _, f := range named {
		if list, ok := steps[f.ID]; ok {
			out = append(out, LoweredFinding{f, list})
		}
	}
	return out, err
}

// RaiseFinding gives a finding the severity and the vector that it was reported with. It
// does nothing when a person set the severity, or dismissed the finding. why goes to the
// finding and to the activity of its task.
func (d *DB) RaiseFinding(ctx context.Context, id int64, why string) (from, to string, raised bool, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, id, nil); err != nil {
			return err
		}
		var nodeID sql.NullInt64
		var counter, rationale, vector, status string
		if err := tx.QueryRowContext(ctx, `SELECT node_id,COALESCE(severity,''),COALESCE(counterevidence,''),COALESCE(confidence_rationale,''),COALESCE(cvss_vector,''),COALESCE(status,'') FROM findings WHERE id=$1`, id).
			Scan(&nodeID, &from, &counter, &rationale, &vector, &status); err != nil {
			return err
		}
		l, ok := ReadSeverityLowered(counter)
		if !ok || NormalizeSeverity(from) != l.Stored || slices.Contains([]string{"false_positive", "ignored", "duplicate"}, status) {
			return nil
		}
		to = l.Reported
		said := fmt.Sprintf("severity raised from %s to %s, as first reported: %s.", l.Stored, to, why)
		if l.ByVector {
			to = l.Stored
			said = fmt.Sprintf("the CVSS vector first reported is back: %s.", why)
		}
		counter = strings.TrimSpace(strings.Join(slices.DeleteFunc(strings.Split(counter, "\n"), severityRemarkRe.MatchString), "\n"))
		rationale = strings.TrimSpace(rationale + "\n" + ExecutionRemark + said)
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET counterevidence=$2,confidence_rationale=$3 WHERE id=$1`, id, counter, rationale); err != nil {
			return err
		}
		if err := setFindingColTx(ctx, tx, id, nodeID, "severity", to); err != nil {
			return err
		}
		if l.Vector != "" && vector == "" {
			if err := setFindingCVSSVectorTx(ctx, tx, id, nodeID, l.Vector); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO activity(exploration_id,node_id,worker,kind,summary,detail)
SELECT n.exploration_id,(SELECT min(e.src_id) FROM exploration_edges e WHERE e.dst_id=n.id AND e.rel=$3),'system','text',$2,$2 FROM exploration_nodes n WHERE n.id=$1`,
			nodeID, fmt.Sprintf("Finding %d: %s", id, said), RelYields); err != nil {
			return err
		}
		raised = true
		return nil
	})
	return from, to, raised, err
}

// NoteExecution adds a line of the server on how the script of the finding was seen to run.
func (d *DB) NoteExecution(ctx context.Context, taskID, id int64, line string) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, id, nil); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE findings SET confidence_rationale=btrim(COALESCE(confidence_rationale,'')||E'\n'||$3,E'\n') WHERE id=$1 AND task_id=$2 AND strpos(COALESCE(confidence_rationale,''),$3)=0`, id, taskID, line)
		return err
	})
}

// GivePicture gives a finding a picture of its task that no finding has, beside its steps.
func (d *DB) GivePicture(ctx context.Context, taskID, id, picture int64) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, id, nil); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE xfinit_finding_pictures p SET finding_id=f.id FROM findings f
WHERE f.id=$1 AND f.task_id=$2 AND p.id=$3 AND p.finding_id IS NULL AND p.task_id=f.task_id
  AND (SELECT count(*) FROM xfinit_finding_pictures WHERE finding_id=f.id)<$4`, id, taskID, picture, MaxFindingPictures)
		return err
	})
}

func (s *ExplorationStore) LoweredFindings(ctx context.Context, taskID int64) ([]LoweredFinding, error) {
	return s.db.LoweredFindings(ctx, taskID)
}

func (s *ExplorationStore) RaiseFinding(ctx context.Context, id int64, why string) (from, to string, raised bool, err error) {
	return s.db.RaiseFinding(ctx, id, why)
}

func (s *ExplorationStore) NoteExecution(ctx context.Context, taskID, id int64, line string) error {
	return s.db.NoteExecution(ctx, taskID, id, line)
}

func (s *ExplorationStore) GivePicture(ctx context.Context, taskID, id, picture int64) error {
	return s.db.GivePicture(ctx, taskID, id, picture)
}
