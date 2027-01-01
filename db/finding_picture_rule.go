package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

// What agent/finding_picture_rule.go asks before a finding is stored. All of it only reads.

// TaskUsesBrowser reports whether "Use browser" is on in the task now.
func (d *DB) TaskUsesBrowser(ctx context.Context, taskID int64) (on bool, err error) {
	err = d.QueryRowContext(ctx, `SELECT COALESCE((SELECT use_browser FROM tasks WHERE id=$1),false)`, taskID).Scan(&on)
	return on, err
}

// PictureScriptRan is the code among the warnings of a picture for a page on which the
// server saw that injected script ran (server/script_ran.go).
const PictureScriptRan = "script_ran"

// ExecutionRemark begins the line that the server adds to the confidence rationale of an
// XSS when a browser called back. An agent cannot write it (agent/finding_xss_rule.go).
const ExecutionRemark = "Execution check: "

// TaskPicture is what the rules need to know of a picture.
type TaskPicture struct {
	FindingID int64 // 0: no finding has it
	ScriptRan bool
}

// PicturesOfTask returns the pictures among ids that belong to the task.
func (d *DB) PicturesOfTask(ctx context.Context, taskID int64, ids []int64) (map[int64]TaskPicture, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,COALESCE(finding_id,0),source=$3 AND warnings ? $4 FROM xfinit_finding_pictures WHERE task_id=$1 AND id=ANY($2::bigint[])`, taskID, ids, PictureByServer, PictureScriptRan)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]TaskPicture{}
	for rows.Next() {
		var id int64
		var p TaskPicture
		if err := rows.Scan(&id, &p.FindingID, &p.ScriptRan); err != nil {
			return nil, err
		}
		out[id] = p
	}
	return out, rows.Err()
}

// NamedFinding is a finding that a text names by its id or by the id of its node.
type NamedFinding struct {
	ID                                 int64
	VulnClass, Name, Summary, Severity string
	// Executed: the server saw the script of this XSS run.
	Executed bool
	// Dismissed: a person or the check of its report says that it is none, or a repeat.
	Dismissed bool
	// Lowered: the XSS rule lowered it, also when a person decided since.
	Lowered bool
}

// NamedFindings returns the findings of the task among ids.
func (d *DB) NamedFindings(ctx context.Context, taskID int64, ids []int64) ([]NamedFinding, error) {
	return queryListContext(ctx, d, func(rows *sql.Rows) (f NamedFinding, err error) {
		err = rows.Scan(&f.ID, &f.VulnClass, &f.Name, &f.Summary, &f.Severity, &f.Executed, &f.Dismissed, &f.Lowered)
		return f, err
	}, `SELECT f.id,COALESCE(f.vulnclass,''),COALESCE(f.name,''),COALESCE(f.summary,''),COALESCE(f.severity,''),
  starts_with(COALESCE(f.confidence_rationale,''),$3) OR strpos(COALESCE(f.confidence_rationale,''),E'\n'||$3)>0
  OR EXISTS(SELECT 1 FROM xfinit_finding_pictures p WHERE p.finding_id=f.id AND p.source=$4 AND p.warnings ? $5),
  COALESCE(f.status,'') IN ('false_positive','ignored','duplicate') OR COALESCE(f.verification_status,'')='false_positive',
  strpos(E'\n'||COALESCE(f.counterevidence,''),E'\n'||$6)>0 OR strpos(E'\n'||COALESCE(f.counterevidence,''),E'\n'||$7)>0
FROM findings f WHERE f.task_id=$1 AND (f.id=ANY($2::bigint[]) OR f.node_id=ANY($2::bigint[])) ORDER BY f.id`, taskID, ids, ExecutionRemark, PictureByServer, PictureScriptRan, SeverityRemark, severityDecided)
}

// ReportedFinding is a stored finding as far as a report that repeats it is compared with it.
type ReportedFinding struct {
	ID, NodeID                         int64
	VulnClass, Name, Summary, Evidence string
	Counterevidence                    string
	AssetIDs                           []int64
}

// ReportedFindings returns the newest findings of the task that nobody dismissed.
func (d *DB) ReportedFindings(ctx context.Context, taskID int64) ([]ReportedFinding, error) {
	return queryListContext(ctx, d, func(rows *sql.Rows) (f ReportedFinding, err error) {
		var assets []byte
		if err = rows.Scan(&f.ID, &f.NodeID, &f.VulnClass, &f.Name, &f.Summary, &f.Evidence, &f.Counterevidence, &assets); err != nil {
			return f, err
		}
		return f, json.Unmarshal(assets, &f.AssetIDs)
	}, `SELECT id,node_id,COALESCE(vulnclass,''),COALESCE(name,''),COALESCE(summary,''),COALESCE(evidence,''),COALESCE(counterevidence,''),COALESCE(asset_ids,'[]'::jsonb) FROM findings
WHERE task_id=$1 AND node_id IS NOT NULL AND COALESCE(status,'') NOT IN ('false_positive','ignored','duplicate') AND COALESCE(verification_status,'')<>'false_positive'
ORDER BY id DESC LIMIT 1000`, taskID)
}

func (s *ExplorationStore) ReportedFindings(ctx context.Context, taskID int64) ([]ReportedFinding, error) {
	return s.db.ReportedFindings(ctx, taskID)
}

// FindingPictureState says what a stored finding has already.
type FindingPictureState struct {
	Pictures   int
	Steps      []FindingStep
	ByOperator bool // a person wrote the steps, and no agent changes them
}

func (d *DB) FindingPictureState(ctx context.Context, findingID int64) (*FindingPictureState, error) {
	steps, err := d.GetFindingSteps(ctx, findingID)
	if err != nil {
		return nil, err
	}
	out := &FindingPictureState{Steps: steps.Steps, ByOperator: steps.UpdatedBy == stepsByOperator && len(steps.Steps) > 0}
	err = d.QueryRowContext(ctx, `SELECT count(*) FROM xfinit_finding_pictures WHERE finding_id=$1`, findingID).Scan(&out.Pictures)
	return out, err
}

func (s *ExplorationStore) TaskUsesBrowser(ctx context.Context, taskID int64) (bool, error) {
	return s.db.TaskUsesBrowser(ctx, taskID)
}

func (s *ExplorationStore) PicturesOfTask(ctx context.Context, taskID int64, ids []int64) (map[int64]TaskPicture, error) {
	return s.db.PicturesOfTask(ctx, taskID, ids)
}

func (s *ExplorationStore) NamedFindings(ctx context.Context, taskID int64, ids []int64) ([]NamedFinding, error) {
	return s.db.NamedFindings(ctx, taskID, ids)
}

func (s *ExplorationStore) FindingPictureState(ctx context.Context, findingID int64) (*FindingPictureState, error) {
	return s.db.FindingPictureState(ctx, findingID)
}

// keepPictureReason takes the saved reason over when an agent's new steps have neither a
// picture nor a reason: the new list would lose it without a word.
func keepPictureReason(old, steps []FindingStep) {
	if len(steps) == 0 {
		return
	}
	for _, s := range steps {
		if s.PictureID != "" || strings.TrimSpace(s.NoPicture) != "" {
			return
		}
	}
	for _, o := range old {
		if o.NoPicture == "" {
			continue
		}
		at := len(steps) - 1
		for i, s := range steps {
			if o.URL != "" && s.URL == o.URL {
				at = i
				break
			}
		}
		steps[at].NoPicture = o.NoPicture
		return
	}
}
