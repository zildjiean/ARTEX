package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The texts under the hide boxes of a picture, and where they stand in a text.
// The masking of the texts of a copy (evidence/picture_text.go) and the clean-up of
// the stored values use the same rule (finding_text_fold.go).

// Texts are the fields of a step that a report shows.
func (s FindingStep) Texts() []string {
	return []string{s.Action, s.URL, s.Expected, s.Seen, s.Detail, s.NoPicture}
}

// FindingText is one text of a finding that a report prints. Kind is a kind of
// findingTextColumns, or "steps" with the number of the step. Picture is the picture
// that the text belongs to, 0 for none.
type FindingText struct {
	Kind    string
	Step    int
	Picture int64
	Text    string
}

// TextsBeside returns the texts that a masked report prints beside those of the
// picture itself. They belong to it by its number: another picture can have the same
// title.
func TextsBeside(picture int64, texts []FindingText) []FindingText {
	return slices.DeleteFunc(append([]FindingText{}, texts...), func(t FindingText) bool {
		return t.Kind == PictureOriginalText || t.Kind == "picture" && t.Picture == picture
	})
}

// PictureOriginalText is the kind for the texts as recorded of a picture whose
// original is there. Only a report with real values prints them.
const PictureOriginalText = "picture_original"

// findingTextColumns are the texts of a finding that a report prints, here or in the
// portal; the texts of the steps are in FindingStep.Texts. A hidden word stays as
// long as it stands in one of them. A text column that no report prints is in
// TestEachTextOfAFindingIsListed.
var findingTextColumns = []struct{ kind, table, column string }{
	{"name", "findings", "name"},
	{"type", "findings", "vulnclass"},
	{"summary", "findings", "summary"},
	{"evidence", "findings", "evidence"},
	{"report", "findings", "report"},
	{"verification", "findings", "verification_note"},
	{"counterevidence", "findings", "counterevidence"},
	{"rationale", "findings", "confidence_rationale"},
	{"retest", "finding_retests", "notes"},
	{"retest", "finding_retests", "summary"},
	{"retest", "finding_retests", "evidence"},
	{"traffic", "finding_traffic_bindings", "note"},
	{"traffic", "traffic_evidence_snapshots", "url"},
	{"asset", "assets", "url"},
	{"asset", "assets", "domain"},
	{"asset", "assets", "root_domain"},
	{"asset", "assets", "ip"},
	{"asset", "assets", "app_name"},
	{"picture", "xfinit_finding_picture_checks", "url"},
	{"picture", "xfinit_finding_picture_checks", "title"},
	{"picture", "xfinit_finding_picture_checks", "role"},
	{PictureOriginalText, "xfinit_finding_pictures", "url"},
	{PictureOriginalText, "xfinit_finding_pictures", "title"},
	{PictureOriginalText, "xfinit_finding_pictures", "role"},
}

// findingTextRows are the rows of the finding $1 in each of those tables, as x.
var findingTextRows = map[string]string{
	"findings":                   `findings x WHERE x.id=$1`,
	"finding_retests":            `finding_retests x WHERE x.finding_id=$1`,
	"finding_traffic_bindings":   `finding_traffic_bindings x WHERE x.finding_id=$1`,
	"traffic_evidence_snapshots": `finding_traffic_bindings b JOIN traffic_evidence_snapshots x ON x.id=b.snapshot_id WHERE b.finding_id=$1`,
	// Its affected assets. asset_ids has no foreign key and can hold anything.
	"assets": `assets x WHERE x.id=ANY(ARRAY(SELECT CASE WHEN v#>>'{}' ~ '^[0-9]{1,18}$' THEN (v#>>'{}')::bigint END
FROM findings f CROSS JOIN LATERAL jsonb_path_query(f.asset_ids,'$[*]') v WHERE f.id=$1))`,
	"xfinit_finding_picture_checks": `xfinit_finding_pictures p JOIN xfinit_finding_picture_checks x ON x.picture_id=p.id WHERE p.finding_id=$1`,
	"xfinit_finding_pictures":       `xfinit_finding_pictures x WHERE x.finding_id=$1 AND x.original_deleted_at IS NULL`,
}

// The order is always the same, because a person confirms the list as it was shown.
var findingTextsQuery = func() string {
	var parts []string
	for i, c := range findingTextColumns {
		row, picture := "x.id", "0"
		switch c.table {
		case "traffic_evidence_snapshots":
			row = "b.id"
		case "xfinit_finding_picture_checks":
			row, picture = "p.id", "p.id"
		case "xfinit_finding_pictures":
			picture = "x.id"
		}
		parts = append(parts, fmt.Sprintf(`SELECT %d AS n,%s::bigint AS id,'%s' AS kind,%s::bigint AS picture,x.%s::text AS body FROM %s AND x.%s<>''`, i, row, c.kind, picture, c.column, findingTextRows[c.table], c.column))
	}
	return `SELECT kind,picture,body FROM (` + strings.Join(parts, "\nUNION ALL ") + `) t ORDER BY n,id`
}()

type findingReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// FindingTexts returns every text of the finding that a report prints.
func (d *DB) FindingTexts(ctx context.Context, findingID int64) ([]FindingText, error) {
	return findingTexts(ctx, d, findingID)
}

func findingTexts(ctx context.Context, q findingReader, findingID int64) ([]FindingText, error) {
	rows, err := q.QueryContext(ctx, findingTextsQuery, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingText
	for rows.Next() {
		var t FindingText
		if err := rows.Scan(&t.Kind, &t.Picture, &t.Text); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	steps, err := scanFindingSteps(findingID, q.QueryRowContext(ctx, findingStepsQuery, findingID))
	if err != nil {
		return nil, err
	}
	for i, step := range steps.Steps {
		for _, text := range step.Texts() {
			if text != "" {
				out = append(out, FindingText{Kind: "steps", Step: i + 1, Text: text})
			}
		}
	}
	return out, nil
}

// PictureHidden returns the hidden values that a masked report gets with the picture.
func (d *DB) PictureHidden(ctx context.Context, id int64) (out []string, err error) {
	var raw []byte
	err = d.QueryRowContext(ctx, `SELECT to_jsonb(COALESCE(hidden,'{}')) FROM xfinit_finding_picture_checks WHERE picture_id=$1`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return out, json.Unmarshal(raw, &out)
}

// prunedHidden returns the new lists of the pictures of the finding that have no
// original and a hidden value that no text of the finding has any more.
func prunedHidden(ctx context.Context, q findingReader, findingID int64) (map[int64][]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT c.picture_id,to_jsonb(c.hidden) FROM xfinit_finding_picture_checks c JOIN xfinit_finding_pictures p ON p.id=c.picture_id
WHERE p.finding_id=$1 AND p.original_deleted_at IS NOT NULL AND cardinality(c.hidden)>0`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hidden := map[int64][]string{}
	for rows.Next() {
		var id int64
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var values []string
		if err := json.Unmarshal(raw, &values); err != nil {
			return nil, err
		}
		hidden[id] = values
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil || len(hidden) == 0 {
		return nil, err
	}
	texts, err := findingTexts(ctx, q, findingID)
	if err != nil {
		return nil, err
	}
	folded := make([]FoldedText, len(texts))
	for i, t := range texts {
		folded[i] = FoldText(t.Text)
	}
	for id, values := range hidden {
		left := slices.DeleteFunc(slices.Clone(values), func(v string) bool {
			forms := HiddenForms(v)
			return !slices.ContainsFunc(folded, func(t FoldedText) bool {
				return slices.ContainsFunc(forms, t.HasForm)
			})
		})
		if len(left) == len(values) {
			delete(hidden, id)
		} else {
			hidden[id] = left
		}
	}
	return hidden, nil
}

// pruneHiddenTx drops the hidden values that no longer stand in any text of the
// finding, for its pictures without an original. Somebody can write one there again, so
// from then on there is a known gap. The caller holds the finding's row.
func pruneHiddenTx(ctx context.Context, tx *sql.Tx, findingID int64) error {
	pruned, err := prunedHidden(ctx, tx, findingID)
	if err != nil {
		return err
	}
	for id, left := range pruned {
		if _, err := tx.ExecContext(ctx, `UPDATE xfinit_finding_picture_checks SET hidden=$2::text[],hidden_gap_known=true WHERE picture_id=$1`, id, left); err != nil {
			return err
		}
	}
	return nil
}

// PruneHidden does it for all findings. Many places write the texts of a finding, so
// the hourly clean-up finds what the saves of a person and an agent do not.
func (d *DB) PruneHidden(ctx context.Context) error {
	ids, err := queryList(d, scanInt64, `SELECT DISTINCT p.finding_id FROM xfinit_finding_picture_checks c JOIN xfinit_finding_pictures p ON p.id=c.picture_id
WHERE p.finding_id IS NOT NULL AND p.original_deleted_at IS NOT NULL AND cardinality(c.hidden)>0 ORDER BY 1`)
	if err != nil {
		return err
	}
	var failed error
	for _, id := range ids {
		// First without a lock: mostly there is nothing to do.
		if pruned, err := prunedHidden(ctx, d, id); err != nil {
			failed = errors.Join(failed, err)
			continue
		} else if len(pruned) == 0 {
			continue
		}
		err := d.withTx(ctx, func(tx *sql.Tx) error {
			if err := LockFindingEvidenceTx(tx, id, nil); err != nil {
				return err
			}
			return pruneHiddenTx(ctx, tx, id)
		})
		// Gone meanwhile, or on the way into an archive: a restore does it then.
		if !errors.Is(err, ErrFindingNotFound) && !errors.Is(err, ErrTaskArchiveState) {
			failed = errors.Join(failed, err)
		}
	}
	return failed
}
