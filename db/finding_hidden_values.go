package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The texts under the hide boxes of a picture, and where they stand in a text.
// The masking of the texts of a copy (evidence/picture_text.go) and the clean-up of
// the stored values use the same rule.

// HiddenForms are the ways in which a value can stand in a text or an address.
func HiddenForms(value string) []string {
	var out []string
	for _, form := range []string{value, url.PathEscape(value), url.QueryEscape(value), strings.ReplaceAll(value, " ", "-"), strings.ReplaceAll(value, " ", "_"), strings.ReplaceAll(value, " ", "")} {
		if form != "" && !slices.Contains(out, form) {
			out = append(out, form)
		}
	}
	return out
}

// HiddenAsWord: a short form counts only where no letter or digit is beside it.
func HiddenAsWord(form string) bool { return utf8.RuneCountInString(form) < 6 }

// FindHidden returns the places of form in s, without regard to case. With whole,
// only those with no letter or digit beside them.
func FindHidden(s, form string, whole bool) [][]int {
	re, err := regexp.Compile(`(?i)` + regexp.QuoteMeta(form))
	if err != nil || form == "" {
		return nil
	}
	alnum := func(r rune) bool { return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r)) }
	return slices.DeleteFunc(re.FindAllStringIndex(s, -1), func(at []int) bool {
		before, _ := utf8.DecodeLastRuneInString(s[:at[0]])
		after, _ := utf8.DecodeRuneInString(s[at[1]:])
		return whole && (alnum(before) || alnum(after))
	})
}

// Texts are the fields of a step that a report shows.
func (s FindingStep) Texts() []string {
	return []string{s.Action, s.URL, s.Expected, s.Seen, s.Detail, s.NoPicture}
}

// FindingText is one text of a finding that a report prints. Kind is a kind of
// findingTextColumns, or "steps" with the number of the step.
type FindingText struct {
	Kind string
	Step int
	Text string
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

var findingTextsQuery = func() string {
	var parts []string
	for _, c := range findingTextColumns {
		parts = append(parts, `SELECT '`+c.kind+`',x.`+c.column+` FROM `+findingTextRows[c.table]+` AND x.`+c.column+`<>''`)
	}
	return strings.Join(parts, "\nUNION ALL ")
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
		if err := rows.Scan(&t.Kind, &t.Text); err != nil {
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

func standsIn(value string, texts []FindingText) bool {
	return slices.ContainsFunc(HiddenForms(value), func(form string) bool {
		return slices.ContainsFunc(texts, func(t FindingText) bool { return len(FindHidden(t.Text, form, HiddenAsWord(form))) > 0 })
	})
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
	for id, values := range hidden {
		left := slices.DeleteFunc(slices.Clone(values), func(v string) bool { return !standsIn(v, texts) })
		if len(left) == len(values) {
			delete(hidden, id)
		} else {
			hidden[id] = left
		}
	}
	return hidden, nil
}

// pruneHiddenTx drops the hidden values that no longer stand in any text of the
// finding, for its pictures without an original. The caller holds the finding's row.
func pruneHiddenTx(ctx context.Context, tx *sql.Tx, findingID int64) error {
	pruned, err := prunedHidden(ctx, tx, findingID)
	if err != nil {
		return err
	}
	for id, left := range pruned {
		if _, err := tx.ExecContext(ctx, `UPDATE xfinit_finding_picture_checks SET hidden=$2::text[] WHERE picture_id=$1`, id, left); err != nil {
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
