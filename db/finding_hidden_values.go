package db

import (
	"context"
	"database/sql"
	"encoding/json"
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

func standsInSteps(value string, steps []FindingStep) bool {
	return slices.ContainsFunc(steps, func(step FindingStep) bool {
		return slices.ContainsFunc(step.Texts(), func(text string) bool {
			return slices.ContainsFunc(HiddenForms(value), func(form string) bool {
				return len(FindHidden(text, form, HiddenAsWord(form))) > 0
			})
		})
	})
}

// pruneHiddenTx drops the hidden values that no longer stand in the steps of the
// finding, for its pictures without an original. The caller holds the finding's row
// and calls it after each change of the steps and after an original goes.
func pruneHiddenTx(ctx context.Context, tx *sql.Tx, findingID int64) error {
	rows, err := tx.QueryContext(ctx, `SELECT c.picture_id,to_jsonb(c.hidden) FROM xfinit_finding_picture_checks c JOIN xfinit_finding_pictures p ON p.id=c.picture_id
WHERE p.finding_id=$1 AND p.original_deleted_at IS NOT NULL AND cardinality(c.hidden)>0 ORDER BY c.picture_id`, findingID)
	if err != nil {
		return err
	}
	defer rows.Close()
	hidden := map[int64][]string{}
	for rows.Next() {
		var id int64
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return err
		}
		var values []string
		if err := json.Unmarshal(raw, &values); err != nil {
			return err
		}
		hidden[id] = values
	}
	if err := rows.Err(); err != nil || len(hidden) == 0 {
		return err
	}
	current, err := scanFindingSteps(findingID, tx.QueryRowContext(ctx, findingStepsQuery, findingID))
	if err != nil {
		return err
	}
	for id, values := range hidden {
		left := slices.DeleteFunc(slices.Clone(values), func(v string) bool { return !standsInSteps(v, current.Steps) })
		if len(left) == len(values) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE xfinit_finding_picture_checks SET hidden=$2::text[] WHERE picture_id=$1`, id, left); err != nil {
			return err
		}
	}
	return nil
}
