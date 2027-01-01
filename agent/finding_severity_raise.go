package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

type severityStore interface {
	pictureStore
	LoweredFindings(ctx context.Context, taskID int64) ([]db.LoweredFinding, error)
	RaiseFinding(ctx context.Context, id int64, why string) (from, to string, raised bool, err error)
}

// RaiseProven gives the findings of a task that the XSS rule lowered what they were reported
// with, once the server saw the script run. A chain follows when each XSS that it names was
// seen. What a person set stays (db.RaiseFinding). Call it after every new proof; it reads
// all findings that are lowered, so a call that was lost is made up by the next one. The
// answer says what changed.
func RaiseProven(ctx context.Context, store severityStore, taskID int64) []string {
	var said []string
	if taskID <= 0 {
		return nil
	}
	for again := true; again; { // a chain can name a chain
		again = false
		list, err := store.LoweredFindings(ctx, taskID)
		if err != nil {
			slog.Warn("[xss] the lowered findings of a task could not be read", "task_id", taskID, "err", err)
			return said
		}
		for _, f := range list {
			why := ""
			if f.Executed {
				why = "the server saw the script run"
			} else if c := claimOf(f.NamedFinding); c.kind() == claimChain {
				c.steps = f.Steps
				parts, err := namedParts(ctx, store, taskID, c)
				if seen, unseen := xssParts(parts); err == nil && len(seen) > 0 && unseen == 0 {
					why = "the server saw the script run of each XSS that it names, finding " + strings.Join(seen, ", ")
				}
			}
			if why == "" {
				continue
			}
			from, to, raised, err := store.RaiseFinding(ctx, f.ID, why)
			if err != nil {
				slog.Warn("[xss] a proven finding could not be raised", "finding_id", f.ID, "err", err)
			}
			if raised {
				again = true
				said = append(said, fmt.Sprintf("Finding %d: severity %s, was %s, because %s.", f.ID, to, db.NormalizeSeverity(from), why))
			}
		}
	}
	return said
}

// xssParts are the XSS that a chain names: the ids of those that were seen running, and how
// many were not. A dismissed one is none. A chain that it names counts as one when it was
// lowered itself, or raised since.
func xssParts(parts []db.NamedFinding) (seen []string, unseen int) {
	for _, f := range parts {
		switch {
		case f.Dismissed || !partRestsOnXSS(f) && !(f.Executed && claimOf(f).kind() == claimChain):
		case f.Executed:
			seen = append(seen, strconv.FormatInt(f.ID, 10))
		default:
			unseen++
		}
	}
	return seen, unseen
}

// proofForDuplicate gives the proof of a report that repeats a stored finding to that
// finding: a picture on which script ran, or the callback of a browser.
func (t *ToolSet) proofForDuplicate(ctx context.Context, res map[string]any, findingID int64, execution string, raw json.RawMessage) {
	steps, _ := db.ParseFindingSteps(raw)
	known, err := t.ts.NamedFindings(ctx, t.taskID, []int64{findingID})
	i := slices.IndexFunc(known, func(f db.NamedFinding) bool { return f.ID == findingID })
	if err != nil || i < 0 {
		return
	}
	if c := claimOf(known[i]); c.restsOnXSS() || c.kind() == claimChain {
		if execution != "" {
			if err := t.ts.NoteExecution(ctx, t.taskID, findingID, execution); err != nil {
				slog.Warn("[xss] the proof of a repeat was not added", "finding_id", findingID, "err", err)
			}
		}
		if !known[i].Executed {
			if id := t.freeProof(ctx, steps); id > 0 {
				if err := t.ts.GivePicture(ctx, t.taskID, findingID, id); err != nil {
					slog.Warn("[xss] the picture of a repeat was not added", "finding_id", findingID, "err", err)
				}
			}
		}
	}
	if said := RaiseProven(ctx, t.ts, t.taskID); len(said) > 0 {
		res["severity_check"] = strings.Join(said, " ")
	}
}

// freeProof is a picture in the steps on which script ran and that no finding has, or 0.
func (t *ToolSet) freeProof(ctx context.Context, steps []db.FindingStep) int64 {
	ids := pictureIDs(steps)
	if len(ids) == 0 {
		return 0
	}
	pictures, err := t.ts.PicturesOfTask(ctx, t.taskID, ids)
	if err != nil {
		return 0
	}
	for _, id := range ids {
		if p, ok := pictures[id]; ok && p.ScriptRan && p.FindingID == 0 {
			return id
		}
	}
	return 0
}
