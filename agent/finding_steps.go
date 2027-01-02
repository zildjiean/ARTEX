package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// FindingStepsSchema is the steps property of report_finding and
// update_finding_report. Its type is a union on purpose: Norma checks a call
// against the schema before the tool runs and refuses the whole call when a
// plain "array" does not match, which would lose the finding over its steps.
// With a union it leaves the value to db.ParseFindingSteps.
func FindingStepsSchema(extra string) map[string]any {
	return map[string]any{
		"type":        []string{"array", "string"},
		"description": fmt.Sprintf("optional: how a person reproduces the finding, in order, at most %d short plain-text steps. Only what was really done; no live passwords or tokens.%s", db.MaxFindingSteps, extra),
		"items": map[string]any{"type": "object", "properties": map[string]any{
			"action":     str("what to do"),
			"url":        str("address"),
			"expected":   str("what a safe system does"),
			"seen":       str("what happened"),
			"detail":     str("request or command, and the key response lines"),
			"traffic_id": str("real traffic ID, if known"),
			"picture_id": StepPictureSchema(),
			"no_picture": StepNoPictureSchema(),
		}, "required": []string{"action"}},
	}
}

// StepPictureSchema is the step's reference to a picture of capture_evidence.
func StepPictureSchema() map[string]any { return str("from capture_evidence") }

// StepNoPictureSchema is the reason of a step that has no picture.
func StepNoPictureSchema() map[string]any { return str("why there is no picture") }

// stripStepTrafficID removes the traffic reference from the steps while
// automatic traffic binding is off, like the other traffic parameters.
func stripStepTrafficID(props map[string]any) {
	steps, _ := props["steps"].(map[string]any)
	items, _ := steps["items"].(map[string]any)
	fields, _ := items["properties"].(map[string]any)
	delete(fields, "traffic_id")
}

type findingStepsStore interface {
	SaveAgentFindingSteps(ctx context.Context, findingID int64, steps []db.FindingStep) (bool, error)
	RequestIsBound(ctx context.Context, findingID int64, trafficID string) (bool, error)
}

// SaveFindingSteps stores the steps a model sent for a finding that exists. It
// returns what happened, for the model, and never an error; "" means that the
// call had no steps. exists looks up a recorded request; nil when there is no way to.
func SaveFindingSteps(ctx context.Context, store findingStepsStore, findingID int64, raw json.RawMessage, exists func(context.Context, string) (bool, error)) string {
	steps, notes := db.ParseFindingSteps(raw)
	status := ""
	if len(steps) > 0 {
		saved, err := store.SaveAgentFindingSteps(ctx, findingID, steps)
		switch {
		case err != nil:
			slog.Warn("[steps] could not save the steps of a finding", "finding_id", findingID, "err", err)
			return "not saved (storage error); the finding itself is saved"
		case !saved:
			return "not saved: a person edited the steps of this finding, and those are kept"
		}
		status = fmt.Sprintf("%d saved", len(steps))
		// Asked after the save: from then on a request that is there stays.
		var gone []string
		for i, step := range steps {
			if step.TrafficID == "" || exists == nil {
				continue
			}
			if there, err := exists(ctx, step.TrafficID); err != nil || there {
				continue
			}
			// A bound request is evidence, also when the live traffic has lost it.
			if bound, err := store.RequestIsBound(ctx, findingID, step.TrafficID); err == nil && !bound {
				gone = append(gone, strconv.Itoa(i+1))
			}
		}
		if len(gone) > 0 {
			notes = append(notes, "step "+strings.Join(gone, ", ")+": no such recorded request, it was deleted or the ID is wrong; send it again to have it as evidence")
		}
	} else if len(notes) > 0 {
		status = "none saved"
	}
	if len(notes) > 0 {
		status += " (" + strings.Join(notes, "; ") + "); do not register the finding again"
	}
	return status
}

func (t *ToolSet) saveFindingSteps(ctx context.Context, findingID int64, raw json.RawMessage) string {
	if status := SaveFindingSteps(ctx, t.ts, findingID, raw, t.trafficProofChecker); status != "" {
		return status
	}
	return "none"
}
