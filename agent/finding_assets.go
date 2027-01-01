package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// findingAssetNote rides on the description of report_finding, so databases that
// keep an older copy of the tool's schema get it too.
const findingAssetNote = "\nasset_ids are the ids that list_assets or insert_assets returned for the affected host in this task. Never a position in a list, a count or a guess: ids are shared by all tasks, so a wrong number names a system of another task. Leave asset_ids out when you do not know the id, and name the affected host in the summary. asset_check in the answer says when ids were not accepted."

// findingAssets is the outcome of the asset check of one report.
type findingAssets struct {
	ids    []int64
	note   string // what was changed; empty when everything was accepted
	advice string // how to add the missing link, for a finding that was stored
}

// checkFindingAssets keeps the assets of this task and replaces a wrong id by the
// asset of the finding's host when that is certain. It never refuses the report:
// a finding without an asset can be linked later, a lost one is gone.
func (t *ToolSet) checkFindingAssets(ctx context.Context, raw []json.RawMessage, name, summary, evidence string) findingAssets {
	ids := pidList(raw)
	if t.taskID <= 0 || len(raw) == 0 {
		return findingAssets{ids: ids}
	}
	if len(ids) == 0 {
		return findingAssets{note: "asset_ids has no usable id, so no asset was linked.", advice: t.findingAssetAdvice(nil)}
	}
	check, err := t.ts.CheckFindingAssets(ctx, t.taskID, ids, name, summary, evidence)
	if err != nil {
		slog.Warn("[finding] asset check failed", "task_id", t.taskID, "err", err)
		return findingAssets{note: "asset_ids could not be checked, so no asset was linked.", advice: t.findingAssetAdvice(nil)}
	}
	out := findingAssets{ids: check.IDs}
	if len(check.Rejected) == 0 {
		return out
	}
	slog.Info("[finding] asset ids of another task refused", "task_id", t.taskID, "rejected", check.Rejected, "kept", check.IDs)
	out.note = fmt.Sprintf("asset_ids %v are not assets of this task and were not linked.", check.Rejected)
	switch {
	case check.ByHost != nil:
		out.note += fmt.Sprintf(" Linked instead by the host the finding names: #%d %s %s.", check.ByHost.ID, check.ByHost.Type, compactAssetLabel(check.ByHost))
	case len(check.IDs) > 0:
		out.note += fmt.Sprintf(" Linked: %v.", check.IDs)
	default:
		out.advice = t.findingAssetAdvice(check.Candidates)
	}
	return out
}

func (t *ToolSet) findingAssetAdvice(candidates []*db.Asset) string {
	advice := " The finding has no asset now. To add it, call report_finding once more with the same vulnclass, name and summary and the right asset_ids: no second finding is created."
	if len(candidates) > 0 {
		return advice + " On the hosts the finding names: " + formatValidTaskAssetsHint(candidates, false) + "."
	}
	if hint := strings.TrimSpace(t.validTaskAssetsHint()); hint != "" {
		return advice + " No asset of this task has a host the finding names; register the host with insert_assets if it is missing. Now: " + hint + "."
	}
	return advice + " Look the id up with list_assets."
}
