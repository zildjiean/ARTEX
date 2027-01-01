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
	ids     []int64
	dropped []int64 // refused ids, when none is left
	note    string  // what was changed; empty when everything was accepted
	advice  string  // how to add the missing link, for a finding that was stored
}

// checkFindingAssets keeps the assets of this task and replaces a wrong id by the
// asset of the finding's host when that is certain. It never refuses the report:
// a finding without an asset can be linked later, a lost one is gone.
func (t *ToolSet) checkFindingAssets(ctx context.Context, raw []json.RawMessage, vulnClass, name, summary, evidence string) findingAssets {
	ids := pidList(raw)
	if t.taskID <= 0 || len(raw) == 0 {
		return findingAssets{ids: ids}
	}
	if len(ids) == 0 {
		return findingAssets{note: "asset_ids has no usable id, so no asset was linked.", advice: t.findingAssetAdvice(nil, name, summary, evidence)}
	}
	check, err := t.ts.CheckFindingAssets(ctx, t.taskID, ids, vulnClass, name, summary, evidence)
	if err != nil {
		slog.Warn("[finding] asset check failed", "task_id", t.taskID, "err", err)
		return findingAssets{dropped: ids, note: "asset_ids could not be checked, so no asset was linked.", advice: t.findingAssetAdvice(nil, name, summary, evidence)}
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
		out.dropped = check.Rejected
		out.advice = t.findingAssetAdvice(check.Candidates, name, summary, evidence)
	}
	return out
}

func (t *ToolSet) findingAssetAdvice(candidates []*db.Asset, name, summary, evidence string) string {
	advice := " The finding has no asset now. A further report with the right asset_ids is registered as a second finding, because this one does not name exactly one host; send one only when the asset matters more than a double finding."
	if len(db.NamedHosts(name+"\n"+summary+"\n"+evidence)) == 1 {
		advice = " The finding has no asset now. To add it, call report_finding once more with every field unchanged, steps included, and the right asset_ids. It goes into this finding only when the whole report names the host of that asset and nothing that may be another host; otherwise it is registered as a second finding."
	}
	if len(candidates) > 0 {
		return advice + " On the hosts the finding names: " + formatValidTaskAssetsHint(candidates, false) + "."
	}
	if hint := t.findingAssetsHint(); hint != "" {
		return advice + " No asset of this task has a host the finding names; register the host with insert_assets if it is missing. Now: " + hint + "."
	}
	return advice + " Look the id up with list_assets."
}

func (t *ToolSet) findingAssetsHint() string {
	return strings.TrimSpace(t.taskAssetsHint(func(list []*db.Asset) ([]*db.Asset, error) {
		return t.ts.KeepFindingAssets(context.Background(), t.taskID, list)
	}))
}

// linkEarlierReport puts a report with accepted ids into the finding an earlier
// call stored without an asset, and returns nil when there is no such finding or
// any doubt that it is the same one. The report is then handled like any other.
func (t *ToolSet) linkEarlierReport(ctx context.Context, in db.RecordFindingInput, assets findingAssets, refs []db.TrafficRef) *db.LinkedFinding {
	if t.taskID <= 0 || len(assets.ids) == 0 || assets.note != "" {
		return nil
	}
	var ids, urls []string
	for _, ref := range refs {
		ids = append(ids, ref.TrafficID)
	}
	steps, _ := db.ParseFindingSteps(in.Steps)
	for _, step := range steps {
		if step.TrafficID != "" {
			ids = append(ids, step.TrafficID)
		}
	}
	if len(ids) > 0 {
		reader, ok := t.findingRecorder.(FindingExchangeReader)
		if !ok {
			return nil
		}
		for _, id := range ids {
			x, err := reader.FindingExchange(ctx, t.taskID, id)
			if err != nil {
				return nil
			}
			urls = append(urls, x.URL)
		}
	}
	linked, err := t.ts.LinkUnlinkedFinding(ctx, in, urls)
	if err != nil {
		slog.Warn("[finding] earlier report not linked, registering a new one", "task_id", t.taskID, "err", err)
		return nil
	}
	return linked
}
