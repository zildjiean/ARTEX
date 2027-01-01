package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// An id of another task exists, so the store took it: the finding then named a
// system of that other task.
func TestReportFindingTakesOnlyAssetsOfItsTask(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	assets := d.Assets()
	newTask := func(name string, sources ...int64) *db.Task {
		t.Helper()
		task, err := d.CreateTask(name, name, nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		for _, source := range sources {
			if _, err := d.Exec(`INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, task.ID, source); err != nil {
				t.Fatal(err)
			}
		}
		return task
	}
	var created []int64
	t.Cleanup(func() { _, _ = assets.DeleteByIDs(created) })
	keep := func(id int64, err error) int64 {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		created = append(created, id)
		return id
	}
	source, other := newTask("finding assets source"), newTask("finding assets other")
	task := newTask("finding assets own", source.ID)

	foreignIP := keep(assets.UpsertIP(db.UpsertIPReq{IP: "192.0.2.77", TaskID: other.ID}))
	foreignHost := keep(assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "elsewhere.fa-other.example.com", TaskID: other.ID}))
	shop := keep(assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "shop.fa-own.example.com", TaskID: task.ID}))
	login := keep(assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "login.fa-own.example.com", TaskID: task.ID}))
	admin := keep(assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://shop.fa-own.example.com:8443", TaskID: task.ID}))
	inherited := keep(assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "old.fa-source.example.com", TaskID: source.ID}))
	scoped := keep(assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "api.fa-scope.example.com", TaskID: other.ID}))
	if _, err := assets.AddOperatorScope(task.ID, "exact_host", "api.fa-scope.example.com", "test"); err != nil {
		t.Fatal(err)
	}

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetAssetStore(assets, d.Companies())
	ts.SetTaskID(task.ID)
	type answer struct {
		FindingID  string `json:"finding_id"`
		AssetCheck string `json:"asset_check"`
	}
	report := func(t *testing.T, args map[string]any) (answer, string) {
		t.Helper()
		args["vulnclass"], args["severity"] = "xss", "low"
		raw, _ := json.Marshal(args)
		res := callGuardTool(t, ts.addFinding(), string(raw))
		if res.IsError {
			t.Fatalf("the report was lost: %s", res.Flatten())
		}
		first, rest, _ := strings.Cut(res.Flatten(), "\n")
		var out answer
		if err := json.Unmarshal([]byte(rest), &out); err != nil {
			t.Fatal(err, res.Flatten())
		}
		return out, first
	}
	stored := func(t *testing.T, findingID string) []int64 {
		t.Helper()
		var raw string
		if err := d.QueryRow(`SELECT asset_ids::text FROM findings WHERE id=$1::bigint`, findingID).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var ids, anchors []int64
		if err := json.Unmarshal([]byte(raw), &ids); err != nil {
			t.Fatal(err)
		}
		rows, err := d.Query(`SELECT a.asset_id FROM exploration_anchors a JOIN findings f ON f.node_id=a.node_id WHERE f.id=$1::bigint`, findingID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			anchors = append(anchors, id)
		}
		sorted := slices.Sorted(slices.Values(ids))
		slices.Sort(anchors)
		if !slices.Equal(sorted, anchors) {
			t.Fatalf("finding has assets %v, its node %v", sorted, anchors)
		}
		return ids
	}

	for _, c := range []struct {
		name, summary, evidence string
		ids                     []any
		want                    []int64
		note                    string // part of asset_check; empty = nothing to say
	}{
		{"own asset", "XSS in the search", "", []any{shop}, []int64{shop}, ""},
		{"asset of a source task", "XSS in the search", "", []any{inherited}, []int64{inherited}, ""},
		{"asset in the approved scope", "XSS in the search", "", []any{scoped}, []int64{scoped}, ""},
		{"domain named though outside the task", "XSS on https://elsewhere.fa-other.example.com/q", "", []any{foreignHost}, []int64{foreignHost}, ""},
		{"no id given", "XSS on https://shop.fa-own.example.com/q", "", nil, nil, ""},
		{"wrong id, host in the summary", "XSS on https://shop.fa-own.example.com/q", "", []any{foreignIP}, []int64{shop}, "Linked instead"},
		{"wrong id, host without a scheme", "XSS on shop.fa-own.example.com, see search.py", "", []any{foreignIP}, []int64{shop}, "Linked instead"},
		{"wrong id, port of a service", "XSS on https://shop.fa-own.example.com:8443/q", "", []any{foreignIP}, []int64{admin}, "Linked instead"},
		{"wrong id, host only in the evidence", "XSS in the search", "GET /q HTTP/1.1\nHost: login.fa-own.example.com", []any{foreignIP}, []int64{login}, "Linked instead"},
		{"id that does not exist", "XSS on https://shop.fa-own.example.com/q", "", []any{int64(1) << 60}, []int64{shop}, "Linked instead"},
		{"one right and one wrong id", "XSS in the search", "", []any{shop, foreignIP}, []int64{shop}, fmt.Sprintf("Linked: [%d]", shop)},
		{"address of another task, although named", "XSS on http://192.0.2.77/q", "", []any{foreignIP}, nil, "has no asset now"},
		{"two hosts", "XSS on shop.fa-own.example.com after login.fa-own.example.com", "", []any{foreignIP}, nil, fmt.Sprintf("#%d subdomain login", login)},
		{"host that is no asset, another in the evidence", "XSS on https://new.fa-own.example.com/q", "Host: login.fa-own.example.com", []any{foreignIP}, nil, "has no asset now"},
		{"no host at all", "XSS in the search", "", []any{foreignIP}, nil, "has no asset now"},
		{"a name instead of an id", "XSS in the search", "", []any{"shop.fa-own.example.com"}, nil, "no usable id"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, first := report(t, map[string]any{"name": c.name, "summary": c.summary, "evidence": c.evidence, "asset_ids": c.ids, "force_register": true})
			if !strings.HasPrefix(first, "finding recorded: ") {
				t.Fatal(first)
			}
			if ids := stored(t, got.FindingID); !slices.Equal(ids, c.want) {
				t.Errorf("stored %v, want %v (%s)", ids, c.want, got.AssetCheck)
			}
			if (c.note == "") != (got.AssetCheck == "") || !strings.Contains(got.AssetCheck, c.note) {
				t.Errorf("asset_check = %q, want %q", got.AssetCheck, c.note)
			}
			if strings.Contains(got.AssetCheck, "192.0.2.77") {
				t.Errorf("asset_check names an asset of another task: %q", got.AssetCheck)
			}
		})
	}

	t.Run("the repeated report adds the link", func(t *testing.T) {
		args := func(ids ...int64) map[string]any {
			return map[string]any{"name": "repeat", "summary": "XSS in the repeated search", "asset_ids": ids}
		}
		a, _ := report(t, args(foreignIP))
		b, first := report(t, args(shop))
		if a.FindingID != b.FindingID || !strings.HasPrefix(first, "assets linked to finding_id "+a.FindingID) {
			t.Fatalf("first %q, then %q: %s", a.FindingID, b.FindingID, first)
		}
		if ids := stored(t, a.FindingID); !slices.Equal(ids, []int64{shop}) {
			t.Fatalf("stored %v", ids)
		}
		// The link is set once: a later report never moves it to another asset.
		if id, _, err := ts.ts.LinkUnlinkedFinding(context.Background(), task.ID, "xss", "repeat", "XSS in the repeated search", []int64{login}); err != nil || id != 0 {
			t.Fatalf("moved finding %d, %v", id, err)
		}
	})
}

func TestReportFindingDescriptionSaysWhatAnAssetIDIs(t *testing.T) {
	before := FindingTrafficBindingEnabled()
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(before) })
	for _, on := range []bool{true, false} {
		SetFindingTrafficBindingEnabled(func() bool { return on })
		tools, _ := findingWorkflowTools("worker", []actool.CoreTool{NewToolSet(nil, "").addFinding()})
		if !strings.Contains(tools[0].Description(), "Never a position in a list") {
			t.Errorf("binding %v: %s", on, tools[0].Description())
		}
	}
}
