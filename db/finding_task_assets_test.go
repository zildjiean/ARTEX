package db

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"
)

// assetHostCompaniesPlain and findingTaskAssetsPlain say what assetHostCompanies
// and findingTaskAssetsCTE mean without regard to speed: one condition for all
// types, and the whole scope of the task.
const assetHostCompaniesPlain = `(
  SELECT h.company_id FROM assets h
  WHERE a.type IN ('service','endpoint') AND h.company_id IS NOT NULL AND (
       (h.type='ip' AND h.ip = COALESCE(NULLIF(a.domain,''), a.ip))
    OR (h.type='subdomain' AND h.domain = a.domain)
    OR (h.type='root_domain' AND h.domain IN (a.domain, a.root_domain))))`

func plainAssetSQL(t *testing.T, query string) string {
	t.Helper()
	out := strings.ReplaceAll(query, assetHostCompanies, assetHostCompaniesPlain)
	if out == query {
		t.Fatal("the query does not use assetHostCompanies")
	}
	return strings.NewReplacer(" WHERE target.id = ANY($2::bigint[])", "", "a.id = ANY($2::bigint[]) AND ", "").Replace(out)
}

func assetIDsOf(t *testing.T, d *DB, query string, args ...any) []int64 {
	t.Helper()
	out, err := queryListContext(t.Context(), d, func(rows *sql.Rows) (id int64, err error) { return id, rows.Scan(&id) }, query, args...)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

type assetScopeFixture struct {
	d                        *DB
	own, source, other, free *Task // free has the networks of own, but no company
	ownCompany, otherCompany int64
	insert                   func(query string, args ...any)
}

func newAssetScopeFixture(t *testing.T) *assetScopeFixture {
	t.Helper()
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	f := &assetScopeFixture{d: d}
	f.insert = func(query string, args ...any) {
		t.Helper()
		if _, err := d.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, task := range []**Task{&f.own, &f.source, &f.other, &f.free} {
		created, err := d.CreateTask("finding task assets", "fixture", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(created.ID) })
		*task = created
	}
	for name, id := range map[string]*int64{"finding task assets own": &f.ownCompany, "finding task assets other": &f.otherCompany} {
		company, err := d.Companies().UpsertByName(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.Companies().DeleteCompany(company) })
		*id = company
	}
	// Runs before the tasks and companies go.
	t.Cleanup(func() { f.insert(`DELETE FROM assets WHERE category='fta-test'`) })
	f.insert(`INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, f.own.ID, f.source.ID)
	f.insert(`INSERT INTO task_scope(task_id,kind,company_id,source,approved_by_operator) VALUES($1,'company',$2,'manual',true),($3,'company',$4,'manual',true)`,
		f.own.ID, f.ownCompany, f.other.ID, f.otherCompany)
	for _, task := range []int64{f.own.ID, f.free.ID} {
		f.insert(`INSERT INTO task_scope(task_id,kind,net,source,approved_by_operator) VALUES($1,'cidr','10.77.0.0/16','manual',true),($1,'cidr','198.19.0.0/16','manual',true)`, task)
		f.insert(`INSERT INTO task_scope(task_id,kind,domain,source,approved_by_operator) VALUES($1,'root_domain','fta.example.com','manual',true)`, task)
	}
	return f
}

// The quick queries give the same answers as the plain ones, for every mix of
// kind of host, owner of the host, owner of the row, and tasks.
func TestFindingTaskAssetsAnswerLikeThePlainQuery(t *testing.T) {
	f := newAssetScopeFixture(t)
	// n counts through the mixes: 4 kinds of host, and 3 owners or 5 task lists each.
	const mixes = 4 * 3 * 3 * 3 * 5
	f.insert(`WITH mix AS (
  SELECT n, n%4 AS kind, (n/4)%3 AS host_owner, (n/12)%3 AS row_owner, (n/36)%3 AS root_owner, (n/108)%5 AS tasks FROM generate_series(0,$1::int-1) n
), named AS (
  SELECT *, CASE kind WHEN 0 THEN '10.77.'||n/250||'.'||n%250 WHEN 1 THEN '198.19.'||n/250||'.'||n%250 END AS ip,
         CASE kind WHEN 2 THEN 'h'||n||'.fta.example.com' WHEN 3 THEN 'h.r'||n||'.fta-out.example.com' END AS domain,
         CASE kind WHEN 2 THEN 'fta.example.com' WHEN 3 THEN 'r'||n||'.fta-out.example.com' END AS root,
         (ARRAY[NULL,$2,$3]::bigint[])[host_owner+1] AS host_company, (ARRAY[NULL,$2,$3]::bigint[])[row_owner+1] AS row_company, (ARRAY[NULL,$2,$3]::bigint[])[root_owner+1] AS root_company,
         CASE tasks WHEN 0 THEN '{}'::bigint[] WHEN 1 THEN ARRAY[$4::bigint] WHEN 2 THEN ARRAY[$5::bigint] WHEN 3 THEN ARRAY[$6::bigint] ELSE ARRAY[$4::bigint,$6::bigint] END AS task_ids
  FROM mix
)
INSERT INTO assets(type,ip,domain,root_domain,url,port,service_type,method,company_id,task_ids,category)
SELECT CASE WHEN ip IS NULL THEN 'subdomain' ELSE 'ip' END, ip, domain, root, NULL, NULL::int, NULL, NULL, host_company, '{}'::bigint[], 'fta-test' FROM named
UNION ALL SELECT 'root_domain', NULL, root, root, NULL, NULL::int, NULL, NULL, root_company, '{}', 'fta-test' FROM named WHERE kind=3
UNION ALL SELECT 'service', ip, CASE WHEN n%8<4 THEN COALESCE(domain,ip) ELSE domain END, root, 'http://'||COALESCE(domain,ip)||':8081', 8081, 'http', NULL, row_company, task_ids, 'fta-test' FROM named
UNION ALL SELECT 'endpoint', ip, COALESCE(domain,ip), root, 'http://'||COALESCE(domain,ip)||':8081/a', 8081, NULL, 'GET', row_company, task_ids, 'fta-test' FROM named`,
		mixes, f.ownCompany, f.otherCompany, f.own.ID, f.source.ID, f.other.ID)
	all := assetIDsOf(t, f.d, `SELECT id FROM assets WHERE category='fta-test'`)
	if len(all) < 3*mixes {
		t.Fatalf("only %d assets", len(all))
	}
	for name, task := range map[string]*Task{"company": f.own, "no company": f.free, "other company": f.other} {
		t.Run(name, func(t *testing.T) {
			store := f.d.Exploration(task.ExplorationID)
			want := assetIDsOf(t, f.d, `WITH `+plainAssetSQL(t, findingTaskAssetsCTE)+` SELECT id FROM finding_assets`, task.ID)
			if len(want) == 0 || len(want) >= len(all) {
				t.Fatalf("%d of %d assets, so this compares nothing", len(want), len(all))
			}
			got := assetIDsOf(t, f.d, `WITH `+findingTaskAssetsCTE+` SELECT id FROM finding_assets`, task.ID, all)
			if !slices.Equal(got, want) {
				t.Errorf("all at once: %d assets, want %d", len(got), len(want))
			}
			wanted := map[int64]bool{}
			for _, id := range want {
				wanted[id] = true
			}
			for i, id := range all {
				if i%31 != 0 { // each one alone, a part of them
					continue
				}
				check, err := store.CheckFindingAssets(t.Context(), task.ID, []int64{id}, "xss", "XSS", "XSS in the search", "")
				if err != nil || slices.Equal(check.IDs, []int64{id}) != wanted[id] {
					t.Fatalf("asset %d: %+v (%v), want %v", id, check, err, wanted[id])
				}
			}
			listed := assetIDsOf(t, f.d, `WITH `+scopeTargetCTE+` SELECT id FROM target`, task.ID)
			if want := assetIDsOf(t, f.d, `WITH `+plainAssetSQL(t, scopeTargetCTE)+` SELECT id FROM target`, task.ID); !slices.Equal(listed, want) {
				t.Errorf("list_assets: %d assets, want %d", len(listed), len(want))
			}
		})
	}
}

// Checking an id must not become slower with the square of the assets: with 3000
// services and 3000 addresses it took 11 seconds. The limit is wide, so a busy
// machine does not fail it.
func TestFindingAssetCheckIsQuickInALargeTask(t *testing.T) {
	f := newAssetScopeFixture(t)
	f.insert(`INSERT INTO assets(type,ip,domain,url,port,service_type,task_ids,company_id,category)
SELECT 'ip', '10.77.'||n/250||'.'||n%250, NULL, NULL, NULL::int, NULL, ARRAY[$1::bigint], $2::bigint, 'fta-test' FROM generate_series(1,3000) n
UNION ALL SELECT 'service', '10.77.'||n/250||'.'||n%250, '10.77.'||n/250||'.'||n%250, 'http://10.77.'||n/250||'.'||n%250||':8081', 8081, 'http', ARRAY[$1::bigint], NULL, 'fta-test' FROM generate_series(1,3000) n`, f.own.ID, f.ownCompany)
	id := assetIDsOf(t, f.d, `SELECT id FROM assets WHERE url='http://10.77.1.5:8081'`)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	store := f.d.Exploration(f.own.ExplorationID)
	for name, ids := range map[string][]int64{"right id": id, "wrong id": {1 << 60}} {
		start := time.Now()
		check, err := store.CheckFindingAssets(ctx, f.own.ID, ids, "xss", "XSS", "XSS on http://10.77.1.5:8081/", "")
		if err != nil || !slices.Equal(check.IDs, id) {
			t.Fatalf("%s: %+v, %v after %s", name, check, err, time.Since(start))
		}
		t.Logf("%s: %s", name, time.Since(start))
	}
}
