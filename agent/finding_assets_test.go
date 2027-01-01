package agent

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/traffic"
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
			return map[string]any{"name": "repeat", "summary": "XSS in the repeated search of https://shop.fa-own.example.com/", "asset_ids": ids}
		}
		a, _ := report(t, args())
		b, first := report(t, args(shop))
		if a.FindingID != b.FindingID || !strings.HasPrefix(first, "assets linked to finding_id "+a.FindingID) {
			t.Fatalf("first %q, then %q: %s", a.FindingID, b.FindingID, first)
		}
		if ids := stored(t, a.FindingID); !slices.Equal(ids, []int64{shop}) {
			t.Fatalf("stored %v", ids)
		}
	})
}

// linkFixture is a task with two hosts and a tool set that can bind traffic.
type linkFixture struct {
	d                   *db.DB
	task                *db.Task
	ts                  *ToolSet
	one, two, elsewhere int64 // elsewhere is an address of another task
	record              func(host, path string) string
}

func newLinkFixture(t *testing.T) *linkFixture {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	ensureTestSecrets(t, d)
	previous := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(previous) })
	newTask := func() *db.Task {
		task, err := d.CreateTask("finding link", "fixture", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.DeleteFindingsByTask(task.ID); _ = d.DeleteTask(task.ID) })
		return task
	}
	f := &linkFixture{d: d, task: newTask()}
	other := newTask()
	id := func(id int64, err error) int64 {
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{id}) })
		return id
	}
	f.one = id(d.Assets().UpsertSubdomain(db.UpsertSubdomainReq{Domain: "one.fl.example.com", TaskID: f.task.ID}))
	f.two = id(d.Assets().UpsertSubdomain(db.UpsertSubdomainReq{Domain: "two.fl.example.com", TaskID: f.task.ID}))
	f.elsewhere = id(d.Assets().UpsertIP(db.UpsertIPReq{IP: "192.0.2.78", TaskID: other.ID}))
	tr, err := openTestTraffic(t, t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	f.record = func(host, path string) string {
		t.Helper()
		id, err := tr.RecordWireExchange(traffic.WireExchange{TaskID: strconv.FormatInt(f.task.ID, 10), Method: http.MethodGet, URL: "https://" + host + path,
			RequestHead: []byte("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"), ResponseBody: []byte("<p>ok</p>")})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	rec := evidence.New(d, tr, t.TempDir())
	f.ts = NewToolSet(d.Exploration(f.task.ExplorationID), "worker")
	f.ts.SetAssetStore(d.Assets(), d.Companies())
	f.ts.SetTaskID(f.task.ID)
	f.ts.SetFindingRecorder(rec)
	f.ts.SetTrafficProofChecker(rec.TrafficExists)
	return f
}

// report sends a report and returns the finding it went into, and the answer.
func (f *linkFixture) report(t *testing.T, args map[string]any) (int64, string) {
	t.Helper()
	all := map[string]any{"vulnclass": "rate_limit", "name": "Missing rate limit", "severity": "low", "summary": "The login has no rate limit"}
	maps.Copy(all, args)
	raw, _ := json.Marshal(all)
	res := callGuardTool(t, f.ts.addFinding(), string(raw))
	_, rest, _ := strings.Cut(res.Flatten(), "\n")
	var out struct {
		FindingID string `json:"finding_id"`
	}
	if err := json.Unmarshal([]byte(rest), &out); res.IsError || err != nil || out.FindingID == "" {
		t.Fatalf("report: %v, %s", err, res.Flatten())
	}
	id, _ := strconv.ParseInt(out.FindingID, 10, 64)
	return id, res.Flatten()
}

func (f *linkFixture) finding(t *testing.T, id int64) *db.DBFinding {
	t.Helper()
	out, err := f.d.GetFinding(id)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Two hosts with the same weakness are two findings, whatever the ids were.
func TestRepeatedReportOfAnotherHostIsASecondFinding(t *testing.T) {
	const one, two = "GET https://one.fl.example.com/login, 100 times 200", "GET https://two.fl.example.com/login, 100 times 200"
	for _, c := range []struct {
		name                     string
		first, second            string // evidence
		firstTraffic, secondHost string
		onlyHost                 bool // the first report names just one host of the task
		merged                   bool
	}{
		{name: "other host in the evidence", onlyHost: true, first: one, second: two},
		{name: "host header", onlyHost: true, first: "Host: one.fl.example.com", second: "Host: two.fl.example.com"},
		{name: "internal name", first: "Host: db01", second: two},
		{name: "first without a host, other evidence", first: "100 requests, no 429", second: two},
		{name: "other host next to the right one", first: one + "\n" + two, second: two},
		{name: "traffic of the first went elsewhere", first: "100 requests", second: "100 requests", firstTraffic: "one.fl.example.com", secondHost: ""},
		{name: "traffic of the second went elsewhere", first: "100 requests", second: "100 requests", secondHost: "one.fl.example.com"},
		{name: "same host", onlyHost: true, first: two, second: two, merged: true},
		{name: "no host, same evidence", first: "100 requests, no 429", second: "100 requests, no 429"},
		{name: "no evidence at all"},
		{name: "very short evidence", first: "200", second: "200"},
	} {
		for _, wrongID := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, wrong id %v", c.name, wrongID), func(t *testing.T) {
				f := newLinkFixture(t)
				first := map[string]any{"evidence": c.first}
				if wrongID {
					if c.onlyHost {
						t.Skip("the server links the only host itself")
					}
					first["asset_ids"] = []int64{f.elsewhere}
				}
				if c.firstTraffic != "" {
					first["traffic_refs"] = []map[string]string{{"traffic_id": f.record(c.firstTraffic, "/login"), "role": "supporting"}}
				}
				second := map[string]any{"evidence": c.second, "asset_ids": []int64{f.two}}
				if c.secondHost != "" {
					second["traffic_refs"] = []map[string]string{{"traffic_id": f.record(c.secondHost, "/login"), "role": "supporting"}}
				}
				a, _ := f.report(t, first)
				b, answer := f.report(t, second)
				if (a == b) != c.merged {
					t.Fatalf("findings %d and %d: %s", a, b, answer)
				}
				if got := f.finding(t, b); !slices.Equal(got.AssetIDs, []int64{f.two}) || !strings.Contains(got.Evidence, c.second) {
					t.Errorf("second: assets %v, evidence %q", got.AssetIDs, got.Evidence)
				}
				if got := f.finding(t, a); !c.merged && (len(got.AssetIDs) != 0 || got.Evidence != c.first) {
					t.Errorf("first changed: assets %v, evidence %q", got.AssetIDs, got.Evidence)
				}
			})
		}
	}
}

// The host of a report can stand in any of its fields, and as a short name.
func TestRepeatedReportReadsEveryFieldForTheHost(t *testing.T) {
	const none, one, two = "100 requests, no 429", "https://one.fl.example.com/login", "https://two.fl.example.com/login"
	steps := func(url string) []map[string]string {
		return []map[string]string{{"action": "Send 100 requests", "url": url, "seen": "no 429"}}
	}
	type args = map[string]any
	for _, c := range []struct {
		name          string
		first, second args
		merged        bool
	}{
		{name: "host in the steps of the first, no evidence", first: args{"steps": steps(one)}, second: args{}},
		{name: "host in the steps of the first, same evidence", first: args{"evidence": none, "steps": steps(one)}, second: args{"evidence": none}},
		{name: "host in the steps of both", first: args{"evidence": none, "steps": steps(one)}, second: args{"evidence": none, "steps": steps(two)}},
		{name: "host in the counterevidence", first: args{"evidence": none, "counterevidence": "A captcha on one.fl.example.com after 200"}, second: args{"evidence": none}},
		{name: "host in the rationale", first: args{"evidence": none, "confidence_rationale": "Repeated on one.fl.example.com"}, second: args{"evidence": none}},
		{name: "host in the rationale next to the right one", first: args{"evidence": two, "confidence_rationale": "Repeated on one.fl.example.com"}, second: args{"evidence": two, "confidence_rationale": "Repeated on one.fl.example.com"}},
		{name: "host in the steps of the second", first: args{"evidence": none}, second: args{"evidence": none, "steps": steps(one)}},
		{name: "host in the steps of the second, right one in the evidence", first: args{"evidence": two}, second: args{"evidence": two, "steps": steps(one)}},
		{name: "host in steps sent as a text", first: args{"evidence": two}, second: args{"evidence": two, "steps": `[{"action":"Open","detail":{"Host":"db01"}}]`}},
		{name: "host in a step that is not kept", first: args{"evidence": two}, second: args{"evidence": two, "steps": []map[string]string{{"url": one}}}},
		{name: "short name", first: args{"evidence": "On web01, reached over two.fl.example.com: no 429"}, second: args{"evidence": two}},
		{name: "short name in both", first: args{"evidence": "On web01, reached over two.fl.example.com: no 429"}, second: args{"evidence": "On web01, reached over two.fl.example.com: no 429"}},
		{name: "short name without a number", first: args{"evidence": "On intern, two.fl.example.com answers: no 429"}, second: args{"evidence": "On intern, two.fl.example.com answers: no 429"}},
		{name: "steps of the first are missing in the second", first: args{"evidence": two, "steps": steps(two)}, second: args{"evidence": two}},
		{name: "other steps", first: args{"evidence": two, "steps": steps(two)}, second: args{"evidence": two, "steps": steps("https://two.fl.example.com/reset")}},
		{name: "other evidence of the same host", first: args{"evidence": two}, second: args{"evidence": "https://two.fl.example.com/reset"}},
		{name: "right host only in the steps", first: args{"steps": steps(two)}, second: args{"steps": steps(two)}, merged: true},
		{name: "right host everywhere", first: args{"evidence": two, "steps": steps(two)}, second: args{"evidence": two, "steps": steps(two)}, merged: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newLinkFixture(t)
			a, _ := f.report(t, c.first)
			before, err := f.d.GetFindingSteps(t.Context(), a)
			if err != nil {
				t.Fatal(err)
			}
			c.second["asset_ids"] = []int64{f.two}
			b, answer := f.report(t, c.second)
			if (a == b) != c.merged {
				t.Errorf("findings %d and %d: %s", a, b, answer)
			}
			if got := f.finding(t, a).AssetIDs; slices.Equal(got, []int64{f.two}) != c.merged {
				t.Errorf("assets of the first: %v", got)
			}
			after, err := f.d.GetFindingSteps(t.Context(), a)
			if err != nil || !slices.Equal(before.Steps, after.Steps) {
				t.Errorf("steps of the first: %+v, now %+v (%v)", before.Steps, after.Steps, err)
			}
		})
	}
}

// A request that only a step names shows where the report belongs, too.
func TestRepeatedReportReadsTheTrafficOfItsSteps(t *testing.T) {
	for host, merged := range map[string]bool{"one.fl.example.com": false, "two.fl.example.com": true} {
		f := newLinkFixture(t)
		args := map[string]any{"evidence": "GET https://two.fl.example.com/login", "steps": []map[string]string{{"action": "Send it", "traffic_id": f.record(host, "/login")}}}
		a, _ := f.report(t, args)
		args["asset_ids"] = []int64{f.two}
		if b, answer := f.report(t, args); (a == b) != merged {
			t.Errorf("%s: findings %d and %d: %s", host, a, b, answer)
		}
	}
}

// What a person closed stays closed, and a new report does not vanish in it.
func TestRepeatedReportLeavesAClosedFindingAlone(t *testing.T) {
	for _, status := range []string{db.FindingFalsePositive, db.FindingIgnored, db.FindingDuplicate, db.FindingFixed, db.FindingResolved, db.FindingRiskAccepted} {
		t.Run(status, func(t *testing.T) {
			f := newLinkFixture(t)
			const evidence = "GET https://two.fl.example.com/login"
			a, _ := f.report(t, map[string]any{"evidence": evidence})
			if _, err := f.d.Exec(`UPDATE findings SET status=$2 WHERE id=$1`, a, status); err != nil {
				t.Fatal(err)
			}
			b, answer := f.report(t, map[string]any{"evidence": evidence, "asset_ids": []int64{f.two}})
			if a == b || len(f.finding(t, a).AssetIDs) != 0 || f.finding(t, b).Status != db.FindingPending {
				t.Fatalf("findings %d and %d: %s", a, b, answer)
			}
		})
	}
}

func TestRepeatedReportAddsWhatIsNew(t *testing.T) {
	f := newLinkFixture(t)
	const first, second = "GET https://two.fl.example.com/login, 100 times 200", "GET https://two.fl.example.com/login, 100 times 200\nGET https://two.fl.example.com/reset, 50 times 200"
	a, _ := f.report(t, map[string]any{"evidence": first})
	b, answer := f.report(t, map[string]any{"evidence": second, "asset_ids": []int64{f.two}, "counterevidence": "a captcha after 200 requests",
		"confidence_rationale": "repeated twice", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		"traffic_refs": []map[string]string{{"traffic_id": f.record("two.fl.example.com", "/reset"), "role": "proof"}}})
	got := f.finding(t, a)
	if a != b || !slices.Equal(got.AssetIDs, []int64{f.two}) {
		t.Fatalf("findings %d and %d, assets %v: %s", a, b, got.AssetIDs, answer)
	}
	if got.Evidence != second || !strings.Contains(answer, `"evidence_added":true`) {
		t.Errorf("evidence %q: %s", got.Evidence, answer)
	}
	if got.Counterevidence != "a captcha after 200 requests" || got.ConfidenceRationale != "repeated twice" || got.CVSSVector == "" {
		t.Errorf("remarks %q, %q, vector %q", got.Counterevidence, got.ConfidenceRationale, got.CVSSVector)
	}
	if list, err := f.d.GetFindingTraffic(t.Context(), a); err != nil || len(list.Bindings) != 1 || !strings.Contains(answer, `"bound_to_existing_finding"`) {
		t.Errorf("traffic %+v, %v: %s", list, err, answer)
	}
	// It has its asset now; a later report never moves it to another one.
	if c, _ := f.report(t, map[string]any{"asset_ids": []int64{f.one}}); c == a || !slices.Equal(f.finding(t, a).AssetIDs, []int64{f.two}) {
		t.Errorf("finding %d moved by %d", a, c)
	}
}

// An asset outside the task counts only when it is surely the affected host, and
// never when it belongs to another company.
func TestReportFindingWithAnAssetOutsideTheTask(t *testing.T) {
	f := newLinkFixture(t)
	company, err := f.d.Companies().UpsertByName("finding link other company")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.d.Companies().DeleteCompany(company) })
	outside := func(domain string, ofCompany bool) int64 {
		t.Helper()
		task, err := f.d.CreateTask("finding link outside", "fixture", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.d.DeleteTask(task.ID) })
		if ofCompany {
			if _, err := f.d.Exec(`INSERT INTO task_scope(task_id,kind,company_id,source,approved_by_operator) VALUES($1,'company',$2,'manual',true)`, task.ID, company); err != nil {
				t.Fatal(err)
			}
		}
		id, err := f.d.Assets().UpsertSubdomain(db.UpsertSubdomainReq{Domain: domain, TaskID: task.ID})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = f.d.Assets().DeleteByIDs([]int64{id}) })
		// The company of the asset row itself may be unknown.
		if _, err := f.d.Exec(`UPDATE assets SET company_id=NULL WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	free, foreign := outside("free.fl-out.example.org", false), outside("owned.fl-out.example.org", true)
	for i, c := range []struct {
		id                int64
		summary, evidence string
		linked            bool
	}{
		{free, "XSS on https://free.fl-out.example.org/q", "", true},
		{free, "XSS in the search", "GET https://free.fl-out.example.org/q", false},
		{free, "The login redirects to https://free.fl-out.example.org/", "", false},
		{free, "XSS in the search", "Origin: https://free.fl-out.example.org", false},
		{free, "SSRF, for example on http://free.fl-out.example.org/", "", false},
		{free, "XSS on /proxy/free.fl-out.example.org/a", "", false},
		{free, "XSS on the account admin@free.fl-out.example.org", "", false},
		{free, "XSS on *.free.fl-out.example.org", "", false},
		{foreign, "XSS on https://owned.fl-out.example.org/q", "", false},
	} {
		id, answer := f.report(t, map[string]any{"vulnclass": "xss", "name": fmt.Sprintf("Outside %d", i), "summary": c.summary, "evidence": c.evidence, "asset_ids": []int64{c.id}, "force_register": true})
		if got := f.finding(t, id).AssetIDs; slices.Equal(got, []int64{c.id}) != c.linked || (!c.linked && (len(got) != 0 || !strings.Contains(answer, "has no asset now"))) {
			t.Errorf("%q %q: assets %v: %s", c.summary, c.evidence, got, answer)
		}
	}
}

// A wrong id that was dropped must not double a finding that is reported twice.
func TestSameReportWithTheSameWrongIDIsOneFinding(t *testing.T) {
	f := newLinkFixture(t)
	report := func(name, evidence string, ids ...int64) (string, string) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"vulnclass": "sqli", "name": name, "severity": "high", "summary": "SQL injection in the search", "evidence": evidence, "asset_ids": ids})
		res := callGuardTool(t, f.ts.addFinding(), string(raw))
		if res.IsError {
			t.Fatal(res.Flatten())
		}
		_, rest, _ := strings.Cut(res.Flatten(), "\n")
		var out struct {
			FindingID string `json:"finding_id"`
			Duplicate int64  `json:"duplicate_of_finding_id"`
		}
		if err := json.Unmarshal([]byte(rest), &out); err != nil {
			t.Fatal(err)
		}
		if out.Duplicate > 0 {
			return strconv.FormatInt(out.Duplicate, 10), res.Flatten()
		}
		return out.FindingID, res.Flatten()
	}
	t.Run("two hosts in the steps", func(t *testing.T) {
		report := func(host string) int64 {
			id, _ := f.report(t, map[string]any{"vulnclass": "sqli", "name": "Steps", "evidence": "GET /steps?q=1", "asset_ids": []int64{f.elsewhere}, "force_register": false,
				"steps": []map[string]string{{"action": "Open", "url": "https://" + host + "/steps?q=1"}}})
			return id
		}
		if a, b := report("new.fl.example.com"), report("old.fl.example.com"); a == b {
			t.Errorf("one finding %d", a)
		}
	})
	t.Run("more steps than are stored", func(t *testing.T) {
		steps := make([]map[string]string, db.MaxFindingSteps+1)
		for i := range steps {
			steps[i] = map[string]string{"action": "Open", "url": "https://new.fl.example.com/many?q=1"}
		}
		steps[db.MaxFindingSteps]["url"] = "https://old.fl.example.com/"
		for range 3 {
			raw, _ := json.Marshal(map[string]any{"vulnclass": "sqli", "name": "Many steps", "severity": "high", "summary": "SQL injection in the list", "evidence": "GET /many?q=1", "asset_ids": []int64{f.elsewhere}, "steps": steps})
			if res := callGuardTool(t, f.ts.addFinding(), string(raw)); res.IsError {
				t.Fatal(res.Flatten())
			}
		}
		var n int
		if err := f.d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1 AND name='Many steps'`, f.task.ID).Scan(&n); err != nil || n != 1 {
			t.Errorf("%d findings (%v), want 1", n, err)
		}
	})
	for _, c := range []struct {
		name, first, second string
		merged              bool
	}{
		{"no host", "GET /search?q=1", "GET /search?q=1", true},
		{"same unknown host", "GET https://new.fl.example.com/search?q=1", "GET https://new.fl.example.com/search?q=1", true},
		{"two hosts by URL", "GET https://new.fl.example.com/search?q=1", "GET https://old.fl.example.com/search?q=1", false},
		{"two hosts by header", "GET /search?q=1 HTTP/1.1\nHost: db01", "GET /search?q=1 HTTP/1.1\nHost: db02", false},
		{"two short names", "GET /search?q=1 on web01", "GET /search?q=1 on web02", false},
		{"two hosts behind one login", "POST https://sso.fl.example.com/in then https://new.fl.example.com/search", "POST https://sso.fl.example.com/in then https://old.fl.example.com/search", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, _ := report(c.name, c.first, f.elsewhere)
			b, answer := report(c.name, c.second, f.elsewhere)
			if (a == b) != c.merged {
				t.Errorf("findings %s and %s: %s", a, b, answer)
			}
		})
	}
}

// Two customers use the same private network. A service belongs to whoever owns
// its address, also when its own row has no company.
func TestReportFindingKeepsPrivateAddressesOfCustomersApart(t *testing.T) {
	f := newLinkFixture(t)
	company := func(name string) int64 {
		t.Helper()
		id, err := f.d.Companies().UpsertByName(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.d.Companies().DeleteCompany(id) })
		return id
	}
	a, b := company("finding link customer a"), company("finding link customer b")
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.d.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	scope := func(task, company int64) {
		t.Helper()
		exec(`INSERT INTO task_scope(task_id,kind,company_id,source,approved_by_operator) VALUES($1,'company',$2,'manual',true)`, task, company)
	}
	scope(f.task.ID, a)
	exec(`INSERT INTO task_scope(task_id,kind,net,source,approved_by_operator) VALUES($1,'cidr','10.9.1.0/24','manual',true)`, f.task.ID)
	otherTask, err := f.d.CreateTask("finding link b", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.d.DeleteTask(otherTask.ID) })
	scope(otherTask.ID, b)
	row := func(kind, ip, url string, company any, tasks ...int64) int64 {
		t.Helper()
		if tasks == nil {
			tasks = []int64{}
		}
		var id int64
		if err := f.d.QueryRow(`INSERT INTO assets(type,ip,domain,url,port,service_type,method,company_id,task_ids)
VALUES($1,$2,CASE WHEN $1='ip' THEN NULL ELSE $2 END,NULLIF($3,''),CASE WHEN $1='ip' THEN NULL ELSE 8081 END,CASE WHEN $1='service' THEN 'http' END,CASE WHEN $1='endpoint' THEN 'GET' END,$4,$5::bigint[]) RETURNING id`, kind, ip, url, company, tasks).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = f.d.Assets().DeleteByIDs([]int64{id}) })
		return id
	}
	row("ip", "10.9.1.7", "", b)
	ofB := row("service", "10.9.1.7", "http://10.9.1.7:8081/", nil)
	endpointOfB := row("endpoint", "10.9.1.7", "http://10.9.1.7:8081/customer-b", nil)
	byTaskOfB := row("service", "10.9.1.8", "http://10.9.1.8:8081/customer-b", nil, otherTask.ID)
	unclear := row("service", "10.9.1.9", "http://10.9.1.9:8081/unclear", nil)
	row("ip", "10.9.1.10", "", a)
	ofA := row("service", "10.9.1.10", "http://10.9.1.10:8081/", nil)

	for i, c := range []struct {
		host string
		id   int64
		want []int64
	}{
		{"10.9.1.7", 1 << 60, nil}, {"10.9.1.7", ofB, nil}, {"10.9.1.7", endpointOfB, nil},
		{"10.9.1.8", 1 << 60, nil}, {"10.9.1.8", byTaskOfB, nil},
		{"10.9.1.9", 1 << 60, nil}, {"10.9.1.9", unclear, nil},
		{"10.9.1.10", 1 << 60, []int64{ofA}}, {"10.9.1.10", ofA, []int64{ofA}},
	} {
		id, answer := f.report(t, map[string]any{"vulnclass": "xss", "name": fmt.Sprintf("Private %d", i), "summary": "XSS on http://" + c.host + ":8081/", "asset_ids": []int64{c.id}, "force_register": true})
		if got := f.finding(t, id).AssetIDs; !slices.Equal(got, c.want) {
			t.Errorf("%s with id %d: assets %v: %s", c.host, c.id, got, answer)
		}
		for _, secret := range []string{"customer-b", "unclear", "10.9.1.7", "10.9.1.8", "10.9.1.9"} {
			if _, check, _ := strings.Cut(answer, `"asset_check":`); strings.Contains(check, secret) {
				t.Errorf("the answer shows %q: %s", secret, answer)
			}
		}
	}
	// list_assets of customer A: nothing of B, whose rows have no company of their own.
	got, err := f.d.Assets().GetByIDsInScope(f.task.ID, []int64{ofB, endpointOfB, byTaskOfB, ofA})
	if err != nil || len(got) != 1 || got[0].ID != ofA {
		t.Errorf("list_assets of A: %+v, %v", got, err)
	}
}

// A service stays in the list of its own task when a task of another customer
// stores the same private address later.
func TestOwnServiceStaysWhenAnotherCustomerHasItsAddress(t *testing.T) {
	f := newLinkFixture(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.d.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	company := func(name string, task int64) int64 {
		t.Helper()
		id, err := f.d.Companies().UpsertByName(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.d.Companies().DeleteCompany(id) })
		exec(`INSERT INTO task_scope(task_id,kind,company_id,source,approved_by_operator) VALUES($1,'company',$2,'manual',true)`, task, id)
		return id
	}
	other, err := f.d.CreateTask("finding link b", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.d.DeleteTask(other.ID) })
	company("finding link own", f.task.ID)
	b := company("finding link other", other.ID)
	exec(`INSERT INTO task_scope(task_id,kind,net,source,approved_by_operator) VALUES($1,'cidr','10.9.2.0/24','manual',true)`, f.task.ID)
	own, err := f.d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://10.9.2.7:8081/", TaskID: f.task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.d.Assets().DeleteByIDs([]int64{own}) })
	exec(`UPDATE assets SET company_id=NULL WHERE id=$1`, own)
	listed := func() bool {
		t.Helper()
		got, err := f.d.Assets().GetByIDsInScope(f.task.ID, []int64{own})
		if err != nil {
			t.Fatal(err)
		}
		return len(got) == 1
	}
	if !listed() {
		t.Fatal("not listed at the start")
	}
	ip, err := f.d.Assets().UpsertIP(db.UpsertIPReq{IP: "10.9.2.7", TaskID: other.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.d.Assets().DeleteByIDs([]int64{ip}) })
	exec(`UPDATE assets SET company_id=$2 WHERE id=$1`, ip, b)
	if !listed() {
		t.Error("the task lost its own service")
	}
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
