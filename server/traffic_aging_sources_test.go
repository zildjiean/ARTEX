package server

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// agingSources says for every value with which the product marks where a scope row or an
// asset link comes from whether it places an unfinished task (db.agingPlaced). Only one that
// proves the decision of a person does. When in doubt write false: it only keeps traffic.
var agingSources = map[string]map[string]bool{
	"task_scope": {
		"manual": true,
		"agent":  false, // a model, or the reader of the goal, took it from a text
		"auto":   false, // follows from an asset, also from the one read from the task text
		"turbo":  false, // Turbo approved the wish of an agent
	},
	"task_asset_links": {
		"manual":  true,
		"api":     false, // an import or a script, no proof of a person
		"agent":   false, // says where the agent has been, not where the task ends
		"company": false, // the scope row of the company decides
		"legacy":  false,
		"system":  false,
		"task":    false,
	},
}

var (
	reLinkWrite  = regexp.MustCompile(`(?i)(?:INSERT INTO|UPDATE)\s+task_asset_links\b`)
	reLinkSelect = regexp.MustCompile(`(?is)INTO\s+task_asset_links\s*\(\s*task_id\s*,\s*asset_id\s*,\s*source\b[^)]*\)\s*SELECT\s+[^,]+,\s*[^,]+,\s*('\w+'|\$\d+)`)
	reLinkSet    = regexp.MustCompile(`(?i)SET\s+source\s*=\s*('\w+'|EXCLUDED\.source)`)
)

// productFiles hands over every SQL file and every parsed Go file that is not a test.
func productFiles(t *testing.T, sql func(at, text string), code func(*token.FileSet, *ast.File)) {
	t.Helper()
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "web" || name == "node_modules" || strings.HasPrefix(name, ".") && name != ".." {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".sql") {
			raw, err := os.ReadFile(path)
			sql(path, string(raw))
			return err
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		code(fset, file)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// agingSourcesInCode reads the values out of the source, and complains about every writer it
// does not understand.
func agingSourcesInCode(t *testing.T) (links map[string]string) {
	t.Helper()
	links = map[string]string{}
	consts := map[string]string{}
	type arg struct {
		at   string
		expr ast.Expr
	}
	var args []arg
	sql := func(at, text string) {
		for _, i := range reLinkWrite.FindAllStringIndex(text, -1) {
			stmt := text[i[0]:]
			if strings.HasPrefix(strings.ToUpper(stmt), "UPDATE") {
				t.Errorf("%s updates task_asset_links, teach this test to read it", at)
				continue
			}
			m := reLinkSelect.FindStringSubmatch(stmt)
			if m == nil {
				t.Errorf("%s writes task_asset_links, teach this test to read it", at)
				continue
			}
			if v := strings.Trim(m[1], "'"); v != m[1] {
				links[v] = at
			}
			if m := reLinkSet.FindStringSubmatch(stmt); m != nil && m[1][0] == '\'' {
				links[strings.Trim(m[1], "'")] = at
			}
		}
	}
	productFiles(t, sql, func(fset *token.FileSet, file *ast.File) {
		ast.Inspect(file, func(n ast.Node) bool {
			at := func() string { return fset.Position(n.Pos()).String() }
			switch n := n.(type) {
			case *ast.BasicLit:
				if text, err := strconv.Unquote(n.Value); err == nil && n.Kind == token.STRING {
					sql(at(), text)
				}
			case *ast.ValueSpec:
				for i, name := range n.Names {
					if i < len(n.Values) {
						if l, ok := n.Values[i].(*ast.BasicLit); ok && l.Kind == token.STRING {
							consts[name.Name], _ = strconv.Unquote(l.Value)
							if strings.HasSuffix(name.Name, "TaskAssetSource") || name.Name == "taskCompanyAssetSource" {
								links[consts[name.Name]] = at()
							}
						}
					}
				}
			case *ast.CallExpr:
				name := ""
				switch f := n.Fun.(type) {
				case *ast.SelectorExpr:
					name = f.Sel.Name
				case *ast.Ident:
					name = f.Name
				}
				if name == "SetTaskAssetSource" {
					args = append(args, arg{at(), n.Args[2]})
				}
			}
			return true
		})
	})
	for _, a := range args {
		switch e := a.expr.(type) {
		case *ast.BasicLit:
			v, _ := strconv.Unquote(e.Value)
			links[v] = a.at
			continue
		case *ast.Ident:
			if v, ok := consts[e.Name]; ok {
				links[v] = a.at
				continue
			}
		}
		t.Errorf("%s: the source is not a constant, so nobody can decide on it", a.at)
	}
	return links
}

func TestTrafficAgingEverySourceIsDecided(t *testing.T) {
	f := newAgingFixture(t)
	links := agingSourcesInCode(t)
	quoted := regexp.MustCompile(`'(\w+)'`)
	inSchema := func(table, column string) map[string]string {
		var def string
		if err := f.pg.QueryRow(`SELECT concat_ws(' ', (SELECT column_default FROM information_schema.columns WHERE table_schema='public' AND table_name=$1 AND column_name=$2),
 (SELECT string_agg(pg_get_constraintdef(oid),' ') FROM pg_constraint WHERE conrelid=$1::regclass AND contype='c' AND pg_get_constraintdef(oid) ~ ('\(+'||$2||'\M')))`, table, column).Scan(&def); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, m := range quoted.FindAllStringSubmatch(def, -1) {
			out[m[1]] = "the schema of " + table
		}
		return out
	}
	maps.Copy(links, inSchema("task_asset_links", "source"))
	found := map[string]map[string]string{"task_scope": inSchema("task_scope", "source"), "task_asset_links": links}
	for table, values := range found {
		for v, at := range values {
			if _, ok := agingSources[table][v]; !ok {
				t.Errorf("%s: nobody has decided whether %q places a task (%s)", table, v, at)
			}
		}
		for v := range agingSources[table] {
			if _, ok := values[v]; !ok {
				t.Errorf("%s: %q is no longer in use", table, v)
			}
		}
	}
	// The SQL does what the table says, and a value that nobody knows places nothing.
	f.exec(`ALTER TABLE task_scope DROP CONSTRAINT IF EXISTS task_scope_source_check`)
	want, names := map[int64]bool{}, map[int64]string{}
	for table, values := range agingSources {
		all := maps.Clone(values)
		all["brand-new"], all[""] = false, false
		for v, places := range all {
			task := f.task("next", -1)
			want[task], names[task] = places, fmt.Sprintf("%s %q", table, v)
			switch table {
			case "task_scope":
				f.exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','example.com',$2)`, task, v)
			case "task_asset_links":
				f.exec(`UPDATE task_asset_links SET source=$2 WHERE asset_id=$1`, f.subdomain(fmt.Sprintf("h%d.example.com", task), task), v)
			}
		}
	}
	approved := f.task("next", -1)
	f.exec(`INSERT INTO task_scope(task_id,kind,domain,source,approved_by_operator) VALUES($1,'root_domain','example.com','agent',true)`, approved)
	want[approved], names[approved] = false, "approved scope of an agent"
	facts, err := f.pg.TrafficAgingFacts(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(facts.Tasks) != len(want) {
		t.Fatal(len(facts.Tasks), len(want))
	}
	for _, x := range facts.Tasks {
		if x.Placed != want[x.ID] {
			t.Errorf("%s: placed %v", names[x.ID], x.Placed)
		}
	}
}

// agingScopeWriters are all functions and files that write the two tables whose rows can place
// a task, and what keeps a row of an agent apart from one of a person there.
var agingScopeWriters = map[string]string{
	"upsertTaskScopeResult":                 "never changes a row unless a person approves it, then source is manual",
	"promoteSingleHostIP":                   "manual only from AddOperatorScope, or when a person had approved the row or its twin",
	"promoteSingleHostIPContext":            "as promoteSingleHostIP",
	"upsertTurboTaskScopeTx":                "source turbo, or as it was",
	"promoteTaskScopeForTurboTx":            "source turbo, or as it was",
	"MarkTargetApproval":                    "only the reason, and such a row places nothing",
	"insertTaskCompanies":                   "source agent when an agent starts the task",
	"RetargetTask":                          "a person moves the task to another host",
	"restoreTaskScopes":                     "as archived",
	"insertScopeRuleTx":                     "approved_by_operator and company_scope_operator only from a handler, an agent never changes a row",
	"replaceScopeRulesTx":                   "changes no rule but its spelling and reason, new ones go through insertScopeRuleTx",
	"CompleteTaskArchive":                   "only deletes",
	"DeleteTaskScope":                       "only deletes",
	"0023_task_scope_operator_approval.sql": "approves rows with source manual only",
	"0025_company_scope_approved.sql":       "approves every older row: agingPlaced does not read that flag",
}

// Only a handler, where a person is logged in, may write a row that places a task.
func TestTrafficAgingOnlyHandlersWriteDecisions(t *testing.T) {
	write := regexp.MustCompile(`(?i)(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+(?:task_scope|company_scope|company_scope_operator)\b`)
	found := map[string]bool{}
	sql := func(at, text string) {
		if write.MatchString(text) {
			found[at] = true
			if agingScopeWriters[at] == "" {
				t.Errorf("%s writes task_scope or company_scope: decide whether an agent can place a task with it", at)
			}
		}
	}
	calls := 0
	productFiles(t, func(path, text string) { sql(filepath.Base(path), text) }, func(fset *token.FileSet, file *ast.File) {
		inDB := file.Name.Name == "db"
		for _, d := range file.Decls {
			name, handler := "", false
			if f, ok := d.(*ast.FuncDecl); ok {
				name = f.Name.Name
				for _, p := range f.Type.Params.List {
					if x, ok := p.Type.(*ast.SelectorExpr); ok && x.Sel.Name == "ResponseWriter" {
						handler = true
					}
				}
			}
			ast.Inspect(d, func(n ast.Node) bool {
				bad := func(why string) { t.Errorf("%s: %s", fset.Position(n.Pos()), why) }
				switch n := n.(type) {
				case *ast.BasicLit:
					if text, err := strconv.Unquote(n.Value); err == nil && n.Kind == token.STRING {
						sql(name, text)
					}
				case *ast.CompositeLit:
					x, ok := n.Type.(*ast.SelectorExpr)
					if !ok || x.Sel.Name != "TaskCreateOptions" || handler {
						return true
					}
					company, agent := false, false
					for _, e := range n.Elts {
						kv := e.(*ast.KeyValueExpr)
						switch kv.Key.(*ast.Ident).Name {
						case "CompanyIDs":
							company = true
						case "CompanyScopeByAgent":
							v, ok := kv.Value.(*ast.Ident)
							agent = ok && v.Name == "true"
						}
					}
					if company && !agent {
						bad("a task with companies that is not from a handler has to say that an agent chose them")
					}
				case *ast.CallExpr:
					x, ok := n.Fun.(*ast.SelectorExpr)
					if !ok || inDB {
						return true
					}
					switch x.Sel.Name {
					case "AddOperatorScope", "RegisterTaskAssetScopes", "AttachAssetsToTask", "RetargetTask":
						calls++
						if !handler && name != "RetargetTask" && name != "grantPinnedTarget" { // the last marks its rows
							bad(x.Sel.Name + " outside a handler")
						}
					case "AddScope", "AddScopeInputs", "AddScopeInputsChecked", "UpdateScope", "UpdateScopeInputs", "UpdateScopeInputsChecked", "ReplaceScope", "CreateCompanyWithScope":
						calls++
						if v, ok := n.Args[len(n.Args)-1].(*ast.Ident); !ok || v.Name != "false" && (v.Name != "true" || !handler) {
							bad("only a handler may approve the scope of a company")
						}
					case "AddAgentScope":
						calls++
						if v, ok := n.Args[len(n.Args)-1].(*ast.BasicLit); !ok || v.Value != `"agent"` {
							bad("the source has to be the constant agent")
						}
					}
				}
				return true
			})
		}
	})
	if calls < 10 {
		t.Errorf("only %d calls found, were the functions renamed?", calls)
	}
	for at := range agingScopeWriters {
		if !found[at] {
			t.Errorf("%s no longer writes there", at)
		}
	}
}

// Every input of agingPlaced, and every other decision near a task: what an agent, an import
// or the product writes there leaves the task without a scope, through the real way of
// writing it. Where a person can take the same decision, that places the task.
func TestTrafficAgingOnlyPeoplePlaceATask(t *testing.T) {
	f := newAgingFixture(t)
	t.Setenv("ARTEX_PG_DSN", f.dsn)
	t.Setenv("ARTEX_CONFIG", t.TempDir()+"/absent.json")
	t.Setenv("ARTEX_JWT_KEY_DIR", t.TempDir())
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m}
	as, cs := m.Assets(), m.pg.Companies()
	const portal = "portal.example.com"
	f.exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','example.com','manual')`, f.task("old", 60))
	recorded := []traffic.AgingHost{{Host: portal, Requests: 3, Newest: time.Now().AddDate(0, 0, -60).Unix()}}

	must := func(_ any, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tool := func(task int64, name, input string) {
		t.Helper()
		ts := agent.NewToolSet(nil, "planner")
		ts.SetTaskID(task)
		ts.SetAssetStore(as, cs)
		tools := ts.AllDomainTools()
		i := slices.IndexFunc(tools, func(x actool.CoreTool) bool { return x.Name() == name })
		if i < 0 {
			t.Fatal("no tool ", name)
		}
		if res, err := tools[i].Call(t.Context(), json.RawMessage(input), nil); err != nil || res.IsError || strings.Contains(res.Flatten(), `"errors":{`) || strings.Contains(res.Flatten(), `"errors":[`) {
			t.Fatal(name, res.Flatten(), err)
		}
	}
	handler := func(h http.HandlerFunc, id int64, body string) {
		t.Helper()
		f.call(func(w http.ResponseWriter, r *http.Request) { r.SetPathValue("id", fmt.Sprint(id)); h(w, r) }, "POST", body, 200)
	}
	company := func(name string) int64 {
		t.Helper()
		id, _, err := cs.UpsertCompany(name, "")
		must(nil, err)
		return id
	}
	pick := func(task, company int64) {
		t.Helper()
		must(as.AddOperatorScope(task, "company", fmt.Sprint(company), "x"))
	}
	domain := func(task int64) { t.Helper(); must(as.AddOperatorScope(task, "root_domain", "example.org", "x")) }
	attach := func(task int64) {
		t.Helper()
		must(as.AttachAssetsToTask(task, []int64{f.id(`SELECT max(asset_id) FROM task_asset_links WHERE task_id=$1`, task)}, "x"))
	}
	addScope := func(kind, value string) func(int64) {
		return func(task int64) {
			tool(task, "add_task_scope", fmt.Sprintf(`{"kind":%q,"value":%q,"reason":"x"}`, kind, value))
		}
	}
	addOperator := func(kind, value string) func(int64) {
		return func(task int64) { must(as.AddOperatorScope(task, kind, value, "x")) }
	}
	if _, _, _, errs := cs.AddScope(company("Known"), []string{"example.org"}, "x", true); len(errs) > 0 {
		t.Fatal(errs)
	}
	for _, c := range []struct {
		name  string
		first func(task int64) // what a person did before, it says nothing about hosts
		other func(task int64) // what an agent, an import or the product writes
		human func(task int64) // the decision that places the task
	}{
		{"scope, domain", nil, addScope("root_domain", "example.org"), addOperator("root_domain", "example.org")},
		{"scope, name", nil, addScope("subdomain", "www.example.org"), addOperator("subdomain", "www.example.org")},
		{"scope, address", nil, addScope("ip", "192.0.2.7"), addOperator("ip", "192.0.2.7")},
		{"scope, network", nil, addScope("cidr", "192.0.2.0/24"), addOperator("cidr", "192.0.2.0/24")},
		{"scope, company", nil, addScope("company", "Known"), addOperator("company", "Known")},
		{"scope, icp", nil, addScope("icp", "ICP-12345678"), domain},
		{"scope, keyword", nil, addScope("keyword", "shop"), domain},
		{"asset of an agent", nil, func(task int64) {
			tool(task, "insert_assets", `{"assets":[{"type":"subdomain","domain":"found.example.org"}]}`)
			must(nil, as.AddAutoScope(task, "subdomain", "found.example.org", "", ""))
		}, attach},
		{"asset of the API", nil, func(task int64) {
			f.call(s.insertAssets, "POST", fmt.Sprintf(`{"task_id":%d,"assets":[{"type":"subdomain","domain":"import.example.org"}]}`, task), 200)
		}, attach},
		{"linked app", func(task int64) {
			f.call(s.insertAssets, "POST", fmt.Sprintf(`{"task_id":%d,"assets":[{"type":"app","app_name":"Linked"}]}`, task), 200)
			attach(task)
		}, func(task int64) {
			f.exec(`UPDATE assets SET url='https://app.example.org/' WHERE app_name='Linked'`)
		}, domain},
		{"company, rule of the planner", func(task int64) { pick(task, company("Planner")) }, func(task int64) {
			tool(task, "add_company_scope", `{"company":"Planner","scope":"planner.example.net\n198.51.100.0/24","reason":"x"}`)
		}, func(int64) { handler(s.addCompanyScope, company("Planner"), `{"scope":["planner.example.net"]}`) }},
		{"company, rule of an agent in the edit dialog", func(task int64) { pick(task, company("Edited")) }, func(task int64) {
			tool(task, "add_company_scope", `{"company":"Edited","scope":"agent.example.net\n203.0.113.0/24","reason":"x"}`)
			seen := f.id(`SELECT min(id) FROM company_scope WHERE company_id=$1`, company("Edited"))
			save := `{"scope":[{"kind":"domain","value":"agent.example.net"},{"kind":"cidr","value":"203.0.113.0/24"},{"kind":"keyword","value":"shop"}],"seen":[%d%s],"reset":true}`
			// Opened before the second rule was there.
			f.call(func(w http.ResponseWriter, r *http.Request) {
				r.SetPathValue("id", fmt.Sprint(company("Edited")))
				s.addCompanyScope(w, r)
			}, "POST", fmt.Sprintf(save, seen, ""), 409)
			handler(s.addCompanyScope, company("Edited"), fmt.Sprintf(save, seen, fmt.Sprintf(",%d", seen+1)))
		}, func(int64) {
			handler(s.addCompanyScope, company("Edited"), `{"scope":["agent.example.net","203.0.113.0/24","shop","person.example.net"],"reset":true}`)
		}},
		{"company, rule of a sync", func(task int64) { pick(task, company("Sync")) }, func(int64) {
			cs.AddScope(company("Sync"), []string{"example.edu"}, "scopesentry:x", false)
		}, func(int64) { handler(s.addCompanyScope, company("Sync"), `{"scope":["example.edu"]}`) }},
		{"company, asset", func(task int64) { pick(task, company("Assets")) }, func(task int64) {
			tool(task, "insert_assets", fmt.Sprintf(`{"assets":[{"type":"app","app_name":"Shop","company_id":%d}]}`, company("Assets")))
			f.exec(`INSERT INTO assets(type,domain,company_id) VALUES('subdomain','owned.example.org',$1)`, company("Assets"))
		}, domain},
		{"company, approved number", func(task int64) { pick(task, company("Number")) }, func(int64) {
			handler(s.addCompanyScope, company("Number"), `{"scope":[{"kind":"keyword","value":"shop"}]}`)
		}, domain},
		{"company, rule from before migration 25", func(task int64) { pick(task, company("Old")) }, func(int64) {
			f.exec(`INSERT INTO company_scope(company_id,kind,domain,raw,approved_by_operator,created_at) VALUES($1,'domain','example.info','example.info',true,'2020-01-01')`, company("Old"))
			handler(s.addCompanyScope, company("Old"), `{"scope":["example.info","shop"],"reset":true}`)
		}, func(int64) { handler(s.addCompanyScope, company("Old"), `{"scope":["example.info"]}`) }},
		// The edit dialog of ARTEX before this rule wrote every row anew and approved it.
		{"company, rule approved by an old dialog", func(task int64) { pick(task, company("Dialog")) }, func(int64) {
			f.exec(`INSERT INTO company_scope(company_id,kind,domain,raw,approved_by_operator) VALUES($1,'domain','example.jobs','example.jobs',true)`, company("Dialog"))
		}, func(int64) {
			handler(s.addCompanyScope, company("Dialog"), `{"scope":["example.jobs","example.coop"],"reset":true}`)
		}},
		{"icp, asset", addOperator("icp", "icp-87654321"), func(task int64) {
			tool(task, "insert_assets", `{"assets":[{"type":"root_domain","domain":"example.biz","icp":"icp-87654321"}]}`)
			if f.id(`SELECT count(*) FROM task_scope s JOIN assets a ON a.icp=s.value WHERE s.task_id=$1`, task) != 1 {
				t.Fatal("the number leads nowhere, is the case still real?")
			}
		}, domain},
		{"egress", nil, func(task int64) {
			f.exec(`INSERT INTO task_scope_egress(task_id,kind,value) VALUES($1,'domain','egress.example.org')`, task)
		}, domain},
		{"allow rule", nil, func(task int64) {
			must(as.CreateTaskInterceptRule(task, "allow", "exact_domain", "rule.example.org", "", true))
		}, domain},
		{"approved target of a request", nil, func(task int64) {
			f.exec(`INSERT INTO target_pins(task_id,host,decided_by) VALUES($1,'downloads.example.org','admin')`, task)
		}, domain},
		{"approved target that opens the network", nil, func(task int64) {
			tool(task, "add_task_scope", `{"kind":"ip","value":"192.0.2.8","reason":"x"}`)
			tx, err := f.pg.Begin()
			must(nil, err)
			defer tx.Rollback()
			must(s.grantPinnedTarget(tx, task, db.InterceptTarget{Outcome: "pinned", Host: "downloads.example.org", PinnedIPs: []string{"192.0.2.8", "192.0.2.9", "2001:db8::9"}}))
			must(nil, tx.Commit())
			if f.id(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND source='manual' AND kind='ip' AND approved_by_operator`, task) != 3 {
				t.Fatal("the approval opened nothing, is the case still real?")
			}
		}, domain},
		{"approved network in the form of IPv6", nil, func(task int64) {
			tool(task, "add_task_scope", `{"kind":"cidr","value":"192.0.2.0/24","reason":"x"}`)
			tx, err := f.pg.Begin()
			must(nil, err)
			defer tx.Rollback()
			must(s.grantPinnedTarget(tx, task, db.InterceptTarget{Outcome: "pinned", Host: "::ffff:192.0.2.0/120"}))
			must(nil, tx.Commit())
			if f.id(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND source='manual' AND kind='cidr' AND host(net)='192.0.2.0'`, task) != 1 {
				t.Fatal("the approval opened nothing, is the case still real?")
			}
		}, domain},
		{"started by an agent with a company", nil, nil, addOperator("company", "Known")},
	} {
		var task int64
		if c.other != nil {
			task = f.task("Retest the ASP.NET login of the ACME portal", -1)
		} else { // spawn_task: the company is approved for the calling task, so the new one inherits it
			parent := f.task("parent", 60)
			pick(parent, company("Known"))
			f.exec(`UPDATE tasks SET deleted_at=now()-interval '60 days' WHERE id=$1`, parent)
			child, err := m.CreateTaskWithOptions("next", "next", db.TaskCreateOptions{CompanyIDs: []int64{company("Known")}, CompanyScopeByAgent: true, CompanyScopeCallerID: parent})
			must(nil, err)
			task, _ = strconv.ParseInt(child.ID, 10, 64)
			if f.id(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND approved_by_operator`, task) != 1 {
				t.Fatal("nothing inherited, is the case still real?")
			}
		}
		f.exec(`UPDATE tasks SET status='paused', paused=true WHERE id=$1`, task)
		check := func(step string, placed bool) {
			t.Helper()
			facts, err := f.pg.TrafficAgingFacts(context.Background(), time.Now().AddDate(0, 0, -30))
			must(nil, err)
			p := planTrafficAging(facts, recorded, 7*24*time.Hour, 30*24*time.Hour, time.Now())
			if got := p.Hosts[portal].Action == agingDelete; got != placed || slices.Equal(p.Unscoped, []int64{task}) == placed {
				t.Errorf("%s, %s: %+v, without a scope %v, this is task %d", c.name, step, p.Hosts[portal], p.Unscoped, task)
			}
		}
		if c.first != nil {
			c.first(task)
			check("before", false)
		}
		if c.other != nil {
			c.other(task)
		}
		check("written by others", false)
		c.human(task)
		check("decided by a person", true)
		f.exec(`UPDATE tasks SET status='done', paused=false, completed_at=now()-interval '60 days' WHERE id=$1`, task)
	}
}

// The target that the product reads from the text stays a guess, whatever the product and
// the agents make of it later. Only a decision places the task.
func TestTrafficAgingTargetFromTextStaysAGuess(t *testing.T) {
	f := newAgingFixture(t)
	t.Setenv("ARTEX_PG_DSN", f.dsn)
	t.Setenv("ARTEX_CONFIG", t.TempDir()+"/absent.json")
	t.Setenv("ARTEX_JWT_KEY_DIR", t.TempDir())
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m}
	as := m.Assets()
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: &stubSandboxClient{}})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	networkAccess := func(task string) actool.CoreTool {
		id, _ := strconv.ParseInt(task, 10, 64)
		ts := agent.NewToolSet(nil, "worker")
		ts.SetTaskID(id)
		ts.SetAssetStore(as, m.pg.Companies())
		tools := ts.WorkerTools()
		return tools[slices.IndexFunc(tools, func(x actool.CoreTool) bool { return x.Name() == "network_access" })]
	}
	old := f.task("old", 60)
	f.exec(`INSERT INTO task_scope(task_id,kind,net,source) VALUES($1,'cidr','172.16.0.0/12','manual')`, old)
	f.exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','example.com','manual')`, old)
	recorded := []traffic.AgingHost{{Host: "172.20.1.5", Newest: time.Now().AddDate(0, 0, -60).Unix()}}
	for _, text := range []string{"Retest 172.16.0.1 to 172.31.255.254", "ASP.NET login", "test the 172.16 block", "https://www.example.org/login"} {
		task, err := m.CreateTask("paused", text, nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		if err := m.pg.SetPaused(id, true); err != nil {
			t.Fatal(err)
		}
		check := func(step string, placed bool) {
			t.Helper()
			facts, err := f.pg.TrafficAgingFacts(context.Background(), time.Now().AddDate(0, 0, -30))
			if err != nil {
				t.Fatal(err)
			}
			p := planTrafficAging(facts, recorded, 7*24*time.Hour, 30*24*time.Hour, time.Now())
			if listed := slices.Contains(p.Unscoped, id); listed == placed {
				t.Errorf("%q, %s: listed %v", text, step, p.Unscoped)
			}
			want := placed && !strings.Contains(text, "172.") // the text still adds its hosts
			if got := p.Hosts["172.20.1.5"].Action == agingDelete; got != want {
				t.Errorf("%q, %s: %+v", text, step, p.Hosts["172.20.1.5"])
			}
		}
		check("created", false)
		s.seed(task, text)
		target := f.id(`SELECT COALESCE(max(asset_id),0) FROM task_asset_links WHERE task_id=$1 AND source='task'`, id)
		if target == 0 { // no target could be read: an agent registers what it finds
			target = f.subdomain("found.example.net", id)
		}
		check("seeded", false)
		a, err := as.GetByIDs([]int64{target})
		if err != nil || len(a) != 1 {
			t.Fatal(a, err)
		}
		// What the first intent does (agent.writeIntentAutoScope).
		if err := as.AddAutoScope(id, a[0].Type, a[0].Domain, a[0].URL, a[0].IP); err != nil {
			t.Fatal(err)
		}
		if f.id(`SELECT count(*) FROM task_scope WHERE task_id=$1`, id) != 1 {
			t.Fatal("no automatic scope row, is the case still real?")
		}
		check("first intent", false)
		// An agent registers the target again, and another host it met on the way.
		if err := as.SetTaskAssetSource(id, target, "agent", "", nil); err != nil {
			t.Fatal(err)
		}
		met := f.subdomain(fmt.Sprintf("met%d.example.net", id), id)
		if err := as.SetTaskAssetSource(id, met, "agent", "", nil); err != nil {
			t.Fatal(err)
		}
		// Its request for a download host only records the wish.
		if res, err := networkAccess(task.ID).Call(agent.WithSandboxRunInfo(t.Context(), taskSandboxRunInfo(f.pg, t.TempDir(), task.ID)),
			json.RawMessage(`{"host":"downloads.example.net","reason":"fetch a tool"}`), nil); err != nil || res.IsError || !strings.Contains(res.Flatten(), "approval_pending") {
			t.Fatal(res.Flatten(), err)
		}
		if f.id(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND source='agent'`, id) != 1 {
			t.Fatal("the request left no scope row, is the case still real?")
		}
		check("work of an agent", false)
		// A person removes the wrong target. Its root domain stays linked.
		f.call(func(w http.ResponseWriter, r *http.Request) {
			r.SetPathValue("id", task.ID)
			r.SetPathValue("assetID", strconv.FormatInt(target, 10))
			s.detachTaskAsset(w, r)
		}, "DELETE", "", 200)
		if a[0].Type == "service" && f.id(`SELECT count(*) FROM task_asset_links WHERE task_id=$1 AND source='system'`, id) == 0 {
			t.Fatal("nothing stays linked, is the case still real?")
		}
		check("target removed", false)
		if _, err := as.AddOperatorScope(id, "root_domain", "example.org", "x"); err != nil {
			t.Fatal(err)
		}
		check("scope from a person", true)
		f.exec(`UPDATE tasks SET deleted_at=now()-interval '60 days', completed_at=now()-interval '60 days' WHERE id=$1`, id)
	}
}
