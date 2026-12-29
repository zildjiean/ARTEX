package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// agingFixture has a database of its own: a finding of another test without traffic
// would rightly hold hosts here.
type agingFixture struct {
	t   *testing.T
	s   *Server
	pg  *db.DB
	tr  *traffic.Traffic
	dsn string
}

// agingTemplate is the database that newAgingFixture copies. dropAgingTemplate removes it
// at the end.
var agingTemplate struct {
	sync.Mutex
	name string
}

func dropAgingTemplate() {
	dsn, _, err := db.DSN()
	if err != nil || agingTemplate.name == "" {
		return
	}
	if conn, err := sql.Open("pgx", dsn); err == nil {
		_, _ = conn.Exec(`DROP DATABASE IF EXISTS ` + agingTemplate.name)
		conn.Close()
	}
}

// agingDatabase makes a database by copying one that has the schema, which takes a fraction
// of the time of running it.
func agingDatabase(t *testing.T, admin *db.DB, u url.URL) string {
	t.Helper()
	agingTemplate.Lock()
	defer agingTemplate.Unlock()
	name := fmt.Sprintf("artex_aging_%d", time.Now().UnixNano())
	if agingTemplate.name == "" {
		u.Path = "/" + name + "_template"
		pg, err := db.Open(u.String())
		if err != nil {
			t.Fatal(err)
		}
		pg.Close()
		agingTemplate.name = name + "_template"
	}
	if _, err := admin.Exec(`CREATE DATABASE ` + name + ` TEMPLATE ` + agingTemplate.name); err != nil {
		t.Fatal(err)
	}
	return name
}

func newAgingFixture(t *testing.T) *agingFixture {
	t.Helper()
	skipWithoutDSN(t)
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := db.Open(dsn) // makes the database of this package when it is not there
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { admin.Close() })
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := agingDatabase(t, admin, *u)
	u.Path = "/" + name
	pg, err := db.Open(u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pg.Close()
		if _, err := admin.Exec(`DROP DATABASE IF EXISTS ` + name); err != nil {
			t.Errorf("drop the test database: %v", err)
		}
	})
	tr, err := traffic.Open(filepath.Join(t.TempDir(), "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	s := &Server{aging: newTrafficAging(pg, func() *traffic.Traffic { return tr })}
	s.aging.grace, s.aging.wait = 0, 0 // see TestTrafficAgingListsFirst for the wait
	return &agingFixture{t: t, s: s, pg: pg, tr: tr, dsn: u.String()}
}

func (f *agingFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.pg.Exec(q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

func (f *agingFixture) id(q string, args ...any) (id int64) {
	f.t.Helper()
	if err := f.pg.QueryRow(q, args...).Scan(&id); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
	return id
}

// task ended the given days ago; a negative number leaves it running.
func (f *agingFixture) task(name string, days int) int64 {
	exp := f.id(`INSERT INTO explorations(goal) VALUES('') RETURNING id`)
	id := f.id(`INSERT INTO tasks(name,description,goal,exploration_id,status) VALUES($1,$1,$1,$2,'running') RETURNING id`, name, exp)
	if days >= 0 {
		f.exec(`UPDATE tasks SET status='done', completed_at=now()-make_interval(days=>$2) WHERE id=$1`, id, days)
	}
	return id
}

func (f *agingFixture) subdomain(host string, tasks ...int64) int64 {
	list := strings.Trim(strings.ReplaceAll(fmt.Sprint(tasks), " ", ","), "[]")
	return f.id(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain',$1,$2::bigint[]) RETURNING id`, host, "{"+list+"}")
}

func (f *agingFixture) finding(task int64, assets string) int64 {
	return f.id(`INSERT INTO findings(task_id,name,asset_ids) VALUES(NULLIF($1,0),'finding',$2::jsonb) RETURNING id`, task, assets)
}

func (f *agingFixture) capture(host string, n, days int) {
	f.t.Helper()
	for i := range n {
		if err := f.tr.RecordExternal(traffic.ExternalExchange{Method: "GET", URL: fmt.Sprintf("https://%s/%d", host, i),
			ResponseHeaders: map[string]string{"content-type": "text/html"}, ResponseBody: strings.Repeat("<p>page of "+host+"</p>", 50)}); err != nil {
			f.t.Fatal(err)
		}
	}
	if _, err := f.tr.DB().Exec(`UPDATE exchanges SET ts=? WHERE host=?`, time.Now().AddDate(0, 0, -days).Unix(), host); err != nil {
		f.t.Fatal(err)
	}
}

func (f *agingFixture) exchanges(host string) (ids []string) {
	f.t.Helper()
	rows, _, err := f.tr.Page(traffic.PageQuery{Hosts: []string{host}, RespMin: -1, RespMax: -1}, 0, 500)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	return ids
}

// bind binds an exchange, or a request on the given host that is recorded nowhere.
func (f *agingFixture) bind(finding int64, exchange string, host ...string) {
	url := "https://" + strings.Join(host, "") + "/"
	if len(host) == 0 {
		if err := f.tr.DB().QueryRow(`SELECT url FROM exchanges WHERE id=?`, exchange).Scan(&url); err != nil {
			f.t.Fatal(err)
		}
	}
	f.exec(`INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
VALUES($1,$1,0,$2,'GET',200,'','','','',0,0)`, exchange, url)
	f.exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,position) SELECT $1,$2,count(*) FROM finding_traffic_bindings`, finding, exchange)
}

func (f *agingFixture) call(h http.HandlerFunc, method, body string, want int) map[string]any {
	f.t.Helper()
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(method, "/", strings.NewReader(body)))
	if w.Code != want {
		f.t.Fatalf("%s %s: %d %s, want %d", method, body, w.Code, w.Body, want)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

func (f *agingFixture) idle() {
	f.t.Helper()
	for range 600 {
		f.s.aging.mu.Lock()
		busy := f.s.aging.busy
		f.s.aging.mu.Unlock()
		if busy == "" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	f.t.Fatal("still busy")
}

func (f *agingFixture) preview() agingReport {
	f.t.Helper()
	f.call(f.s.previewTrafficAging, "POST", `{}`, 202)
	f.idle()
	var r agingReport
	if ok, err := f.s.aging.load(settingAgingReport, &r); err != nil || !ok {
		f.t.Fatal(ok, err, f.s.aging.failed)
	}
	return r
}

// put saves the settings as a page that has just been opened does.
func (f *agingFixture) put(fields string, want int) map[string]any {
	f.t.Helper()
	cfg, err := f.s.aging.config()
	if err != nil {
		f.t.Fatal(err)
	}
	return f.call(f.s.putTrafficAging, "PUT", fmt.Sprintf(`{"version":%d,%s}`, cfg.Version, fields), want)
}

// on switches aging on as a person does.
func (f *agingFixture) on() {
	f.t.Helper()
	f.put(fmt.Sprintf(`"enabled":true,"report_id":%q`, f.preview().ID), 200)
}

func (f *agingFixture) run() agingLastRun {
	f.t.Helper()
	f.s.aging.run(context.Background(), true)
	var l agingLastRun
	if ok, err := f.s.aging.load(settingAgingRun, &l); err != nil || !ok {
		f.t.Fatal(ok, err)
	}
	return l
}

func TestTrafficAgingWholeWay(t *testing.T) {
	f := newAgingFixture(t)
	old, recent, running := f.task("old", 60), f.task("recent", 10), f.task("running", -1)
	f.subdomain("old.example.com", old)
	f.subdomain("recent.example.com", recent)
	f.subdomain("shared.example.com", old, running)
	f.exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'subdomain','shared.example.com','manual')`, running)
	held := f.subdomain("held.example.com", old)
	f.capture("old.example.com", 5, 60)
	f.capture("recent.example.com", 5, 10)
	f.capture("shared.example.com", 5, 60)
	f.capture("held.example.com", 5, 60)
	f.capture("stranger.example.org", 5, 60)
	open := f.finding(old, fmt.Sprintf(`[%d]`, held))
	bound := f.finding(old, `[]`)
	evidence := f.exchanges("old.example.com")[2]
	f.bind(bound, evidence)

	// Off by default, and nothing runs while it is off.
	if got := f.call(f.s.getTrafficAging, "GET", "", 200)["config"].(map[string]any); got["enabled"] != false || got["pack_days"] != 7.0 || got["delete_days"] != 30.0 {
		t.Fatal(got)
	}
	if f.s.aging.due() {
		t.Fatal("due while off")
	}
	f.call(f.s.runTrafficAging, "POST", "", 409)
	f.put(`"enabled":true`, 409)
	f.put(`"enabled":true,"report_id":"x"`, 409)

	rep := f.preview()
	want := map[string]string{"old.example.com": "delete/", "recent.example.com": "compress/not_due", "shared.example.com": "keep/task_active",
		"held.example.com": "compress/finding", "stranger.example.org": "keep/no_task"}
	for _, r := range rep.Rows {
		if want[r.Host] != r.Action+"/"+r.Reason {
			t.Errorf("%s: %s/%s, want %s", r.Host, r.Action, r.Reason, want[r.Host])
		}
		if r.Requests != 5 || r.BytesNow <= 0 || r.BytesAfter > r.BytesNow {
			t.Errorf("%+v", r)
		}
	}
	if len(rep.Rows) != len(want) || rep.FileAfter > rep.File.Bytes {
		t.Fatalf("%+v", rep)
	}
	var packed int
	count := func() int {
		if err := f.tr.DB().QueryRow(`SELECT count(*) FROM exchange_bodies WHERE packed IS NOT NULL`).Scan(&packed); err != nil {
			t.Fatal(err)
		}
		return packed
	}
	if count() != 0 || len(f.exchanges("old.example.com")) != 5 {
		t.Fatal("the dry run changed something")
	}
	// A report for other days does not count.
	f.put(fmt.Sprintf(`"enabled":true,"report_id":%q,"pack_days":1`, rep.ID), 409)
	f.put(fmt.Sprintf(`"enabled":true,"report_id":%q`, rep.ID), 200)

	last := f.run()
	if !last.Complete || last.Packed != 15 || last.Deleted != 4 || last.KeptBound != 1 {
		t.Fatalf("%+v", last)
	}
	if got := f.exchanges("old.example.com"); !slices.Equal(got, []string{evidence}) {
		t.Fatalf("left on the old host: %v", got)
	}
	for _, h := range []string{"recent.example.com", "shared.example.com", "held.example.com", "stranger.example.org"} {
		if n := len(f.exchanges(h)); n != 5 {
			t.Errorf("%s: %d of 5 left", h, n)
		}
	}
	if count() != 11 {
		t.Fatalf("%d compressed", packed)
	}

	// The confirmation counts for this finding only.
	f.call(f.s.releaseTrafficAging, "POST", fmt.Sprintf(`{"host":"held.example.com","finding_ids":[%d]}`, open), 200)
	second := f.finding(old, fmt.Sprintf(`[%d]`, held))
	if last := f.run(); last.Deleted != 0 {
		t.Fatalf("deleted under a new finding: %+v", last)
	}
	f.bind(second, "elsewhere", "other.example.com")
	if last := f.run(); last.Deleted != 0 {
		t.Fatalf("deleted under a finding with a request of another host only: %+v", last)
	}
	f.bind(second, "here", "held.example.com")
	if last := f.run(); last.Deleted != 5 {
		t.Fatalf("%+v", last)
	}
	// Switched off, it does nothing again.
	f.call(f.s.putTrafficAging, "PUT", `{"enabled":false}`, 200)
	f.exec(`UPDATE tasks SET completed_at=now()-interval '90 days' WHERE id=$1`, recent)
	if last := f.run(); last.Stopped != agingStopOff || last.Packed+last.Deleted != 0 {
		t.Fatalf("%+v", last)
	}
}

// What changes between the plan and the deletion is respected.
func TestTrafficAgingChangesDuringRun(t *testing.T) {
	for name, change := range map[string]func(f *agingFixture, task, asset int64){
		"finding registered": func(f *agingFixture, task, asset int64) { f.finding(task, fmt.Sprintf(`[%d]`, asset)) },
		"task resumed": func(f *agingFixture, task, _ int64) {
			f.exec(`UPDATE tasks SET status='running', completed_at=NULL WHERE id=$1`, task)
		},
		"task paused": func(f *agingFixture, task, _ int64) { f.exec(`UPDATE tasks SET paused=true WHERE id=$1`, task) },
		"new task": func(f *agingFixture, _, asset int64) {
			f.exec(`UPDATE assets SET task_ids=array_append(task_ids,$2) WHERE id=$1`, asset, f.task("next", -1))
		},
		"new task that names it": func(f *agingFixture, _, _ int64) {
			f.exec(`UPDATE tasks SET description='ทดสอบเฉพาะold.example.comอีกครั้ง' WHERE id=$1`, f.task("next", -1))
		},
		"new task that names nothing": func(f *agingFixture, _, _ int64) { f.task("next", -1) },
		"chat message": func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO conversation_activities(conversation_id,worker,kind,detail) VALUES($1,'user','user','look at old.example.com')`,
				f.id(`INSERT INTO conversations(agent_key) VALUES('x') RETURNING id`))
		},
		"approval in a chat": func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO target_pins(conversation_id,host) VALUES(1,'old.example.com')`)
		},
		"new traffic": func(f *agingFixture, _, _ int64) { f.capture("OLD.example.com", 1, 0); f.touch("old.example.com") },
		"archive job": func(f *agingFixture, task, _ int64) {
			f.exec(`INSERT INTO task_archives(task_id,state) VALUES($1,'restoring')`, task)
		},
		"days restart": func(f *agingFixture, task, _ int64) { _ = f.pg.RestartTrafficAging(task) },
		"switched off": func(f *agingFixture, _, _ int64) {
			f.exec(`UPDATE settings SET value=replace(value,'"enabled":true','"enabled":false') WHERE key=$1`, settingAging)
		},
		"all are bound": func(f *agingFixture, task, _ int64) {
			x := f.finding(task, `[]`)
			for _, id := range f.exchanges("old.example.com") {
				f.bind(x, id)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newAgingFixture(t)
			task := f.task("old", 60)
			asset := f.subdomain("old.example.com", task)
			f.capture("old.example.com", 6, 60)
			f.on()
			f.s.aging.phaseHook = func(p string) {
				if p == "delete" {
					change(f, task, asset)
				}
			}
			last := f.run()
			if last.Deleted != 0 || len(f.exchanges("old.example.com")) < 6 || last.Error {
				t.Fatalf("%+v, %d left", last, len(f.exchanges("old.example.com")))
			}
		})
	}
}

func (f *agingFixture) touch(host string) {
	if _, err := f.tr.DB().Exec(`UPDATE exchanges SET ts=? WHERE id=(SELECT max(id) FROM exchanges WHERE host=?)`, time.Now().Unix(), host); err != nil {
		f.t.Fatal(err)
	}
}

// Each way a host can belong to a task, and the states of a task.
func TestTrafficAgingFacts(t *testing.T) {
	f := newAgingFixture(t)
	task := f.task("t", 60)
	var exp int64
	if err := f.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, task).Scan(&exp); err != nil {
		t.Fatal(err)
	}
	company := f.id(`INSERT INTO companies(name,nkey) VALUES('Example','example') RETURNING id`)
	f.exec(`INSERT INTO company_scope(company_id,kind,domain,raw) VALUES($1,'domain','company.example.com','x')`, company)
	f.exec(`INSERT INTO company_scope(company_id,kind,net,raw) VALUES($1,'cidr','198.51.100.0/24','x')`, company)
	f.exec(`INSERT INTO task_scope(task_id,kind,company_id) VALUES($1,'company',$2)`, task, company)
	f.exec(`INSERT INTO task_scope(task_id,kind,domain) VALUES($1,'root_domain','scope.example.com')`, task)
	f.exec(`INSERT INTO task_scope(task_id,kind,net) VALUES($1,'cidr','192.0.2.0/28')`, task)
	f.exec(`INSERT INTO task_scope_egress(task_id,kind,value) VALUES($1,'domain','egress.example.com')`, task)
	f.exec(`INSERT INTO task_intercept_rules(task_id,action,kind,pattern) VALUES($1,'allow','exact_url','https://user@rule.example.com:8443/a')`, task)
	f.exec(`INSERT INTO task_intercept_rules(task_id,action,kind,pattern) VALUES($1,'block','exact_domain','blocked.example.com')`, task)
	f.subdomain("direct.example.com", task)
	link := f.subdomain("link.example.com")
	f.exec(`INSERT INTO task_asset_links(task_id,asset_id) VALUES($1,$2)`, task, link)
	node := f.id(`INSERT INTO exploration_nodes(exploration_id,kind,state) VALUES($1,'intent','open') RETURNING id`, exp)
	anchor := f.id(`INSERT INTO assets(type,url,record_value) VALUES('endpoint','http://anchor.example.com:8080/x','{192.0.2.77}') RETURNING id`)
	f.exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2)`, node, anchor)
	root := f.id(`INSERT INTO assets(type,domain,root_domain) VALUES('root_domain','root.example.com','root.example.com') RETURNING id`)
	unbound := f.finding(task, fmt.Sprintf(`[%d,"x"]`, root))

	facts, err := f.pg.TrafficAgingFacts(context.Background(), time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	plan := func(host string) agingHostPlan {
		return planTrafficAging(facts, []traffic.AgingHost{{Host: host}}, 0, 0, time.Now()).Hosts[host]
	}
	for _, h := range []string{"a.company.example.com", "198.51.100.9", "x.scope.example.com", "192.0.2.3", "egress.example.com", "rule.example.com",
		"direct.example.com", "link.example.com", "anchor.example.com", "192.0.2.77", "sub.root.example.com"} {
		if p := plan(h); !slices.Equal(p.Tasks, []int64{task}) {
			t.Errorf("%s belongs to %v", h, p.Tasks)
		}
	}
	for _, h := range []string{"blocked.example.com", "example.com", "192.0.2.200"} {
		if p := plan(h); len(p.Tasks) != 0 {
			t.Errorf("%s belongs to %v", h, p.Tasks)
		}
	}
	if p := plan("sub.root.example.com"); !slices.Equal(p.Findings, []int64{unbound}) {
		t.Errorf("finding does not hold: %+v", p)
	}

	for state, want := range map[string]bool{
		`status='created', completed_at=NULL`: false, `status='running', completed_at=NULL`: false, `status='paused', completed_at=NULL`: false,
		`status='done', paused=true`: false, `status='done', queued=true`: false,
		`status='done'`: true, `status='failed'`: true, `status='timeout'`: true, `status='paused', deleted_at=now()`: true,
	} {
		f.exec(`UPDATE tasks SET paused=false, queued=false, deleted_at=NULL, completed_at=now()-interval '60 days' WHERE id=$1`, task)
		f.exec(`UPDATE tasks SET `+state+` WHERE id=$1`, task)
		facts, err := f.pg.TrafficAgingFacts(context.Background(), time.Now().AddDate(0, 0, -30))
		if err != nil || facts.Tasks[0].Done != want {
			t.Errorf("%s: done=%v %v, want %v", state, facts.Tasks[0].Done, err, want)
		}
	}
	f.exec(`UPDATE tasks SET status='done', deleted_at=NULL WHERE id=$1`, task)
	if err := f.pg.RestartTrafficAging(task); err != nil {
		t.Fatal(err)
	}
	facts, err = f.pg.TrafficAgingFacts(context.Background(), time.Now().AddDate(0, 0, -30))
	if err != nil || time.Since(facts.Tasks[0].Since) > time.Hour {
		t.Fatalf("a restore does not restart the days: %v %v", facts.Tasks[0].Since, err)
	}
}
