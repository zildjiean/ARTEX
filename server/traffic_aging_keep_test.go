package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// When in doubt, traffic is kept: the cases in which it was not.

func (f *agingFixture) plan() agingPlan {
	f.t.Helper()
	p, _, err := f.s.aging.plan(context.Background(), f.tr, defaultAgingConfig())
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *agingFixture) expect(p agingPlan, want map[string]string) {
	f.t.Helper()
	for host, w := range want {
		if h := p.Hosts[host]; h.Action+"/"+h.Reason != w {
			f.t.Errorf("%s: %s/%s, want %s", host, h.Action, h.Reason, w)
		}
	}
}

// The product registers the root domain of every target by itself. Only a domain that a
// person or the scope of the task named makes what is below it deletable.
func TestTrafficAgingRootDomainMadeByTheProduct(t *testing.T) {
	f := newAgingFixture(t)
	task := f.task("old", 60)
	assets := f.pg.Assets()
	if _, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://www.example.com/", TaskID: task}); err != nil {
		t.Fatal(err)
	}
	if n := f.id(`SELECT count(*) FROM assets WHERE type='root_domain' AND domain='example.com' AND $1=ANY(task_ids)`, task); n != 1 {
		t.Fatal("the product no longer registers the root domain, is the rule still needed?")
	}
	hosts := []string{"www.example.com", "example.com", "mail.example.com", "a.www.example.com"}
	for _, h := range hosts {
		f.capture(h, 3, 60)
	}
	f.expect(f.plan(), map[string]string{"www.example.com": "delete/", "example.com": "compress/derived",
		"mail.example.com": "compress/derived", "a.www.example.com": "compress/derived"})
	f.on()
	if last := f.run(); last.Deleted != 3 || last.Packed != 12 {
		t.Fatalf("%+v", last)
	}
	// An unfinished task that is only near a host still keeps it untouched.
	f.exec(`UPDATE tasks SET status='running' WHERE id=$1`, task)
	f.expect(f.plan(), map[string]string{"mail.example.com": "keep/task_active"})
	f.exec(`UPDATE tasks SET status='done' WHERE id=$1`, task)
	// An automatic scope row is one inserted asset; one of a person covers the domain.
	f.exec(`INSERT INTO task_scope(task_id,kind,domain) VALUES($1,'root_domain','example.com')`, task)
	f.expect(f.plan(), map[string]string{"example.com": "delete/", "mail.example.com": "compress/derived"})
	f.exec(`UPDATE task_scope SET source='manual'`)
	f.expect(f.plan(), map[string]string{"example.com": "delete/", "mail.example.com": "delete/"})
}

func TestAgingFindingWithBoundTraffic(t *testing.T) {
	thai := ace(t, "ร้านค้า.example.com")
	hosts := []string{"own.example.com", "login.example.com", thai, "cdn.example.net", "192.0.2.7", "192.0.2.8", "192.0.9.9", "2001:db8::7", "2001:db8::8"}
	asset := func(id int64, kind, v string) db.AgingHostRule {
		return db.AgingHostRule{Asset: id, Kind: kind, Value: v}
	}
	for name, c := range map[string]struct {
		f    db.AgingFinding
		held string
	}{
		"bound on its host":              {db.AgingFinding{Rules: []db.AgingHostRule{asset(1, "host", "own.example.com")}, Bound: []string{"OWN.example.com"}}, ""},
		"bound on another host":          {db.AgingFinding{Rules: []db.AgingHostRule{asset(1, "host", "own.example.com")}, Bound: []string{"login.example.com"}}, "own.example.com"},
		"bound on another, by text":      {db.AgingFinding{Text: "XSS on own.example.com", Bound: []string{"login.example.com"}}, "own.example.com"},
		"bound on both":                  {db.AgingFinding{Text: "XSS on own.example.com", Bound: []string{"login.example.com", "own.example.com"}}, ""},
		"bound below its domain":         {db.AgingFinding{Rules: []db.AgingHostRule{asset(1, "derived", "example.com")}, Bound: []string{"login.example.com"}}, ""},
		"bound outside its domain":       {db.AgingFinding{Rules: []db.AgingHostRule{asset(1, "derived", "example.net")}, Bound: []string{"login.example.com"}}, "cdn.example.net"},
		"one of two assets":              {db.AgingFinding{Rules: []db.AgingHostRule{asset(1, "host", "own.example.com"), asset(2, "host", "login.example.com")}, Bound: []string{"login.example.com"}}, "own.example.com"},
		"DNS record of a bound asset":    {db.AgingFinding{Rules: []db.AgingHostRule{asset(1, "host", "own.example.com"), asset(1, "near", "cdn.example.net")}, Bound: []string{"own.example.com"}}, ""},
		"readable name, bound as xn--":   {db.AgingFinding{Rules: []db.AgingHostRule{asset(1, "host", "ร้านค้า.example.com")}, Bound: []string{thai}}, ""},
		"readable name, bound elsewhere": {db.AgingFinding{Rules: []db.AgingHostRule{asset(1, "host", "ร้านค้า.example.com")}, Bound: []string{"own.example.com"}}, thai},
		"text beside a bound request":    {db.AgingFinding{Text: "XSS on www.example.com", Bound: []string{"login.example.com"}}, ""},
		"text in another domain":         {db.AgingFinding{Text: "XSS on www.example.net", Bound: []string{"login.example.com"}}, "cdn.example.net"},
		"address beside a bound request": {db.AgingFinding{Text: "open port on 192.0.2.99", Bound: []string{"192.0.2.7"}}, "192.0.9.9"},
		"address in full":                {db.AgingFinding{Text: "open port on 192[.]0[.]2[.]8", Bound: []string{"192.0.2.7"}}, "192.0.2.8 192.0.9.9"},
		"list with bullets":              {db.AgingFinding{Text: "-login.example.com\n-own.example.com", Bound: []string{"login.example.com"}}, "own.example.com"},
		"numbered list":                  {db.AgingFinding{Text: "1.login.example.com 2.own.example.com", Bound: []string{"login.example.com"}}, "own.example.com"},
		"list with letters":              {db.AgingFinding{Text: "a.login.example.com\nb.own.example.com", Bound: []string{"login.example.com"}}, "own.example.com"},
		"part of a longer name":          {db.AgingFinding{Text: "my-own.example.com", Bound: []string{"login.example.com"}}, ""},
		"short list of addresses":        {db.AgingFinding{Text: "open on 192.0.2.7, 8", Bound: []string{"192.0.2.7"}}, "192.0.2.8 192.0.9.9"},
		"short list with dots":           {db.AgingFinding{Text: "open on 192.0.2.7/.8", Bound: []string{"192.0.2.7"}}, "192.0.2.8 192.0.9.9"},
		"short list with a word":         {db.AgingFinding{Text: "open on 192.0.2.7 และ 8", Bound: []string{"192.0.2.7"}}, "192.0.2.8 192.0.9.9"},
		"range of addresses":             {db.AgingFinding{Text: "open on 192.0.2.1-20", Bound: []string{"192.0.2.7"}}, "192.0.2.8 192.0.9.9"},
		"choice of addresses":            {db.AgingFinding{Text: "open on 192.0.2.{7,8}", Bound: []string{"192.0.2.7"}}, "192.0.2.8 192.0.9.9"},
		"network of a bound address":     {db.AgingFinding{Text: "open in 192.0.2.0/24", Bound: []string{"192.0.2.7"}}, "192.0.9.9"},
		"long address":                   {db.AgingFinding{Text: "open on 2001:0DB8:0000:0000:0000:0000:0000:0008", Bound: []string{"2001:db8::7"}}, "2001:db8::8"},
		"names nothing recorded":         {db.AgingFinding{Text: "XSS", Bound: []string{"own.example.com"}}, ""},
		"confirmed":                      {db.AgingFinding{Text: "XSS on own.example.com", Bound: []string{"login.example.com"}, Released: []string{"own.example.com"}}, ""},
	} {
		c.f.ID, c.f.TaskID = 5, 1
		facts := db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Rules: []db.AgingHostRule{domainOf(1, "example.com"), domainOf(1, "example.net"), {TaskID: 1, Kind: "cidr", Value: "192.0.0.0/16"}, {TaskID: 1, Kind: "cidr", Value: "2001:db8::/32"}}, Findings: []db.AgingFinding{c.f}}
		var held []string
		p := planTrafficAging(facts, agingHosts(90, hosts...), 0, 0, agingNow)
		for h, x := range p.Hosts {
			if x.Action != agingDelete {
				held = append(held, h)
			}
		}
		slices.Sort(held)
		if got := strings.Join(held, " "); got != c.held || len(p.Unplaced) != 0 {
			t.Errorf("%s: holds %q %v, want %q", name, got, p.Unplaced, c.held)
		}
	}
}

// after runs change before the given batch of a phase and returns how many exchanges of
// old.example.com were compressed and deleted by then.
func (f *agingFixture) after(phase string, batch int32, change func()) func() (packed, deleted int64) {
	all := int64(len(f.exchanges("old.example.com")))
	var in atomic.Bool
	var calls atomic.Int32
	var packed, deleted int64
	f.s.aging.phaseHook = func(p string) { in.Store(p == phase) }
	count := func(q string) (n int64) {
		if err := f.tr.DB().QueryRow(q).Scan(&n); err != nil {
			f.t.Error(err)
		}
		return n
	}
	f.s.aging.batchHook = func() {
		if in.Load() && calls.Add(1) == batch {
			packed = count(`SELECT count(*) FROM exchange_bodies WHERE packed IS NOT NULL`)
			deleted = all - count(`SELECT count(*) FROM exchanges WHERE host='old.example.com'`)
			change()
		}
	}
	return func() (int64, int64) {
		if calls.Load() < batch {
			f.t.Fatalf("only %d batches", calls.Load())
		}
		return packed, deleted
	}
}

// What changes while a host is being compressed or deleted stops it at the next batch.
func TestTrafficAgingChangesBetweenBatches(t *testing.T) {
	const n = 160 // the first two batches take 32 and 64
	type change func(f *agingFixture, task, asset int64)
	link := func(f *agingFixture, asset int64) {
		f.exec(`INSERT INTO task_asset_links(task_id,asset_id) SELECT id,$1 FROM tasks WHERE name='open'`, asset)
	}
	for name, c := range map[string]struct {
		phase string
		do    change
		work  bool // changed by running work, not by a person
	}{
		"compress, task resumed": {"compress", func(f *agingFixture, task, _ int64) { f.exec(`UPDATE tasks SET status='running' WHERE id=$1`, task) }, false},
		"compress, switched off": {"compress", func(f *agingFixture, _, _ int64) {
			f.exec(`UPDATE settings SET value=replace(value,'"enabled":true','"enabled":false') WHERE key=$1`, settingAging)
			f.s.aging.now = func() time.Time { time.Sleep(2100 * time.Millisecond); return time.Now().Round(0) }
		}, false},
		"task resumed": {"delete", func(f *agingFixture, task, _ int64) { f.exec(`UPDATE tasks SET status='running' WHERE id=$1`, task) }, false},
		"switched off": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`UPDATE settings SET value=replace(value,'"enabled":true','"enabled":false') WHERE key=$1`, settingAging)
		}, false},
		"asset linked": {"delete", func(f *agingFixture, _, asset int64) { link(f, asset) }, true},
		"asset linked by a person": {"delete", func(f *agingFixture, _, asset int64) {
			link(f, asset)
			f.exec(`UPDATE task_asset_links SET source='manual' WHERE asset_id=$1`, asset)
		}, false},
		"asset in task_ids": {"delete", func(f *agingFixture, _, asset int64) {
			f.exec(`UPDATE assets SET task_ids=(SELECT array_agg(id) FROM tasks) WHERE id=$1`, asset)
		}, true},
		"allow rule": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO task_intercept_rules(task_id,action,kind,pattern) SELECT id,'allow','fuzzy_domain','old.' FROM tasks WHERE name='open'`)
		}, false},
		"finding steps": {"delete", func(f *agingFixture, _, _ int64) {
			f.steps(f.id(`SELECT id FROM findings`), `[{"action":"open https://old.example.com/"}]`)
		}, false},
		"finding report":      {"delete", func(f *agingFixture, _, _ int64) { f.exec(`UPDATE findings SET report='see old.example.com'`) }, false},
		"evidence, same size": {"delete", func(f *agingFixture, _, _ int64) { f.exec(`UPDATE findings SET evidence='on old.example.com'`) }, false},
		"picture of a finding": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO xfinit_finding_pictures(finding_id,source,sha256,mime,size,width,height,url) SELECT id,'operator',repeat('a',64),'image/png',1,1,1,'https://old.example.com/' FROM findings`)
		}, false},
		"constraint": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO task_constraints(exploration_id,kind,text) SELECT exploration_id,'allow','only old.example.com' FROM tasks WHERE name='open'`)
		}, false},
		"goal": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,payload) SELECT exploration_id,'goal','open','{"text":"old.example.com"}' FROM tasks WHERE name='open'`)
		}, false},
		"asset entered for a task": {"delete", func(f *agingFixture, _, _ int64) {
			f.call((&Server{m: &Manager{pg: f.pg}}).insertAssets, "POST", fmt.Sprintf(`{"task_id":%d,"assets":[{"type":"subdomain","domain":"old.example.com"}]}`, f.id(`SELECT id FROM tasks WHERE name='open'`)), 200)
		}, false},
		"asset entered for a company": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO company_scope(company_id,kind,value,raw) SELECT id,'icp','icp1','ICP1' FROM companies`)
			f.call((&Server{m: &Manager{pg: f.pg}}).insertAssets, "POST", `{"assets":[{"type":"subdomain","domain":"old.example.com","icp":"ICP1"}]}`, 200)
		}, false},
		"plan of an agent": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,payload) SELECT exploration_id,'intent','open','{"text":"old.example.com"}' FROM tasks WHERE name='open'`)
		}, true},
		"login": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO task_credentials(task_id,domain,username) SELECT id,'old.example.com','qa' FROM tasks WHERE name='open'`)
		}, false},
		"chat renamed": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO conversations(agent_key,title) VALUES('assistant','about old.example.com')`)
		}, false},
		"held request approved": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO intercept_pending(task_id,tool_name,tool_input,status,decided_by) SELECT id::text,'http','{"url":"https://old.example.com/"}','allowed','human' FROM tasks WHERE name='open'`)
		}, false},
		"message": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO activity(exploration_id,worker,kind,detail) SELECT exploration_id,'user','user','old.example.com' FROM tasks WHERE name='open'`)
		}, false},
		"egress": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO task_scope_egress(task_id,kind,value) SELECT id,'domain','example.com' FROM tasks WHERE name='open'`)
		}, false},
		"company scope": {"delete", func(f *agingFixture, _, _ int64) {
			if _, _, _, _, err := f.pg.Companies().AddScopeInputsChecked(f.id(`SELECT id FROM companies`), []db.ScopeInput{{Value: "example.com"}}, "", true); err != nil {
				f.t.Error(err)
			}
		}, false},
		"company scope of an agent": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO company_scope(company_id,kind,domain,raw) SELECT id,'domain','example.com','x' FROM companies`)
		}, true},
		"goal of an agent": {"delete", func(f *agingFixture, _, _ int64) {
			f.exec(`INSERT INTO exploration_nodes(exploration_id,kind,state,origin,payload) SELECT exploration_id,'goal','open','goals','{"text":"old.example.com"}' FROM tasks WHERE name='open'`)
		}, true},
		"goal of an agent, edited": {"delete", func(f *agingFixture, _, _ int64) {
			exp := f.id(`SELECT exploration_id FROM tasks WHERE name='open'`)
			id := f.id(`INSERT INTO exploration_nodes(exploration_id,kind,state,origin,payload) VALUES($1,'goal','open','goals','{"text":"x"}') RETURNING id`, exp)
			if err := f.pg.Exploration(exp).UpdateGoalPayload(id, "old.example.com", ""); err != nil {
				f.t.Error(err)
			}
		}, false},
		"constraint of an agent, edited": {"delete", func(f *agingFixture, _, _ int64) {
			exp := f.pg.Exploration(f.id(`SELECT exploration_id FROM tasks WHERE name='open'`))
			id, err := exp.AddConstraint("allow", "x", "goals")
			if err == nil {
				err = exp.UpdateConstraint(id, "allow", "only old.example.com")
			}
			if err != nil {
				f.t.Error(err)
			}
		}, false},
		"approved call of an agent": {"delete", func(f *agingFixture, _, _ int64) {
			if _, err := f.pg.CreateDecidedIntercept(0, 0, fmt.Sprint(f.id(`SELECT id FROM tasks WHERE name='open'`)), "worker", "bash", []byte(`{"command":"curl https://old.example.com/"}`), "allowed", "x"); err != nil {
				f.t.Error(err)
			}
		}, true},
		"HAR import": {"delete", func(f *agingFixture, _, _ int64) { f.importHAR("old.example.com", 60) }, false},
		"clock": {"delete", func(f *agingFixture, _, _ int64) {
			f.s.aging.now = func() time.Time { return time.Now().Round(0).AddDate(0, 0, 40) }
		}, false},
		"the database fails": {"delete", func(f *agingFixture, _, _ int64) { f.exec(`ALTER TABLE target_pins RENAME TO gone`) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newAgingFixture(t)
			task := f.task("old", 60)
			asset := f.subdomain("old.example.com", task)
			f.task("open", -1)
			f.exec(`UPDATE tasks SET description='test www.example.net', company_id=$1 WHERE name='open'`,
				f.id(`INSERT INTO companies(name,nkey) VALUES('c','c') RETURNING id`))
			f.exec(`INSERT INTO task_scope(task_id,kind,domain,source) SELECT id,'root_domain','example.net','manual' FROM tasks WHERE name='open'`)
			f.finding(0, fmt.Sprintf(`[%d]`, f.subdomain("own.example.org")))
			f.capture("own.example.org", 1, 0)
			f.capture("old.example.com", n, 60)
			f.on()
			// The next batch follows a decision whatever the age of the plan, and running work
			// as soon as the plan was used up.
			f.s.aging.reuse = 1 << 20
			if c.work {
				f.s.aging.reuse = 0
			}
			at := f.after(c.phase, 3, func() { c.do(f, task, asset) })
			last := f.run()
			packed, deleted := at()
			left := int64(len(f.exchanges("old.example.com")))
			switch {
			case c.phase == "compress" && (packed == 0 || packed >= n || last.Packed != packed || last.Deleted != 0):
				t.Fatalf("%d compressed when it changed: %+v", packed, last)
			case c.phase == "delete" && (deleted == 0 || deleted >= n || last.Deleted != deleted || left < n-deleted):
				t.Fatalf("%d deleted when it changed: %+v, %d left", deleted, last, left)
			}
		})
	}
}

// The wait for the lock of the evidence has no limit, so what running work wrote meanwhile
// counts after it.
func TestTrafficAgingAfterALongWait(t *testing.T) {
	f := newAgingFixture(t)
	asset := f.subdomain("old.example.com", f.task("old", 60))
	f.task("open", -1)
	f.exec(`INSERT INTO task_scope(task_id,kind,domain,source) SELECT id,'root_domain','example.net','manual' FROM tasks WHERE name='open'`)
	f.capture("old.example.com", 160, 60)
	f.on()
	f.s.aging.reuse, f.s.aging.patience = 0, 200*time.Millisecond
	locked, release := make(chan struct{}), make(chan struct{})
	at := f.after("delete", 3, func() {
		go func() {
			_ = f.pg.WithEvidenceTx(context.Background(), func(*sql.Tx) error { close(locked); <-release; return nil })
		}()
		<-locked
		go func() {
			time.Sleep(time.Second) // the run has read what it reads before the lock
			_, _ = f.pg.Exec(`INSERT INTO task_asset_links(task_id,asset_id) SELECT id,$1 FROM tasks WHERE name='open'`, asset)
			close(release)
		}()
	})
	last := f.run()
	if _, deleted := at(); deleted == 0 || last.Deleted != deleted {
		t.Fatalf("%d deleted before the wait, %+v", deleted, last)
	}
}

// Off and on again is a new decision, also when a run never saw the switch off.
func TestTrafficAgingOffAndOnDuringARun(t *testing.T) {
	f := newAgingFixture(t)
	f.subdomain("old.example.com", f.task("old", 60))
	f.capture("old.example.com", 160, 60)
	f.on()
	id := f.preview().ID
	at := f.after("delete", 3, func() {
		f.call(f.s.putTrafficAging, "PUT", `{"enabled":false}`, 200)
		f.put(fmt.Sprintf(`"enabled":true,"report_id":%q`, id), 200)
	})
	last := f.run()
	if _, deleted := at(); deleted == 0 || last.Deleted != deleted || last.Stopped != agingStopOff {
		t.Fatalf("%d deleted before, %+v", deleted, last)
	}
}

// Another time window is no reason to stop.
func TestTrafficAgingWindowDuringARun(t *testing.T) {
	f := newAgingFixture(t)
	f.subdomain("old.example.com", f.task("old", 60))
	f.capture("old.example.com", 160, 60)
	f.on()
	at := f.after("delete", 3, func() { f.put(`"enabled":true,"to":"05:00"`, 200) })
	last := f.run()
	if at(); last.Deleted != 160 || !last.Complete {
		t.Fatalf("%+v", last)
	}
}

// A task that writes all the time must not keep other hosts from being deleted.
// Nor may it cost a plan for every batch.
func TestTrafficAgingBesideABusyTask(t *testing.T) {
	for name, reuse := range map[string]int{"as shipped": 1, "one plan": 1 << 20} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := busyFixture(t, 200)
			if f.s.aging.reuse != 1 || f.s.aging.maxPlans != agingMaxPlans {
				t.Fatal(f.s.aging.reuse, f.s.aging.maxPlans)
			}
			f.s.aging.reuse = reuse
			task := f.id(`SELECT id FROM tasks WHERE name='open'`)
			exp := f.pg.Exploration(f.id(`SELECT exploration_id FROM tasks WHERE id=$1`, task))
			company := f.id(`INSERT INTO companies(name,nkey) VALUES('c','c') RETURNING id`)
			call := []byte(`{"command":"curl https://www.example.net/"}`)
			// All that agents, rules, the model and the target gate write by themselves.
			writes := []func(i int) error{
				func(int) error {
					_, err := f.pg.CreateDecidedIntercept(0, 0, fmt.Sprint(task), "worker", "bash", call, "allowed", "[model] fine")
					return err
				},
				func(int) error {
					_, err := f.pg.LogTargetDecision(db.TargetDecision{Scope: db.TargetScopeRef{TaskID: task}, AgentName: "worker", ToolName: "bash", ToolInput: call, Status: "allowed", Reason: "pinned"})
					return err
				},
				func(int) error {
					_, err := exp.AddNode("intent", map[string]any{"text": "look"}, 0, "open", "planner", nil)
					return err
				},
				func(int) error { _, err := exp.AddGoal(map[string]any{"text": "find more"}, "goals"); return err },
				func(int) error {
					_, err := exp.AddNode("hint", map[string]any{"text": "look there"}, 0, "active", "worker", nil)
					return err
				},
				func(int) error { _, err := exp.AddConstraint("allow", "slowly", "goals"); return err },
				func(i int) error {
					_, err := f.pg.Exec(`INSERT INTO task_credentials(task_id,domain,username,source) VALUES($1,'www.example.net',$2,'agent')`, task, fmt.Sprint("u", i))
					return err
				},
				func(i int) error {
					_, err := f.pg.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain',$2,'agent')`, task, fmt.Sprintf("n%d.example.net", i))
					return err
				},
				func(i int) error {
					_, _, _, _, err := f.pg.Companies().AddScopeInputsChecked(company, []db.ScopeInput{{Value: fmt.Sprintf("n%d.example.net", i)}}, "", false)
					return err
				},
			}
			mark := func() string {
				m, err := f.pg.TrafficAgingMark(context.Background(), nil, false)
				if err != nil {
					t.Fatal(err)
				}
				return m.Rules
			}
			before := mark()
			for i, w := range writes {
				if err := w(-1); err != nil {
					t.Fatal(i, err)
				}
				if now := mark(); now != before {
					t.Errorf("write %d counts as a decision of a person", i)
					before = now
				}
			}
			last := f.beside(func(i int) error { return writes[i%len(writes)](i) })
			if last.Deleted != 200 || !last.Complete || reuse > 1 && f.s.aging.plans != 1 {
				t.Fatalf("%d plans, %+v", f.s.aging.plans, last)
			}
		})
	}
}

// busyFixture has a due host with n requests, listed long enough, and an unfinished task that
// works elsewhere.
func busyFixture(t *testing.T, n int) *agingFixture {
	f := newAgingFixture(t)
	f.subdomain("old.example.com", f.task("old", 60))
	f.task("open", -1)
	f.exec(`INSERT INTO task_scope(task_id,kind,domain,source) SELECT id,'root_domain','example.net','manual' FROM tasks WHERE name='open'`)
	f.capture("old.example.com", n, 60)
	f.on()
	return f
}

// beside makes a run while write is called all the time.
func (f *agingFixture) beside(write func(i int) error) agingLastRun {
	f.t.Helper()
	stop, stopped := make(chan struct{}), make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				stopped <- nil
				return
			default:
				if err := write(i); err != nil {
					stopped <- err
					<-stop
					return
				}
			}
		}
	}()
	last := f.run()
	close(stop)
	if err := <-stopped; err != nil {
		f.t.Fatal(err)
	}
	return last
}

// When people or evidence change something all the time the run gives up: after a few plans,
// not as complete, and what was listed stays listed, so that the next run deletes it at once.
// The change comes after every plan and not from a second goroutine: a batch may be deleted
// when nothing changed since its plan, and on a busy machine a writer can pause for that long.
// TestTrafficAgingBesideAWriter has such a writer.
func TestTrafficAgingGivesUp(t *testing.T) {
	message := `INSERT INTO activity(exploration_id,worker,kind,detail) SELECT exploration_id,'user','user','go on' FROM tasks WHERE name='open'`
	for name, c := range map[string]struct {
		phase string
		plans int // the first, one for each change that is accepted
	}{"before a deletion": {"delete", 6}, "while compressing": {"compress", 4}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := busyFixture(t, 2000)
			f.s.aging.wait = agingWait
			if c.phase == "delete" {
				f.run()
				f.running(21 * time.Hour)
				f.later(21 * time.Hour)
			} else {
				f.s.aging.maxPlans = 3
			}
			listed := len(f.listed())
			f.s.aging.stepHook = func(s string) {
				if s == "planned" {
					f.exec(message)
				}
			}
			last := f.run()
			f.s.aging.stepHook = nil
			if last.Complete || last.Stopped != agingStopChanges || last.Deleted != 0 || f.s.aging.plans != c.plans {
				t.Fatalf("%d plans, %+v", f.s.aging.plans, last)
			}
			if c.phase == "compress" {
				return
			}
			if listed != 1 || len(f.listed()) != 1 {
				t.Fatalf("%d listed, then %v", listed, f.listed())
			}
			if last = f.run(); !last.Complete || last.Deleted != 2000 || len(f.listed()) != 0 {
				t.Fatalf("%+v", last)
			}
		})
	}
}

// However fast or slow somebody writes: no batch goes that was checked after a message which
// its plan does not know.
func TestTrafficAgingBesideAWriter(t *testing.T) {
	for name, pause := range map[string]time.Duration{"without a pause": 0, "20 ms": 20 * time.Millisecond, "150 ms": 150 * time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := busyFixture(t, 200)
			var begun, done atomic.Int64
			var known, seen int64 // begun when the plan was ready, done when the check began
			bad, checks := 0, 0
			f.s.aging.stepHook = func(s string) {
				switch s {
				case "planned":
					known = begun.Load()
				case "checking":
					seen = done.Load()
				case "checked":
					if checks++; seen > known {
						bad++
					}
				}
			}
			last := f.beside(func(int) error {
				begun.Add(1)
				_, err := f.pg.Exec(`INSERT INTO activity(exploration_id,worker,kind,detail) SELECT exploration_id,'user','user','go on' FROM tasks WHERE name='open'`)
				done.Add(1)
				time.Sleep(pause)
				return err
			})
			t.Logf("%d plans, %d batches, %d messages, %d deleted, stopped %q", f.s.aging.plans, checks, done.Load(), last.Deleted, last.Stopped)
			if bad > 0 || last.Complete != (last.Deleted == 200) || !last.Complete && last.Stopped != agingStopChanges {
				t.Fatalf("%d of %d batches after a message that the plan did not know, %+v", bad, checks, last)
			}
		})
	}
}

// A busy recorder may keep a checked batch waiting. What a person or a running task writes
// meanwhile counts, and so do new traffic of the host and the switch.
func TestTrafficAgingWaitsForTheRecorder(t *testing.T) {
	for name, c := range map[string]struct {
		do      func(f *agingFixture)
		deleted int64
	}{
		"nothing": {func(*agingFixture) {}, 160},
		"switched off": {func(f *agingFixture) {
			f.exec(`UPDATE settings SET value=replace(value,'"enabled":true','"enabled":false') WHERE key=$1`, settingAging)
		}, 32},
		"a running task takes the host": {func(f *agingFixture) {
			f.exec(`INSERT INTO task_asset_links(task_id,asset_id) SELECT t.id,a.id FROM tasks t, assets a WHERE t.name='open' AND a.domain='old.example.com'`)
		}, 32},
		"a message names the host": {func(f *agingFixture) {
			f.exec(`INSERT INTO activity(exploration_id,worker,kind,detail) SELECT exploration_id,'user','user','look at old.example.com again' FROM tasks WHERE name='open'`)
		}, 32},
		"another message": {func(f *agingFixture) {
			f.exec(`INSERT INTO activity(exploration_id,worker,kind,detail) SELECT exploration_id,'user','user','go on' FROM tasks WHERE name='open'`)
		}, 160},
		"new traffic": {func(f *agingFixture) {
			if _, err := f.tr.DB().Exec(`UPDATE exchanges SET ts=? WHERE id=(SELECT id FROM exchanges WHERE host='old.example.com' ORDER BY ts DESC,rowid DESC LIMIT 1)`, time.Now().Unix()); err != nil {
				f.t.Error(err)
			}
		}, 32},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := busyFixture(t, 160)
			f.s.aging.reuse = 1 << 20 // the plan counts for long beside running work
			batch := 0
			f.s.aging.stepHook = func(s string) {
				if s != "checked" {
					return
				}
				if batch++; batch == 2 {
					// As if the lock came only now.
					c.do(f)
					time.Sleep(2 * agingFreshCheck)
				}
			}
			if last := f.run(); last.Deleted != c.deleted || last.Error {
				t.Fatalf("%d batches, %+v", batch, last)
			}
		})
	}
}

// The lock comes too late every time: nothing is deleted, and what is listed stays listed.
func TestTrafficAgingGivesUpWaiting(t *testing.T) {
	f := busyFixture(t, 160)
	waits := 0
	f.s.aging.stepHook = func(s string) {
		if s == "checked" {
			waits++
			time.Sleep(agingFreshCheck + 50*time.Millisecond)
		}
	}
	if last := f.run(); last.Deleted != 0 || last.Complete || last.Stopped != agingStopBusy || waits != agingMaxWaits || len(f.listed()) != 1 {
		t.Fatalf("%d waits, %+v, listed %v", waits, last, f.listed())
	}
	f.s.aging.stepHook = nil
	if last := f.run(); !last.Complete || last.Deleted != 160 {
		t.Fatalf("%+v", last)
	}
}

// slowMark lets every mark take the given seconds, until it is called again.
func (f *agingFixture) slowMark(seconds float64) {
	f.t.Helper()
	f.exec(`CREATE TABLE IF NOT EXISTS slow AS SELECT 0::float8 AS s`)
	f.exec(`UPDATE slow SET s=$1`, seconds)
	f.exec(`DO $$ BEGIN IF to_regclass('side_questions_kept') IS NULL THEN
    ALTER TABLE side_question_requests RENAME TO side_questions_kept;
    CREATE VIEW side_question_requests AS SELECT q.* FROM (SELECT pg_sleep((SELECT s FROM slow)) OFFSET 0) x LEFT JOIN side_questions_kept q ON true;
END IF; END $$`)
}

// PostgreSQL hangs when a batch has waited for the recorder: the recorder goes on.
func TestTrafficAgingHangingDatabase(t *testing.T) {
	f := busyFixture(t, 160)
	f.slowMark(0)
	batch, freed := 0, make(chan error, 1)
	f.s.aging.stepHook = func(s string) {
		if s != "checked" {
			return
		}
		if batch++; batch == 2 {
			f.slowMark(4)
			go func() {
				time.Sleep(time.Second)
				_, err := f.pg.Exec(`UPDATE slow SET s=0`)
				freed <- err
			}()
			time.Sleep(2 * agingFreshCheck)
		}
	}
	start := time.Now()
	last := f.run()
	if err := <-freed; err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 4*time.Second || last.LongestMS > 2000 || last.Deleted != 160 || !last.Complete {
		t.Fatalf("%v, %+v", time.Since(start), last)
	}
}

// What happens while PostgreSQL is slow to answer the check of a batch counts for that batch.
func TestTrafficAgingChangesDuringASlowCheck(t *testing.T) {
	for name, c := range map[string]struct {
		do      string
		deleted int64
	}{
		"nothing":                       {``, 160},
		"switched off":                  {`UPDATE settings SET value=replace(value,'"enabled":true','"enabled":false') WHERE key='` + settingAging + `'`, 32},
		"a running task takes the host": {`INSERT INTO task_asset_links(task_id,asset_id) SELECT t.id,a.id FROM tasks t, assets a WHERE t.name='open' AND a.domain='old.example.com'`, 32},
		"a message names the host":      {`INSERT INTO activity(exploration_id,worker,kind,detail) SELECT exploration_id,'user','user','look at old.example.com again' FROM tasks WHERE name='open'`, 32},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := busyFixture(t, 160)
			f.s.aging.reuse = 1 << 20 // the plan counts for long beside running work
			f.slowMark(0)
			batch, done := 0, make(chan error, 1)
			f.s.aging.stepHook = func(s string) {
				if s != "checking" {
					return
				}
				if batch++; batch != 2 {
					return
				}
				f.slowMark(3)
				go func() {
					// The last read of the check has begun: it no longer sees what comes now.
					for reading := false; !reading; time.Sleep(20 * time.Millisecond) {
						if err := f.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity a JOIN pg_locks l USING (pid)
 WHERE a.datname=current_database() AND a.wait_event='PgSleep' AND l.locktype='advisory' AND l.granted)`).Scan(&reading); err != nil {
							done <- err
							return
						}
					}
					_, err := f.pg.Exec(`UPDATE slow SET s=0`)
					if err == nil && c.do != "" {
						_, err = f.pg.Exec(c.do)
					}
					done <- err
				}()
			}
			last := f.run()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if last.Deleted != c.deleted || last.Error {
				t.Fatalf("%d checks, %+v", batch, last)
			}
		})
	}
}

// Slow answers of PostgreSQL say nothing about how much can be deleted at once.
func TestTrafficAgingSlowDatabase(t *testing.T) {
	f := busyFixture(t, 160)
	// An answer takes longer than a batch may hold the lock, and a batch of a slow machine
	// does not: with the usual 30 ms its size would say more about the machine.
	f.s.aging.hold, f.s.aging.patience = 500*time.Millisecond, time.Minute
	f.slowMark(0.6)
	batches := 0
	f.s.aging.stepHook = func(s string) {
		if s != "checked" {
			return
		}
		if batches++; batches == 7 { // too many already, do not wait for the rest
			f.exec(`UPDATE settings SET value=replace(value,'"enabled":true','"enabled":false') WHERE key=$1`, settingAging)
		}
	}
	if last := f.run(); batches > 6 || last.Deleted != 160 || !last.Complete {
		t.Fatalf("%d batches, %+v", batches, last)
	}
}

// Two people write at once and the lower id is committed last: the plan knows the higher one.
// Meanwhile another message may go, so that there are as many as before.
func TestTrafficAgingSeesALateCommit(t *testing.T) {
	for name, c := range map[string]struct{ table, write string }{
		"task": {"activity", `INSERT INTO activity(exploration_id,worker,kind,detail) SELECT exploration_id,'user','user',$1::text FROM tasks WHERE name='open' RETURNING id`},
		"chat": {"conversation_activities", `INSERT INTO conversation_activities(conversation_id,worker,kind,detail) SELECT max(id),'user','user',$1::text FROM conversations RETURNING id`},
	} {
		for _, gone := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, another one deleted %v", name, gone), func(t *testing.T) {
				t.Parallel()
				f := busyFixture(t, 160)
				f.exec(`INSERT INTO conversations(agent_key,title) VALUES('assistant','x')`)
				tx, err := f.pg.Begin()
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback() //nolint:errcheck // no-op once committed
				if _, err := tx.Exec(c.write, "look at old.example.com again"); err != nil {
					t.Fatal(err)
				}
				other := f.id(c.write, "go on")
				f.id(c.write, "go on")
				at := f.after("delete", 2, func() {
					if gone {
						if _, err := tx.Exec(`DELETE FROM `+c.table+` WHERE id=$1`, other); err != nil {
							t.Error(err)
						}
					}
					if err := tx.Commit(); err != nil {
						t.Error(err)
					}
				})
				last := f.run()
				if _, deleted := at(); deleted != 32 || last.Deleted != deleted {
					t.Fatalf("%d deleted before the message, %+v", deleted, last)
				}
			})
		}
	}
}

func (f *agingFixture) importHAR(host string, days int) {
	f.t.Helper()
	har := fmt.Sprintf(`{"log":{"version":"1.2","creator":{"name":"x","version":"1"},"entries":[{"startedDateTime":%q,"time":1,
"request":{"method":"GET","url":"https://%s/imported","httpVersion":"HTTP/1.1","cookies":[],"headers":[],"queryString":[],"headersSize":-1,"bodySize":0},
"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","cookies":[],"headers":[],"content":{"size":2,"mimeType":"text/plain","text":"hi"},"redirectURL":"","headersSize":-1,"bodySize":2},
"cache":{},"timings":{"send":0,"wait":0,"receive":0}}]}}`, time.Now().AddDate(0, 0, -days).UTC().Format(time.RFC3339), host)
	if res, err := f.tr.ImportHAR([]byte(har), traffic.HARImportOptions{}); err != nil || res.Imported != 1 {
		f.t.Fatal(res, err)
	}
}

func TestTrafficAgingImportRestartsTheDays(t *testing.T) {
	f := newAgingFixture(t)
	f.subdomain("old.example.com", f.task("old", 60))
	f.importHAR("old.example.com", 50)
	f.expect(f.plan(), map[string]string{"old.example.com": "keep/not_due"})
	if _, err := f.tr.DB().Exec(`UPDATE aging_imports SET imported_at=imported_at-31*86400`); err != nil {
		t.Fatal(err)
	}
	f.expect(f.plan(), map[string]string{"old.example.com": "delete/"})
}

func TestTrafficAgingClock(t *testing.T) {
	f := newAgingFixture(t)
	f.subdomain("recent.example.com", f.task("recent", 0))
	f.capture("recent.example.com", 3, 0)
	real := f.s.aging.now
	f.on()
	ahead := func() time.Time { return time.Now().Round(0).AddDate(0, 0, 40) }

	// Ahead of PostgreSQL.
	f.s.aging.now = ahead
	f.expect(f.plan(), map[string]string{"recent.example.com": "compress/clock"})
	if last := f.run(); last.Deleted != 0 || !last.Unchecked {
		t.Fatalf("%+v", last)
	}
	// Together with PostgreSQL (its clock is not asked here): the jump itself is remembered,
	// also when the clock is right again, until a person has made a new dry run.
	f.s.aging.now = real
	f.exec(`UPDATE tasks SET completed_at=now()-interval '60 days'`)
	if _, err := f.tr.DB().Exec(`UPDATE exchanges SET ts=ts-60*86400`); err != nil {
		t.Fatal(err)
	}
	if last := f.run(); last.Deleted != 0 || !last.Unchecked || !last.Complete {
		t.Fatalf("%+v", last)
	}
	if got := f.call(f.s.getTrafficAging, "GET", "", 200); got["needs_dry_run"] != true {
		t.Fatal(got["needs_dry_run"])
	}
	if rep := f.preview(); rep.Jump == nil || rep.Jump.To >= rep.Jump.From || rep.Clock {
		t.Fatalf("%+v", rep.Jump)
	}
	if got := f.call(f.s.getTrafficAging, "GET", "", 200); got["needs_dry_run"] != false {
		t.Fatal(got["needs_dry_run"])
	}
	// Traffic from the future.
	f.capture("future.example.com", 1, -2)
	f.expect(f.plan(), map[string]string{"recent.example.com": "compress/clock"})
	if _, err := f.tr.DB().Exec(`DELETE FROM exchanges WHERE host='future.example.com'`); err != nil {
		t.Fatal(err)
	}
	if last := f.run(); last.Deleted != 3 {
		t.Fatalf("%+v", last)
	}
	// ARTEX was off for two days.
	if err := f.s.aging.save(settingAgingClock, agingClock{Seen: time.Now().Add(-48 * time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	if !f.plan().Unchecked {
		t.Fatal("a gap of two days is not noticed")
	}
}

// A dry run by an older version does not count, also where aging is on already.
func TestTrafficAgingOldDryRun(t *testing.T) {
	f := newAgingFixture(t)
	f.subdomain("old.example.com", f.task("old", 60))
	f.capture("old.example.com", 3, 60)
	rep := f.preview()
	rep.Rules = 0
	if err := f.s.aging.save(settingAgingReport, rep); err != nil {
		t.Fatal(err)
	}
	if got := f.call(f.s.getTrafficAging, "GET", "", 200); got["report"] != nil {
		t.Fatal("the old report is still shown")
	}
	f.put(fmt.Sprintf(`"enabled":true,"report_id":%q`, rep.ID), 409)
	f.on()
	f.exec(`DELETE FROM settings WHERE key=$1`, settingAgingChecked)
	if last := f.run(); last.Deleted != 0 || last.Packed != 3 || !last.Unchecked {
		t.Fatalf("%+v", last)
	}
	// One for other days does not count for these.
	f.call(f.s.previewTrafficAging, "POST", `{"delete_days":20}`, 202)
	f.idle()
	if last := f.run(); last.Deleted != 0 {
		t.Fatalf("%+v", last)
	}
	f.preview()
	if last := f.run(); last.Deleted != 3 {
		t.Fatalf("%+v", last)
	}
}

// Archive a paused task with an open finding, let a run pass, restore it: all is back.
func TestTrafficAgingArchiveKeepsHeldTraffic(t *testing.T) {
	f := newAgingFixture(t)
	t.Setenv("ARTEX_PG_DSN", f.dsn)
	t.Setenv("ARTEX_CONFIG", t.TempDir()+"/absent.json")
	t.Setenv("ARTEX_JWT_KEY_DIR", t.TempDir())
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	m.traffic = f.tr
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.s = &Server{ctx: ctx, m: m, engine: NewEngine(m), aging: f.s.aging}
	created, err := m.CreateTask("paused", "look at named.example.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	paused, _ := strconv.ParseInt(created.ID, 10, 64)
	if err := m.pg.SetPaused(paused, true); err != nil {
		t.Fatal(err)
	}
	old := f.task("old", 60)
	f.exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','example.com','manual')`, old)
	thai := ace(t, "ร้านค้า.example.com")
	f.subdomain("www.example.com", paused)
	f.exec(`INSERT INTO findings(task_id,name,evidence) VALUES($1,'open','GET https://api.example.com/x and ร้านค้า.example.com')`, paused)
	hosts := []string{"www.example.com", "api.example.com", "named.example.com", thai, "WWW.example.com"}
	f.capture("other.example.com", 2, 60)
	for _, h := range hosts {
		f.capture(strings.ToLower(h), 2, 60)
	}
	if _, err := f.tr.DB().Exec(`UPDATE exchanges SET host='WWW.example.com' WHERE id=(SELECT max(id) FROM exchanges WHERE host='www.example.com')`); err != nil {
		t.Fatal(err)
	}
	f.on()
	f.run()
	left := map[string]int{}
	for _, h := range hosts {
		if left[h] = len(f.exchanges(h)); left[h] == 0 {
			t.Fatalf("%s is gone before the archive", h)
		}
	}
	// One compressed row of a host that only this task has is damaged.
	if _, err := f.tr.DB().Exec(`UPDATE exchange_bodies SET packed=x'0102' WHERE id=(SELECT max(id) FROM exchanges WHERE host=?)`, "www.example.com"); err != nil {
		t.Fatal(err)
	}
	job, err := m.pg.QueueTaskArchive(paused)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	if n := len(f.exchanges("www.example.com")); n != left["www.example.com"] || f.id(`SELECT jsonb_array_length(warnings) FROM task_archives WHERE id=$1`, job.ID) != 1 {
		t.Fatalf("%d of %d left beside a damaged row", n, left["www.example.com"])
	}
	left["www.example.com"]--
	f.exec(`UPDATE tasks SET deleted_at=now()-interval '60 days', completed_at=now()-interval '60 days' WHERE id=$1`, paused)
	if last := f.run(); last.Deleted == 0 {
		t.Fatalf("nothing was deleted, so nothing is tested: %+v", last)
	}
	if n := len(f.exchanges("api.example.com")); n != 0 {
		t.Fatalf("%d left", n)
	}
	if _, err := m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if n := len(f.exchanges(h)); n != left[h] {
			t.Errorf("%s: %d of %d are back", h, n, left[h])
		}
	}
	if last := f.run(); last.Deleted != 0 {
		t.Fatalf("deleted after the restore: %+v", last)
	}
}

func TestTrafficAgingReportSaysWhatIsHeld(t *testing.T) {
	f := newAgingFixture(t)
	f.subdomain("old.example.com", f.task("old", 60))
	f.capture("old.example.com", 3, 60)
	f.exec(`INSERT INTO findings(name,asset_ids) VALUES('address',jsonb_build_array($1::bigint))`, f.id(`INSERT INTO assets(type,ip) VALUES('ip','192.0.2.9') RETURNING id`))
	rep := f.preview()
	if len(rep.Unplaced) != 1 || rep.Rows[0].Reason != agingUnplaced {
		raw, _ := json.Marshal(rep)
		t.Fatal(string(raw))
	}
	f.call(f.s.releaseTrafficAging, "POST", fmt.Sprintf(`{"host":"","finding_ids":[%d]}`, rep.Unplaced[0]), 200)
	if rep = f.preview(); len(rep.Unplaced) != 0 || rep.Rows[0].Action != agingDelete {
		t.Fatalf("%+v", rep)
	}
}
