package server

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

var agingNow = time.Date(2026, 6, 30, 3, 0, 0, 0, time.UTC)

func daysAgo(n int) time.Time { return agingNow.AddDate(0, 0, -n) }

func agingHosts(age int, names ...string) (out []traffic.AgingHost) {
	for _, n := range names {
		out = append(out, traffic.AgingHost{Host: n, Requests: 10, Newest: daysAgo(age).Unix()})
	}
	return out
}

func done(id int64, days int, uses ...int64) db.AgingTask {
	return db.AgingTask{ID: id, Done: true, Since: daysAgo(days), Uses: uses}
}

func domainOf(task int64, v string) db.AgingHostRule {
	return db.AgingHostRule{TaskID: task, Kind: "domain", Value: v}
}

func TestPlanTrafficAging(t *testing.T) {
	const h = "app.example.com"
	running := db.AgingTask{ID: 2, Since: daysAgo(90)}
	for name, c := range map[string]struct {
		facts    db.AgingFacts
		age      int // of the newest exchange
		action   string
		reason   string
		findings []int64
	}{
		"6 days after the end":        {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 6)}}, age: 40, action: agingKeep, reason: agingNotDue},
		"7 days after the end":        {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 7)}}, age: 40, action: agingCompress, reason: agingNotDue},
		"29 days after the end":       {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 29)}}, age: 40, action: agingCompress, reason: agingNotDue},
		"30 days after the end":       {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 30)}}, age: 40, action: agingDelete},
		"new traffic after the end":   {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 40)}}, age: 3, action: agingKeep, reason: agingNotDue},
		"a second task is not done":   {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90), running}, Rules: []db.AgingHostRule{domainOf(2, "example.com")}}, age: 90, action: agingKeep, reason: agingActive},
		"the last of two tasks":       {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90), done(2, 10)}, Rules: []db.AgingHostRule{domainOf(2, h)}}, age: 90, action: agingCompress, reason: agingNotDue},
		"a running task reads it":     {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90), {ID: 2, Uses: []int64{1}}}}, age: 90, action: agingKeep, reason: agingActive},
		"read over another task":      {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90), done(2, 90, 1), {ID: 3, Uses: []int64{2}}}}, age: 90, action: agingKeep, reason: agingActive},
		"tasks that read each other":  {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90, 2), done(2, 90, 1)}}, age: 90, action: agingDelete},
		"a rule of an unknown task":   {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Rules: []db.AgingHostRule{domainOf(9, h)}}, age: 90, action: agingKeep, reason: agingActive},
		"finding on the host":         {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, TaskID: 1, Rules: []db.AgingHostRule{{Kind: "exact", Value: "APP.example.com."}}}}}, age: 90, action: agingCompress, reason: agingFinding, findings: []int64{5}},
		"finding on its root domain":  {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, TaskID: 1, Rules: []db.AgingHostRule{domainOf(0, "example.com")}}}}, age: 90, action: agingCompress, reason: agingFinding, findings: []int64{5}},
		"finding that names it":       {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, Text: "see https://app.example.com:8443/x?y=1."}}}, age: 90, action: agingCompress, reason: agingFinding, findings: []int64{5}},
		"finding of its task only":    {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, TaskID: 1, Text: "SQL injection"}}}, age: 90, action: agingCompress, reason: agingFinding, findings: []int64{5}},
		"finding that leads nowhere":  {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, Text: "SQL injection"}}}, age: 90, action: agingCompress, reason: agingUnplaced},
		"finding on another host":     {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, Rules: []db.AgingHostRule{domainOf(0, "example.org")}}}}, age: 90, action: agingCompress, reason: agingUnplaced},
		"its host is gone, confirmed": {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, Rules: []db.AgingHostRule{domainOf(0, "example.org")}, Released: []string{"example.org"}}}}, age: 90, action: agingDelete},
		"finding on an address only":  {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, Rules: []db.AgingHostRule{{Kind: "exact", Value: "192.0.2.9"}}}}}, age: 90, action: agingCompress, reason: agingUnplaced},
		"confirmed":                   {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, TaskID: 1, Released: []string{h}}}}, age: 90, action: agingDelete},
		"confirmed for another host":  {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, TaskID: 1, Released: []string{"example.com", ""}}}}, age: 90, action: agingCompress, reason: agingFinding, findings: []int64{5}},
		"a later finding holds again": {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, TaskID: 1, Released: []string{h}}, {ID: 6, TaskID: 1}}}, age: 90, action: agingCompress, reason: agingFinding, findings: []int64{6}},
		"confirmed without a host":    {facts: db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Findings: []db.AgingFinding{{ID: 5, Text: "x", Released: []string{""}}}}, age: 90, action: agingDelete},
	} {
		t.Run(name, func(t *testing.T) {
			c.facts.Rules = append(c.facts.Rules, domainOf(1, h))
			p := planTrafficAging(c.facts, agingHosts(c.age, h), 7*24*time.Hour, 30*24*time.Hour, agingNow).Hosts[h]
			if p.Action != c.action || p.Reason != c.reason || !slices.Equal(p.Findings, c.findings) {
				t.Fatalf("%s %q %v, want %s %q %v", p.Action, p.Reason, p.Findings, c.action, c.reason, c.findings)
			}
		})
	}
}

// A finding is held on the hosts it names; only when they have no traffic does it hold
// all hosts of its task.
func TestAgingFindingHoldsTheRightHosts(t *testing.T) {
	facts := db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Rules: []db.AgingHostRule{domainOf(1, "example.com")}}
	hosts := agingHosts(90, "a.example.com", "b.example.com")
	held := func(f db.AgingFinding) (out []string) {
		facts.Findings = []db.AgingFinding{f}
		for n, p := range planTrafficAging(facts, hosts, 0, 0, agingNow).Hosts {
			if p.Action != agingDelete {
				out = append(out, n)
			}
		}
		slices.Sort(out)
		return out
	}
	named := db.AgingFinding{ID: 1, TaskID: 1, Rules: []db.AgingHostRule{{Kind: "exact", Value: "a.example.com"}}}
	if got := held(named); !reflect.DeepEqual(got, []string{"a.example.com"}) {
		t.Fatal(got)
	}
	named.Text = "the request went to b.example.com"
	if got := held(named); len(got) != 2 {
		t.Fatal(got)
	}
	named = db.AgingFinding{ID: 1, TaskID: 1, Text: "the request went to b.example.com"}
	if got := held(named); len(got) != 2 {
		t.Fatalf("a text alone does not say where the evidence is: %v", got)
	}
	named = db.AgingFinding{ID: 1, TaskID: 1, Rules: []db.AgingHostRule{{Kind: "exact", Value: "192.0.2.1"}}}
	if got := held(named); len(got) != 2 {
		t.Fatalf("evidence may be on any host of the task: %v", got)
	}
}

func TestAgingHostsOfTask(t *testing.T) {
	for _, c := range []struct {
		kind, value, host string
		want              bool
	}{
		{"domain", "example.com", "example.com", true},
		{"domain", "example.com", "a.b.example.com", true},
		{"domain", "*.example.com", "a.example.com", true},
		{"domain", "Example.COM.", "A.example.com", true},
		{"domain", "example.com", "badexample.com", false},
		{"domain", "example.com", "example.com.example.org", false},
		{"domain", "a.example.com", "example.com", false},
		{"domain", "com", "example.com", false},
		{"exact", "example.com", "a.example.com", false},
		{"exact", "example.com:8443", "example.com", true},
		{"exact", "192.0.2.7", "192.0.2.7", true},
		{"domain", "192.0.2.7", "192.0.2.7", true},
		{"domain", "2.7", "192.0.2.7", false},
		{"cidr", "192.0.2.0/24", "192.0.2.7", true},
		{"cidr", "192.0.2.0/24", "198.51.100.7", false},
		{"cidr", "192.0.2.7", "192.0.2.7", true},
		{"cidr", "2001:db8::/32", "2001:db8::1", true},
		{"exact", "[2001:db8::1]", "2001:0db8::1", true},
		{"exact", "", "example.com", false},
	} {
		facts := db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Rules: []db.AgingHostRule{{TaskID: 1, Kind: c.kind, Value: c.value}}}
		p := planTrafficAging(facts, agingHosts(90, c.host), 0, 0, agingNow).Hosts[c.host]
		if got := p.Action == agingDelete; got != c.want || !c.want && p.Reason != agingNoTask {
			t.Errorf("%s %q owns %q: %v (%s), want %v", c.kind, c.value, c.host, got, p.Reason, c.want)
		}
	}
}

func TestAgingPlanAllows(t *testing.T) {
	facts := db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Rules: []db.AgingHostRule{domainOf(1, "example.com")}}
	p := planTrafficAging(facts, agingHosts(90, "example.com"), 0, 0, agingNow)
	tg := p.targets(map[string]bool{"example.com": true})[0]
	if !tg.Delete || !p.allows(tg) {
		t.Fatal(tg)
	}
	if tg := p.targets(nil)[0]; tg.Delete {
		t.Fatal("deleted before it was listed long enough")
	}
	for name, change := range map[string]func(*agingPlan){
		"archive job": func(p *agingPlan) { p.Archiving = true },
		"new traffic": func(p *agingPlan) { h := p.Hosts["example.com"]; h.Newest++; p.Hosts["example.com"] = h },
		"held":        func(p *agingPlan) { h := p.Hosts["example.com"]; h.Action = agingCompress; p.Hosts["example.com"] = h },
		"gone":        func(p *agingPlan) { delete(p.Hosts, "example.com") },
	} {
		q := planTrafficAging(facts, agingHosts(90, "example.com"), 0, 0, agingNow)
		change(&q)
		if q.allows(tg) {
			t.Errorf("%s: deletion still allowed", name)
		}
	}
}

func TestAgingConfig(t *testing.T) {
	c := defaultAgingConfig()
	if c.Enabled || c.PackDays != 7 || c.DeleteDays != 30 || c.valid() != nil {
		t.Fatalf("%+v", c)
	}
	at := func(s string) time.Time {
		v, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	c.From, c.To = "23:00", "04:00"
	for s, want := range map[string]bool{"2026-01-02 22:59": false, "2026-01-02 23:00": true, "2026-01-03 03:59": true, "2026-01-03 04:00": false} {
		if c.open(at(s)) != want {
			t.Errorf("%s: open is not %v", s, want)
		}
	}
	if got := c.started(at("2026-01-03 01:00")); !got.Equal(at("2026-01-02 23:00")) {
		t.Fatal(got)
	}
	for i, bad := range []agingConfig{{PackDays: 0, DeleteDays: 30, From: "02:00", To: "06:00"}, {PackDays: 30, DeleteDays: 30, From: "02:00", To: "06:00"},
		{PackDays: 7, DeleteDays: 30, From: "2:00", To: "06:00"}, {PackDays: 7, DeleteDays: 30, From: "02:00", To: "02:00"}} {
		if bad.valid() == nil {
			t.Error(fmt.Sprint(i, " is valid: ", bad))
		}
	}
}

func TestAgingReportRelease(t *testing.T) {
	r := agingReport{Hosts: map[string]int64{agingCompress: 2}, Requests: map[string]int64{agingCompress: 20}, FileAfter: 1000, Unplaced: []int64{9}, Rows: []agingRow{
		{Host: "a.example.com", Requests: 10, Bound: 1, BytesAfter: 100, Action: agingCompress, Reason: agingFinding, Findings: []int64{1}},
		{Host: "b.example.com", Requests: 10, BytesAfter: 100, Action: agingCompress, Reason: agingFinding, Findings: []int64{1, 2}},
	}}
	r.release("a.example.com", []int64{1})
	if r.Rows[0].Action != agingCompress || r.Rows[0].Reason != agingUnplaced || len(r.Rows[1].Findings) != 2 || r.BlockedHosts != 1 || r.BlockedRequests != 9 || !r.Rows[0].Blocked {
		t.Fatalf("%+v", r.Rows)
	}
	r.release("", []int64{9})
	if r.Rows[0].Action != agingDelete || r.Rows[0].BytesAfter != 10 || r.FileAfter != 910 || r.Hosts[agingDelete] != 1 || r.Rows[1].Action != agingCompress || r.BlockedHosts != 0 || r.BlockedRequests != 0 {
		t.Fatalf("%+v", r)
	}
}

// Thousands of hosts below one domain, held by the same thousands of findings: one list for
// all of them, in memory and in the stored dry run.
func TestAgingPlanSharesLists(t *testing.T) {
	const hosts, findings = 3000, 1000
	var names []string
	for i := range hosts {
		names = append(names, fmt.Sprintf("h%d.example.com", i))
	}
	names = append(names, "other.example.net", "free.example.org")
	facts := db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Rules: []db.AgingHostRule{domainOf(1, "example.com"), domainOf(1, "example.net"), domainOf(1, "example.org")}}
	for i := range int64(findings) {
		f := db.AgingFinding{ID: findings - i, TaskID: 1, Text: "XSS on www.example.com", Rules: []db.AgingHostRule{{Asset: 1, Kind: "derived", Value: "example.com"}}}
		if i%2 == 0 {
			f.Text += " and other.example.net"
		}
		if i == 7 {
			f.Released = []string{"h5.example.com"}
		}
		facts.Findings = append(facts.Findings, f)
		facts.Names = append(facts.Names, db.AgingName{Holder: db.AgingHolder{Kind: "chat", ID: i + 1}, Kind: "text", Value: "look at example.com"})
	}
	p := planTrafficAging(facts, agingHosts(90, names...), 0, 0, agingNow)
	one, two := p.Hosts["h1.example.com"], p.Hosts["h2.example.com"]
	if len(one.Findings) != findings || len(one.Holders) != findings || !slices.IsSorted(one.Findings) {
		t.Fatal(len(one.Findings), len(one.Holders))
	}
	if &one.Findings[0] != &two.Findings[0] || &one.Holders[0] != &two.Holders[0] {
		t.Error("two hosts with the same list have two")
	}
	if n := len(p.Hosts["h5.example.com"].Findings); n != findings-1 {
		t.Errorf("a released host is held by %d", n)
	}
	if n := len(p.Hosts["other.example.net"].Findings); n != findings/2 {
		t.Errorf("other.example.net is held by %d", n)
	}
	if h := p.Hosts["free.example.org"]; len(h.Findings)+len(h.Holders) != 0 || h.Action != agingDelete {
		t.Errorf("%+v", h)
	}
	var rep agingReport
	for _, h := range p.Hosts {
		rep.Rows = append(rep.Rows, agingRow{Host: h.Host, Reason: h.Reason, Findings: h.Findings, Holders: h.Holders})
	}
	raw, err := json.Marshal(rep)
	if err != nil || len(raw) > 2<<20 {
		t.Fatalf("%d bytes, %v", len(raw), err)
	}
	var back agingReport
	if err := json.Unmarshal(raw, &back); err != nil || !reflect.DeepEqual(back.Rows, rep.Rows) {
		t.Fatal("the rows are not the same", err)
	}
}
