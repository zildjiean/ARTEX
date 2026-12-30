package server

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/idna"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

func ace(t testing.TB, name string) string {
	t.Helper()
	a, err := idna.Lookup.ToASCII(name)
	if err != nil {
		t.Fatal(name, err)
	}
	return a
}

func sorted(words string) string {
	return strings.Join(slices.Sorted(strings.FieldsSeq(words)), " ")
}

// found lists the hosts that h names, sorted.
func (n *agingNames) found(h *agingHits) (out []string) {
	set := agingSet{has: make([]bool, len(n.hosts))}
	n.resolve(h, nil, &set)
	for _, x := range set.list {
		out = append(out, n.hosts[x])
	}
	slices.Sort(out)
	return out
}

func TestAgingNamesInText(t *testing.T) {
	thai, umlaut := ace(t, "ร้านค้า.example.com"), ace(t, "bücher.example.com")
	n := newAgingNames([]string{"shop.example.com", "api.shop.example.com", thai, umlaut, "example.org", "xn--zz.example.net", "intranet",
		"under_score.example.com", "192.0.2.7", "192.0.2.70", "2001:db8::7", "nas01"})
	// A name stands for its registrable domain, the beginning of an address for all with it.
	com := strings.Join(slices.Sorted(slices.Values([]string{"shop.example.com", "api.shop.example.com", thai, umlaut, "under_score.example.com"})), " ")
	const net = "192.0.2.7 192.0.2.70"
	for text, want := range map[string]string{
		"retest only shop.example.com":               com,
		"HTTPS://Shop.Example.COM:8443/a?b=c":        com,
		"ทดสอบเฉพาะshop.example.comเท่านั้น":         com,
		"ทดสอบ api.shop.example.com และ example.org": com + " example.org",
		"1.example.org":                            "example.org",
		"www.example.org":                          "example.org",
		"*.example.org, .example.org":              "example.org",
		"the site ex\u200bample.org":               "example.org",
		"example[.]org or hxxps://example(dot)org": "example.org",
		"example。org":                              "example.org",
		"ｅｘａｍｐｌｅ．ｏｒｇ":                              "example.org",
		`{"cmd":"curl\nexample.org\n"}`:            "example.org",
		`grep "example\.org"`:                      "example.org",
		"next=https%3A%2F%2Fexample.org%2Flogin":   "example.org",
		"_example.org_ and **example.org**":        "example.org",
		"myexample.org, example.organic":           "example.org",
		"retest ร้านค้า.example.com":               com,
		"ทดสอบเว็บร้านค้า.example.comก่อน": com,
		"retest " + thai:      com,
		strings.ToUpper(thai): com,
		`"\u0e23\u0e49\u0e32\u0e19\u0e04\u0e49\u0e32.example.com"`: com,
		"BÜCHER.example.com":                 com,
		"bu\u0308cher.example.com":           com,
		"https://b%C3%BCcher.example.com/":   com,
		"the broken name xn--zz.example.net": "xn--zz.example.net",
		"the intranet":                       "intranet",
		"under_score.example.com":            com,
		"192.0.2.7":                          net,
		"http://192.0.2.7:80/":               net,
		"ที่192.0.2.7ครับ":                   net,
		"192.0.2.0/24":                       net,
		"192.0.2.1-9":                        net,
		"192.0.2.60 - 192.0.2.80":            net,
		"192.0.2.* or 192.0.2.x":             net,
		"192.0.*":                            net,
		"[2001:DB8:0::7]:443":                "2001:db8::7",
		"2001:db8::/32":                      "2001:db8::7",
		"192.0.2.71":                         net,
		"192.0.2.10 to 192.0.2.20":           net,
		"192.0.2.10,15,20":                   net,
		"192.0.2.1..192.0.2.20":              net,
		"192.0.2.0 255.255.255.0":            net,
		"1.192.0.2.10 2.192.0.2.11":          net,
		"192.0.0.0 to 192.0.5.0":             net,
		"192.0.1.9 ถึง 192.0.3.1":            net,
		"192.0.0.0/255.255.0.0":              net,
		"192.0/16":                           net,
		"192.0.0.1 - 192.255.255.254":        net,
		"193.0.2.7, a 192, 192.":             "",
		"2002:db8::7":                        "",
		"192.0.3.71":                         net,
		"2001:db8::ffff":                     "2001:db8::7",
		"2001:db8:0:1::7":                    "2001:db8::7",
		"www.example.com":                    com,
		"nothing here":                       "",
		"192/8":                              net,
		"128/1":                              net,
		"0.0.0.0/0":                          net,
		"200.0.0.0/4 only":                   net,
		"192.[0-9].2.0/24":                   net,
		"192.{0,1}.2.7":                      net,
		"192.a.b.c":                          net,
		"10.0.0.0 - 200.255.255.255":         net,
		"10.0.0.0/8 to 200.0.0.0/8":          net,
		"10.0.0.0–200.1.1.1":                 net,
		"190-193.0.2.7":                      net,
		"[190-193].0.2.7":                    net,
		"{10,192}.0.2.7":                     net,
		"จาก 10.0.0.0 ถึง 200.0.0.0":         net,
		"between 10.0.0.0 and 200.0.0.0":     net,
		"10.0.0.0, 200.0.0.0":                "",
		"200.0.0.0/8":                        "",
		"2000::/3":                           "2001:db8::7",
		"2000:: - 2003::":                    "2001:db8::7",
		`\\\\nas01\\share`:                   "nas01",
		`\\nas01`:                            "nas01",
		`{"text":"\\\\nas01\\data"}`:         "nas01",
		`\\intranet\nas`:                     "intranet",
		`line\nnas01`:                        "nas01",
	} {
		var h agingHits
		n.text(&h, text)
		if got := strings.Join(n.found(&h), " "); got != sorted(want) {
			t.Errorf("%q names %q, want %q", text, got, want)
		}
	}
}

// Whatever the recorder stores for a name, the readable spelling is found in a text.
func TestAgingNamesBothSpellings(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	alphabets := []string{"กขคงจชซญดตถทนบปผพฟมยรลวสหอ", "äöüßéèñçåø", "абвгдежзиклмнопрстуф", "αβγδεζηθικλμνξοπρστυφχψως", "店铺测试网站商城", "abcdefgh"}
	tried := 0
	for range 3000 {
		a := []rune(alphabets[r.IntN(len(alphabets))])
		var b strings.Builder
		for range 2 + r.IntN(8) {
			b.WriteRune(a[r.IntN(len(a))])
		}
		name := b.String() + ".example.com"
		ascii, err := idna.Lookup.ToASCII(name)
		if err != nil {
			continue
		}
		tried++
		n := newAgingNames([]string{normalAgingHost(ascii)})
		for _, s := range []string{name, strings.ToUpper(ascii), "ทดสอบ" + name + "ด้วย", "(" + ascii + ")"} {
			var h agingHits
			if own, _ := n.text(&h, s); len(n.found(&h)) != 1 || !own[ascii] && s != "ทดสอบ"+name+"ด้วย" {
				t.Fatalf("%q does not name %s", s, ascii)
			}
		}
		var h agingHits
		if n.value(&h, "domain", name); normalAgingHost(name) != ascii || len(n.found(&h)) != 1 {
			t.Fatalf("%q is not %s", name, ascii)
		}
	}
	if tried < 2000 {
		t.Fatal(tried)
	}
}

func TestAgingNamesInValues(t *testing.T) {
	thai := ace(t, "ร้านค้า.example.com")
	hosts := []string{"shop.example.com", thai, "192.0.2.7"}
	n := newAgingNames(hosts)
	for _, c := range []struct {
		kind, value, want string
		unreadable        bool
	}{
		{kind: "domain", value: "Example.com.", want: "shop.example.com " + thai},
		{kind: "domain", value: "ร้านค้า.example.com", want: thai},
		{kind: "domain", value: "https://user@shop.example.com:8443/x", want: "shop.example.com"},
		{kind: "domain", value: "sho*.example.com", want: "shop.example.com " + thai},
		{kind: "domain", value: "192.0.2.7", want: "192.0.2.7"},
		{kind: "domain", value: "192.0.2.0/24", want: "192.0.2.7"},
		{kind: "domain", value: "192/8", want: "192.0.2.7"},
		{kind: "cidr", value: "10.0.0.0-200.0.0.0", want: "192.0.2.7"},
		{kind: "domain", value: "192.0.2.[1-9]", want: "192.0.2.7", unreadable: false},
		{kind: "cidr", value: "192.0.2.7/32", want: "192.0.2.7"},
		{kind: "domain", value: "other.example.net"},
		{kind: "domain", value: strings.Repeat("ร้าน", 30) + ".example.com", unreadable: true},
		{kind: "domain", value: "two names", unreadable: true},
		{kind: "domain", value: "*", unreadable: true},
		{kind: "fuzzy_domain", value: "SHOP", want: "shop.example.com"},
		{kind: "fuzzy_domain", value: "ร้าน", want: thai},
		{kind: "fuzzy_domain", value: thai, want: thai},
		{kind: "fuzzy_domain", value: "*.example.com", want: "shop.example.com " + thai},
		{kind: "fuzzy_domain", value: "*", unreadable: true},
		{kind: "fuzzy_ip", value: "192.0.", want: "192.0.2.7"},
		{kind: "fuzzy_url", value: "https://shop.example.com/admin", want: "shop.example.com"},
		{kind: "fuzzy_url", value: "ร้านค้า.example.com/x", want: thai},
		{kind: "fuzzy_url", value: "/admin", unreadable: true},
		{kind: "keyword", value: "Shop", want: "shop.example.com"},
		{kind: "keyword", value: "Some Company"},
	} {
		var h agingHits
		n.value(&h, c.kind, c.value)
		if got := strings.Join(n.found(&h), " "); got != c.want || h.unreadable != c.unreadable {
			t.Errorf("%s %q names %q (unreadable %v), want %q", c.kind, c.value, got, h.unreadable, c.want)
		}
	}
}

func TestPlanTrafficAgingNames(t *testing.T) {
	const h = "app.example.com"
	thai := ace(t, "ร้านค้า.example.com")
	by := func(kind, value string, ended ...int) db.AgingName {
		n := db.AgingName{Holder: db.AgingHolder{Kind: "task", ID: 2}, Kind: kind, Value: value}
		if len(ended) > 0 {
			n.Ended = daysAgo(ended[0])
		}
		return n
	}
	open, loose := db.AgingTask{ID: 2, Placed: true}, db.AgingTask{ID: 2}
	for name, c := range map[string]struct {
		host   string
		facts  db.AgingFacts
		reason string // "" is deleted
	}{
		"named by an unfinished task":        {host: h, facts: db.AgingFacts{Tasks: []db.AgingTask{open}, Names: []db.AgingName{by("operator", "retest app.example.com")}}, reason: agingNamedBy},
		"as the second target":               {host: h, facts: db.AgingFacts{Tasks: []db.AgingTask{open}, Names: []db.AgingName{by("operator", "www.example.net และapp.example.com")}}, reason: agingNamedBy},
		"in readable form":                   {host: thai, facts: db.AgingFacts{Tasks: []db.AgingTask{open}, Names: []db.AgingName{by("operator", "ทดสอบร้านค้า.example.comอีกครั้ง")}}, reason: agingNamedBy},
		"another host":                       {host: h, facts: db.AgingFacts{Tasks: []db.AgingTask{open}, Names: []db.AgingName{by("operator", "retest www.example.net")}}},
		"by a task that ended 29 days ago":   {host: h, facts: db.AgingFacts{Names: []db.AgingName{by("operator", h, 29)}}, reason: agingNamedBy},
		"by a task that ended 30 days ago":   {host: h, facts: db.AgingFacts{Names: []db.AgingName{by("operator", h, 30)}}},
		"by the number of its task":          {host: h, facts: db.AgingFacts{Tasks: []db.AgingTask{open}, Names: []db.AgingName{by("operator", "ทำงาน 1 ซ้ำ")}}, reason: agingNamedBy},
		"by the number of a finding":         {host: h, facts: db.AgingFacts{Tasks: []db.AgingTask{open}, FindingTask: map[int64]int64{77: 1}, Names: []db.AgingName{by("operator", "retest finding #77")}}, reason: agingNamedBy},
		"a task that names nothing":          {host: h, facts: db.AgingFacts{Tasks: []db.AgingTask{loose}, Names: []db.AgingName{by("operator", "test the web shop again")}}, reason: agingUnclear},
		"a task without any text":            {host: h, facts: db.AgingFacts{Tasks: []db.AgingTask{loose}}, reason: agingUnclear},
		"nothing in its text, but a scope":   {host: h, facts: db.AgingFacts{Tasks: []db.AgingTask{open}, Names: []db.AgingName{by("operator", "test")}}},
		"another host, and no scope":         {host: h, facts: db.AgingFacts{Tasks: []db.AgingTask{loose}, Names: []db.AgingName{by("operator", "retest www.example.net")}}, reason: agingUnclear},
		"a host beside the one it names":     {host: h, facts: db.AgingFacts{Tasks: []db.AgingTask{open}, Names: []db.AgingName{by("operator", "retest www.example.com")}}, reason: agingNamedBy},
		"an open retest of an unknown place": {host: h, facts: db.AgingFacts{Names: []db.AgingName{{Holder: db.AgingHolder{Kind: "retest", ID: 9}, Kind: "text", Value: "XSS"}}}, reason: agingUnclear},
		"an open retest of a known task":     {host: h, facts: db.AgingFacts{FindingTask: map[int64]int64{9: 3}, Tasks: []db.AgingTask{done(3, 90)}, Rules: []db.AgingHostRule{domainOf(3, h)}, Names: []db.AgingName{{Holder: db.AgingHolder{Kind: "retest", ID: 9}, Kind: "task", Value: "3"}}}, reason: agingNamedBy},
		"a rule that cannot be read":         {host: h, facts: db.AgingFacts{Tasks: []db.AgingTask{open}, Names: []db.AgingName{by("fuzzy_url", "/login")}}, reason: agingUnclear},
		"a finding with an unreadable asset": {host: h, facts: db.AgingFacts{Findings: []db.AgingFinding{{ID: 5, Rules: []db.AgingHostRule{{Kind: "exact", Value: strings.Repeat("ร้าน", 30) + ".example.com"}}}}}, reason: agingUnplaced},
		"a finding in readable form":         {host: thai, facts: db.AgingFacts{Findings: []db.AgingFinding{{ID: 5, Rules: []db.AgingHostRule{{Kind: "exact", Value: "ร้านค้า.example.com"}}}}}, reason: agingFinding},
		"a finding text beside Thai":         {host: h, facts: db.AgingFacts{Findings: []db.AgingFinding{{ID: 5, Text: "พบที่app.example.comหน้าแรก"}}}, reason: agingFinding},
		"confirmed in readable form":         {host: thai, facts: db.AgingFacts{Findings: []db.AgingFinding{{ID: 5, TaskID: 1, Released: []string{"ร้านค้า.example.com"}}}}},
		"a finding on a stored Unicode URL":  {host: ace(t, "www.bücher.example.com"), facts: db.AgingFacts{Findings: []db.AgingFinding{{ID: 5, TaskID: 1, Rules: []db.AgingHostRule{{Kind: "exact", Value: "www.b%C3%BCcher.example.com"}}}}}, reason: agingFinding},
		"the same with bound traffic":        {host: ace(t, "www.bücher.example.com"), facts: db.AgingFacts{Findings: []db.AgingFinding{{ID: 5, TaskID: 1, Text: "GET https://www.b%C3%BCcher.example.com/login", Rules: []db.AgingHostRule{{Kind: "exact", Value: "www.b%C3%BCcher.example.com"}}, Bound: []string{"www.b%c3%bccher.example.com"}}}}},
		"a recorded name nobody can read":    {host: strings.Repeat("ร้าน", 30) + ".example.com", facts: db.AgingFacts{}, reason: agingUnclear},
	} {
		t.Run(name, func(t *testing.T) {
			c.facts.Tasks = append(c.facts.Tasks, done(1, 90))
			c.facts.Rules = append(c.facts.Rules, domainOf(1, "example.com"))
			p := planTrafficAging(c.facts, agingHosts(90, c.host), 7*24*time.Hour, 30*24*time.Hour, agingNow).Hosts[c.host]
			want := agingCompress // what a text names is still compressed
			if c.reason == "" {
				want = agingDelete
			}
			if p.Action != want || p.Reason != c.reason {
				t.Fatalf("%s %q %v, want %s %q", p.Action, p.Reason, p.Holders, want, c.reason)
			}
		})
	}
	// Ownership in both spellings, and a text alone gives none.
	for _, v := range []string{"ร้านค้า.example.com", thai, strings.ToUpper(thai)} {
		p := planTrafficAging(db.AgingFacts{Tasks: []db.AgingTask{done(1, 90)}, Rules: []db.AgingHostRule{domainOf(1, v)}}, agingHosts(90, thai), 0, 0, agingNow)
		if !slices.Equal(p.Hosts[thai].Tasks, []int64{1}) {
			t.Errorf("%s does not own its host", v)
		}
	}
	p := planTrafficAging(db.AgingFacts{Tasks: []db.AgingTask{open}, Names: []db.AgingName{by("operator", h)}}, agingHosts(90, h), 0, 0, agingNow)
	if p.Hosts[h].Reason != agingNoTask {
		t.Fatal(p.Hosts[h])
	}
}

// Free text never says for certain where a task works. Without a scope or an asset that a
// person gave it an unfinished task holds everything; with one, its text adds.
func TestAgingTextNeverPlacesATask(t *testing.T) {
	hosts := []string{"app.example.com", "example.net", "192.0.2.15", "198.51.100.4", "2001:db8::9", "2001:db8:0:1::9"}
	const net, all = "192.0.2.15", "192.0.2.15 198.51.100.4 2001:db8:0:1::9 2001:db8::9 app.example.com example.net"
	for text, adds := range map[string]string{
		"Retest 192.0.2.10 to 192.0.2.20 only":     net,
		"ทดสอบ 192.0.2.10 ถึง 192.0.2.20 เท่านั้น": net,
		"192.0.2.10,15,20":                         net,
		"192.0.2.1..192.0.2.20":                    net,
		"192.0.2.0 255.255.255.0":                  net,
		"1)192.0.2.10 2)192.0.2.11":                net,
		"1.192.0.2.10 2.192.0.2.11":                net,
		"192.0.1.0 until 192.0.4.0":                net,
		"192.0.0.1 - 192.255.255.254":              net,
		"192.0.0.0 - 192.31.255.255":               net,
		"192.0.0.0/255.255.0.0":                    net,
		"192.0/16":                                 net,
		"2001:db8::1 and up":                       "2001:db8:0:1::9 2001:db8::9",
		"www.example.com":                          "app.example.com",
		"ASP.NET login":                            "",
		"README.md":                                "",
		"somchai@acme-sec.com":                     "",
		"login.py, notes.zip, Socket.io, v1.2.3.4": "",
		"": "",
		"the shop, the one we did before the holidays": "",
	} {
		facts := db.AgingFacts{Tasks: []db.AgingTask{done(1, 90), {ID: 2}}, Names: []db.AgingName{{Holder: db.AgingHolder{Kind: "task", ID: 2}, Kind: "operator", Value: text}}}
		for _, h := range hosts {
			facts.Rules = append(facts.Rules, db.AgingHostRule{TaskID: 1, Kind: "exact", Value: h})
		}
		held := func() string {
			p := planTrafficAging(facts, agingHosts(90, hosts...), 0, 0, agingNow)
			if want := !facts.Tasks[1].Placed; slices.Equal(p.Unscoped, []int64{2}) != want || len(p.Unclear) != 0 {
				t.Errorf("%q: listed %v", text, p.Unscoped)
			}
			var out []string
			for h, x := range p.Hosts {
				if x.Action != agingDelete {
					out = append(out, h)
				}
			}
			return strings.Join(slices.Sorted(slices.Values(out)), " ")
		}
		if got := held(); got != all {
			t.Errorf("%q, no scope: holds %q", text, got)
		}
		facts.Tasks[1].Placed = true
		if got := held(); got != adds {
			t.Errorf("%q, with a scope: holds %q, want %q", text, got, adds)
		}
	}
}

// What places a task, in PostgreSQL. The product reads a target out of the task text and
// registers it as an asset; that is still only the text.
func TestTrafficAgingPlacedTasks(t *testing.T) {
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
	company := f.id(`INSERT INTO companies(name,nkey) VALUES('c','c') RETURNING id`)
	insert := func(q string) func(int64) { return func(task int64) { f.exec(q, task) } }
	want := map[int64]bool{}
	names := map[int64]string{}
	for name, c := range map[string]struct {
		placed bool
		set    func(task int64)
	}{
		"nothing":     {false, func(int64) {}},
		"root domain": {true, insert(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','example.com','manual')`)},
		"network":     {true, insert(`INSERT INTO task_scope(task_id,kind,net,source) VALUES($1,'cidr','192.0.2.0/28','manual')`)},
		"keyword":     {false, insert(`INSERT INTO task_scope(task_id,kind,value,source) VALUES($1,'keyword','shop','manual')`)},
		"unknown icp": {false, insert(`INSERT INTO task_scope(task_id,kind,value,source) VALUES($1,'icp','none','manual')`)},
		"empty company": {false, func(task int64) {
			f.exec(`INSERT INTO task_scope(task_id,kind,company_id,source) VALUES($1,'company',$2,'manual')`, task, company)
		}},
		"egress":                {false, insert(`INSERT INTO task_scope_egress(task_id,kind,value) VALUES($1,'domain','example.com')`)},
		"allow rule":            {false, insert(`INSERT INTO task_intercept_rules(task_id,action,kind,pattern) VALUES($1,'allow','exact_domain','example.com')`)},
		"block rule":            {false, insert(`INSERT INTO task_intercept_rules(task_id,action,kind,pattern) VALUES($1,'block','exact_domain','example.com')`)},
		"pin":                   {false, insert(`INSERT INTO target_pins(task_id,host,decided_by) VALUES($1,'example.com','admin')`)},
		"linked by the trigger": {false, func(task int64) { f.subdomain("www.example.com", task) }},
		"asset without a host": {false, func(task int64) {
			a := f.id(`INSERT INTO assets(type,app_name,task_ids) VALUES('app','x',ARRAY[$1::bigint]) RETURNING id`, task)
			f.exec(`UPDATE task_asset_links SET source='manual' WHERE asset_id=$1`, a)
		}},
	} {
		task := f.task("next", -1)
		c.set(task)
		want[task], names[task] = c.placed, name
	}
	for _, text := range []string{"ASP.NET login", "README.md", "https://www.example.com/login", "192.0.2.10 to 192.0.2.20", "http://shop.example.co.th:8080", "somchai@acme-sec.com"} {
		created, err := m.CreateTask("next", text, nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		s.seed(created, text)
		id, _ := strconv.ParseInt(created.ID, 10, 64)
		names[id], want[id] = text, false
	}
	if f.id(`SELECT count(*) FROM task_asset_links WHERE source='task'`) < 3 {
		t.Fatal("the product no longer reads a target out of the text, is the rule still needed?")
	}
	facts, err := f.pg.TrafficAgingFacts(context.Background(), time.Now().AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range facts.Tasks {
		if x.Placed != want[x.ID] {
			t.Errorf("%s: placed %v", names[x.ID], x.Placed)
		}
	}
}

// Every place that names a host, in PostgreSQL: with the name as the recorder stores it,
// with other capitals, and in the readable form of an international name.
func TestTrafficAgingNameSources(t *testing.T) {
	f := newAgingFixture(t)
	old := f.task("old", 60)
	scope := func(task int64, domain string) {
		f.exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain',$2,'manual')`, task, domain)
	}
	scope(old, "example.com")
	retested := f.task("retested", 60)
	scope(retested, "retested.example.net")
	expOf := func(task int64) int64 { return f.id(`SELECT exploration_id FROM tasks WHERE id=$1`, task) }
	conv := func() int64 { return f.id(`INSERT INTO conversations(agent_key) VALUES('x') RETURNING id`) }
	company := func(name string) int64 {
		return f.id(`INSERT INTO companies(name,nkey) VALUES($1,$1) RETURNING id`, "c "+name)
	}
	n := 0
	profile := func() string { n++; return fmt.Sprint("k", n) }
	type source struct {
		kind string
		// ends: the source stops counting when its task ended long ago.
		ends bool
		set  func(task int64, host string)
	}
	text := func(q string) func(int64, string) {
		return func(task int64, host string) { f.exec(q, task, "ตรวจ"+host+"อีกครั้ง") }
	}
	expText := func(q string) func(int64, string) {
		return func(task int64, host string) { f.exec(q, expOf(task), "retest "+host+" only") }
	}
	rule := func(kind string, pattern func(string) string) func(int64, string) {
		return func(task int64, host string) {
			f.exec(`INSERT INTO task_intercept_rules(task_id,action,kind,pattern) VALUES($1,'allow',$2,$3)`, task, kind, pattern(host))
		}
	}
	same := func(h string) string { return h }
	sources := map[string]source{
		"name":             {"task", true, text(`UPDATE tasks SET name=$2 WHERE id=$1`)},
		"description":      {"task", true, text(`UPDATE tasks SET description=$2 WHERE id=$1`)},
		"goal":             {"task", true, text(`UPDATE tasks SET goal=$2 WHERE id=$1`)},
		"exploration goal": {"task", true, expText(`UPDATE explorations SET goal=$2 WHERE id=$1`)},
		"goal node":        {"task", true, expText(`INSERT INTO exploration_nodes(exploration_id,kind,state,payload) VALUES($1,'goal','open',jsonb_build_object('text',$2::text))`)},
		"hint node":        {"task", true, expText(`INSERT INTO exploration_nodes(exploration_id,kind,state,payload) VALUES($1,'hint','active',jsonb_build_object('text',$2::text))`)},
		"constraint":       {"task", true, expText(`INSERT INTO task_constraints(exploration_id,kind,text) VALUES($1,'allow',$2)`)},
		"task message":     {"task", true, expText(`INSERT INTO activity(exploration_id,worker,kind,detail) VALUES($1,'user','user',$2)`)},
		"credential": {"task", true, func(task int64, h string) {
			f.exec(`INSERT INTO task_credentials(task_id,domain,username) VALUES($1,$2,'u')`, task, h)
		}},
		"coverage": {"task", true, text(`INSERT INTO coverage_ledger(task_id,surface,risk_area,outcome) VALUES($1,$2,'x','needs_follow_up')`)},
		"frontier": {"task", true, text(`INSERT INTO coverage_frontier(task_id,surface,risk_area) VALUES($1,$2,'x')`)},
		"approval request": {"task", true, func(task int64, h string) {
			f.exec(`INSERT INTO intercept_pending(task_id,tool_name,tool_input,status) VALUES($1::bigint::text,'Bash',jsonb_build_object('command',$2::text),'allowed')`, task, "curl https://"+h+"/")
		}},
		"egress": {"task", true, func(task int64, h string) {
			f.exec(`INSERT INTO task_scope_egress(task_id,kind,value) VALUES($1,'domain',$2)`, task, h)
		}},
		"fuzzy domain": {"task", true, rule("fuzzy_domain", func(h string) string { l, _, _ := strings.Cut(h, "."); return l })},
		"fuzzy url":    {"task", true, rule("fuzzy_url", func(h string) string { return h + "/admin" })},
		"exact domain": {"task", true, rule("exact_domain", same)},
		"exact url":    {"task", true, rule("exact_url", func(h string) string { return "https://" + h + ":8443/x" })},
		"task pin":     {"task", true, func(task int64, h string) { f.exec(`INSERT INTO target_pins(task_id,host) VALUES($1,$2)`, task, h) }},
		"company scope": {"task", true, func(task int64, h string) {
			c := company(h)
			f.exec(`INSERT INTO company_scope(company_id,kind,domain,raw) VALUES($1,'domain',$2,'x')`, c, h)
			f.exec(`UPDATE tasks SET company_id=$2 WHERE id=$1`, task, c)
		}},
		"company asset": {"task", true, func(task int64, h string) {
			c := company("a " + h)
			f.exec(`INSERT INTO assets(type,domain,company_id) VALUES('subdomain',$1,$2)`, h, c)
			f.exec(`INSERT INTO task_scope(task_id,kind,company_id) VALUES($1,'company',$2)`, task, c)
		}},
		"icp asset": {"task", true, func(task int64, h string) {
			icp := profile()
			f.exec(`INSERT INTO assets(type,domain,icp) VALUES('subdomain',$1,$2)`, h, "ICP No. "+icp)
			f.exec(`INSERT INTO task_scope(task_id,kind,value) VALUES($1,'icp',$2)`, task, db.NormalizeICP("ICP No. "+icp))
		}},
		"side question": {"task", true, func(task int64, h string) {
			k := profile()
			f.exec(`INSERT INTO side_question_sessions(session_key,task_id,exploration_id,run_id,version,snapshot) VALUES($1,$2,$3,1,1,'{}')`, k, task, expOf(task))
			f.exec(`INSERT INTO side_question_requests(id,session_key,generation,client_id,question,status,model,snapshot_at) VALUES($1,$1,1,'c',$2,'completed','{}',now())`, k, "what about "+h)
		}},
		"chat message": {"chat", true, func(_ int64, h string) {
			f.exec(`INSERT INTO conversation_activities(conversation_id,worker,kind,detail) VALUES($1,'user','user',$2)`, conv(), "ดู"+h+"หน่อย")
		}},
		"chat approval": {"chat", true, func(_ int64, h string) {
			f.exec(`INSERT INTO intercept_pending(conversation_id,tool_name,tool_input,status) VALUES($1,'Bash',jsonb_build_object('command',$2::text),'pending')`, conv(), "curl "+h)
		}},
		"chat pin": {"chat", false, func(_ int64, h string) {
			f.exec(`INSERT INTO target_pins(conversation_id,host) VALUES($1,$2)`, conv(), h)
		}},
		"retest": {"retest", true, func(_ int64, h string) {
			x := f.finding(retested, `[]`)
			f.exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,position) SELECT $1,'any',0`, x)
			f.exec(`INSERT INTO finding_retests(finding_id,notes,snapshot) VALUES($1,$2,'{}')`, x, "again on "+h)
		}},
		"trigger": {"trigger", false, func(_ int64, h string) {
			f.exec(`INSERT INTO agent_triggers(agent_key,interval_message) VALUES($1,$2)`, profile(), "check "+h)
		}},
		"rewrite rule": {"rule", false, func(_ int64, h string) {
			f.exec(`INSERT INTO traffic_rewrite_rules(name,enabled,phase,matchers,actions) VALUES('r',true,'request',jsonb_build_object('host',$1::text),'{}')`, h)
		}},
	}
	f.exec(`INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len) VALUES('any','any',0,'https://example.com/','GET',200,'','','','',0,0)`)

	type want struct {
		source, spelling string
		src              source
	}
	wants := map[string]want{}
	age := time.Now().AddDate(0, 0, -60).Unix()
	recorded := []traffic.AgingHost{{Host: "free.example.com", Newest: age}, {Host: "retested.example.net", Newest: age}}
	for i, name := range slices.Sorted(maps.Keys(sources)) {
		letters := string(rune('a'+i/26)) + string(rune('a'+i%26))
		plain, inter := "host"+letters+".example", "ร้าน"+letters+".example" // each a domain of its own
		for _, c := range [][3]string{{"as recorded", plain, strings.ToUpper(plain)}, {"readable", ace(t, inter), inter}, {"punycode", ace(t, "x"+inter), ace(t, "x"+inter)}} {
			src := sources[name]
			task := old
			scope(old, c[1])
			if src.kind == "task" {
				task = f.task("next", -1)
				scope(task, "example.org") // or it would hold everything
			}
			src.set(task, c[2])
			wants[c[1]] = want{name, c[0], src}
			recorded = append(recorded, traffic.AgingHost{Host: c[1], Newest: age})
		}
	}
	plan := func() agingPlan {
		facts, err := f.pg.TrafficAgingFacts(context.Background(), time.Now().AddDate(0, 0, -30))
		if err != nil {
			t.Fatal(err)
		}
		return planTrafficAging(facts, recorded, 7*24*time.Hour, 30*24*time.Hour, time.Now())
	}
	p := plan()
	if len(p.Unscoped)+len(p.Unclear)+len(p.Unplaced) != 0 || p.Hosts["free.example.com"].Action != agingDelete {
		t.Fatalf("%v %v %v %+v", p.Unscoped, p.Unclear, p.Unplaced, p.Hosts["free.example.com"])
	}
	for host, w := range wants {
		got := p.Hosts[host]
		held := got.Reason == agingActive || got.Reason == agingNamedBy && slices.ContainsFunc(got.Holders, func(h db.AgingHolder) bool { return h.Kind == w.src.kind })
		if got.Action == agingDelete || !held {
			t.Errorf("%s, %s: %s %s %v", w.source, w.spelling, got.Action, got.Reason, got.Holders)
		}
	}
	// The same 60 days later: only what has no end still holds.
	for _, q := range []string{`UPDATE tasks SET status='done', completed_at=now()-interval '60 days'`,
		`UPDATE conversation_activities SET created_at=now()-interval '60 days'`, `UPDATE conversations SET updated_at=now()-interval '60 days'`,
		`UPDATE intercept_pending SET created_at=now()-interval '60 days'`, `UPDATE side_question_requests SET created_at=now()-interval '60 days'`,
		`UPDATE finding_retests SET status='completed', finished_at=now()-interval '60 days'`} {
		f.exec(q)
	}
	p = plan()
	for host, w := range wants {
		if got := p.Hosts[host]; (got.Action == agingDelete) != w.src.ends {
			t.Errorf("after the end: %s, %s: %s %s %v", w.source, w.spelling, got.Action, got.Reason, got.Holders)
		}
	}
}
