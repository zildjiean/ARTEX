package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestNamedParams(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]string{
		"the q parameter is reflected":             {"q"},
		"the `next` query parameter":               {"next"},
		"XSS in the name field on /profile":        {"name"},
		"parameter q of the search":                {"q"},
		"vulnerable parameter id":                  {"id"},
		"query parameter id":                       {"id"},
		"the search parameter q":                   {"q"},
		"the POST parameter 'id'":                  {"id"},
		"the url parameter is fetched":             {"url"},
		"the text field on /a, the url field on /": {"text", "url"},
		"the 'to' field":                           {"to"},
		"param=to and parameter: \"from\"":         {"to", "from"},
		"the user[] field":                         {"user"},
		"ช่อง name บน /profile ถูกเก็บ":            {"name"},
		"ในช่องemail":                              {"email"},
		"ช่อง \"ชื่อเล่น\" ในหน้าโปรไฟล์":          {"ชื่อเล่น"},
		"ช่อง “ชื่อเล่น”":                          {"ชื่อเล่น"},
		"ฟิลด์ชื่อ email":                          {"email"},
		"parameter ชื่อ q":                         {"q"},
		"ผ่าน parameter q ที่หน้า /search":         {"q"},
		"พารามิเตอร์ 'next' ของ /login":            {"next"},
		"พารามิเตอร์ที่ชื่อว่า next":               {"next"},
		"พารามิเตอร์ (sort)":                       {"sort"},
		"พารามิเตอร์ query q":                      {"q"},
		"ตัวแปร user_id และอินพุต note":            {"user_id", "note"},
		"ช่อง First name, ช่อง Last name":          {"first_name", "last_name"},
		"the first name field":                     {"first_name"},
		"header X-Forwarded-Host ถูกเชื่อ":         {"x-forwarded-host"},
		"the Host header is trusted":               {"host"},
		"cookie session ไม่หมดอายุ":                {"session"},
		"คุกกี้ cart_id":                           {"cart_id"},
		"ช่อง note, header X-Test":                 {"note"},
		"พบช่องโหว่ XSS":                           nil,
		"ช่องโหว่ในช่องค้นหา":                      nil,
		"ช่องทาง email":                            nil,
		"ช่องค้นหาของหน้า search":                  nil,
		"ตัวแปรสภาพแวดล้อม PATH":                   nil,
		"Cookie: session=abc":                      nil,
		"curl -H 'Cookie: session=abc'":            nil,
		"with the Authorization header":            nil,
		"in the field for the city":                nil,
		"this parameter is not checked":            nil,
		"the field\noutput of the tool":            nil,
		"the last\nfield is empty":                 nil,
		"two parameters are merged, fieldwork too": nil,
	} {
		if got := namedParams(text, -1); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// The fingerprint drops a report, so two parameters of one page must not look alike, and
// one parameter in other words must.
func TestFingerprintReadsTheParameterBesideItsWord(t *testing.T) {
	t.Parallel()
	fp := func(name, summary string) string {
		return FindingFingerprint(db.RecordFindingInput{VulnClass: "XSS", AssetIDs: []int64{7}, Name: name, Summary: summary, Evidence: "output"})
	}
	for _, tc := range [][2][2]string{
		{{"Stored XSS in the name field", "The name field on /profile is stored"}, {"Stored XSS in the email field", "The email field on /profile is stored"}},
		{{"XSS", "GET /search reflects the q parameter in the page"}, {"XSS", "GET /search reflects the sort parameter in the page"}},
		{{"XSS", "the 'to' field of /send"}, {"XSS", "the 'from' field of /send"}},
	} {
		if a, b := fp(tc[0][0], tc[0][1]), fp(tc[1][0], tc[1][1]); a == "" || a == b {
			t.Errorf("%q and %q: %q and %q", tc[0], tc[1], a, b)
		}
	}
	a, b := fp("Reflected XSS", "the q parameter on /search is reflected"), fp("XSS in the search", "GET /search?q=1 runs script")
	if a == "" || a != b {
		t.Errorf("one parameter in two forms: %q and %q", a, b)
	}
	// No parameter and no path: nothing to compare. The next word is not a name.
	if got := fp("Search page defect", "the first field"); got != "" {
		t.Error(got)
	}
}

// pageTriage answers every question the same way and keeps it.
type pageTriage struct {
	same   bool
	conf   float64
	err    error
	asked  []TriageCandidate
	first  []TriageCandidate // the first one offered in each question
	offers []int
}

func (p *pageTriage) Duplicate(_ context.Context, cand TriageCandidate, existing []TriageCandidate) (DuplicateAnswer, error) {
	p.asked, p.first, p.offers = append(p.asked, cand), append(p.first, existing[0]), append(p.offers, len(existing))
	if !p.same {
		return DuplicateAnswer{Confidence: p.conf}, p.err
	}
	return DuplicateAnswer{DuplicateOf: existing[0].FindingID, Confidence: p.conf}, p.err
}

type onePage struct {
	*pictureTestRun
	ts    *ToolSet
	asset int64
}

// newPage is a task with one asset and a decision model, nil for none.
func newPage(t *testing.T, model TriageClient) *onePage {
	t.Helper()
	d, task := newPictureTask(t, true)
	p := &onePage{pictureTestRun: &pictureTestRun{t: t, d: d, taskID: task.ID, expID: task.ExplorationID}, ts: NewToolSet(d.Exploration(task.ExplorationID), "worker")}
	p.ts.SetTaskID(task.ID)
	p.ts.SetTriageClient(model)
	p.report = p.ts.addFinding()
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids) VALUES('subdomain',$1,'example.com',ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("page%d.example.com", task.ID), task.ID).Scan(&p.asset); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, p.asset) })
	return p
}

func (p *onePage) say(class, name, summary string) actool.Result {
	p.t.Helper()
	return p.call(class, name, summary, map[string]any{"force_register": false, "asset_ids": []int64{p.asset}})
}

// Two names on one page. The model decides, and without a clear answer both are stored.
func TestOnePageAsksTheModel(t *testing.T) {
	for _, tc := range []struct{ class, name1, s1, name2, s2 string }{
		// The ten pairs of QA, but for those with a parameter on both sides.
		{"XSS", "Stored XSS ในช่องค้นหา", "ช่องค้นหาบน /profile", "Stored XSS ในช่องความคิดเห็น", "ช่องความคิดเห็นบน /profile"},
		{"XSS", "Stored XSS ในช่องค้นหา", "ช่องค้นหาบน /profile", "Stored XSS in the comment box", "the comment box on /profile"},
		{"XSS", "Stored XSS", "script runs on /profile", "Stored XSS in the comment", "the comment on /profile"},
		{"XSS", "Stored XSS in the comment form", "the comment form on /profile", "Stored XSS in the comment list", "the comment list on /profile"},
		{"XSS", "Stored XSS ในชื่อสินค้า", "ชื่อสินค้าบน /product", "Stored XSS ในรายละเอียดสินค้า", "รายละเอียดสินค้าบน /product"},
		{"XSS", "Stored XSS ในความคิดเห็นสินค้า", "ความคิดเห็นสินค้าบน /product", "Stored XSS ในคะแนนสินค้า", "คะแนนสินค้าบน /product"},
		{"XSS", "Stored XSS in the avatar", "the avatar on /profile", "Stored XSS in the comment", "the comment on /profile"},
		{"XSS", "Stored XSS ในเมนูหลัก", "เมนูหลักบน /profile", "Stored XSS ในหน้าติดต่อ", "ข้อความติดต่อบน /profile"},
		// One has a parameter, the other none.
		{"XSS", "Stored XSS ในช่องค้นหา", "ช่องค้นหาบน /profile", "Stored XSS in the search field", "the search field on /profile"},
		{"SQL Injection", "SQL injection in the id parameter", "the id parameter of /orders", "SQL injection ที่ /orders", "GET /orders แก้คำสั่ง SQL ได้"},
		// The same name says no place, and the summaries differ.
		{"XSS", "พบช่องโหว่ Stored XSS", "ชื่อเล่นบน /profile", "พบช่องโหว่ Stored XSS", "ที่อยู่บน /profile"},
		// The parameter is the one of the page.
		{"XSS", "Stored XSS in the review", "GET /product?id=5 runs it", "Stored XSS in the question", "GET /product?id=5 runs it"},
		// Another class than XSS.
		{"IDOR", "IDOR อ่านคำสั่งซื้อ", "GET /orders ของคนอื่น", "IDOR ลบคำสั่งซื้อ", "DELETE /orders ของคนอื่น"},
		// The parameter stands only in the address: two operations on one order.
		{"IDOR", "IDOR in order view", "GET /orders?id=1 reads another user's order", "IDOR in order cancellation", "POST /orders?id=1 cancels another user's order"},
		{"IDOR", "IDOR in order cancellation", "POST /orders?id=1 action cancel", "IDOR in order refund", "POST /orders?id=1 action refund"},
		{"IDOR", "IDOR ยกเลิกคำสั่งซื้อ", "POST /orders?id=1", "IDOR คืนเงินคำสั่งซื้อ", "POST /orders?id=1"},
		{"IDOR", "IDOR", "POST /orders?id=1 cancels an order", "IDOR", "POST /orders?id=1 refunds an order"},
		{"IDOR", "IDOR: cancel through the id parameter", "POST /orders?id=1", "IDOR: refund through the id parameter", "POST /orders?id=1"},
		// Another method or action is never certain, also under one name.
		{"IDOR", "IDOR in orders", "GET /orders?id=1 is not checked", "IDOR in orders", "POST /orders?id=1 is not checked"},
		{"IDOR", "IDOR in orders", "DELETE https://example.com/orders is not checked", "IDOR in orders", "/orders takes a PUT request of anyone"},
		{"IDOR", "IDOR in orders", "POST /orders?id=1&action=cancel", "IDOR in orders", "POST /orders?id=1&action=refund"},
		{"SQL Injection", "SQLi in the id parameter", "GET /orders?id=1", "SQLi in the id parameter", "POST /orders?id=1"},
		{"XSS", "Stored XSS in the comment", "GET /profile shows it", "Stored XSS in the comment", "POST /profile returns it"},
		// Names of two things with one parameter, or two parameters in one address.
		{"XSS", "Reflected XSS ในพารามิเตอร์ q", "พารามิเตอร์ q บน /search สะท้อนค่า", "Stored XSS in the history", "GET /search?q=1 shows it"},
		{"XSS", "Reflected XSS ในพารามิเตอร์ q", "พารามิเตอร์ q บน /search สะท้อนค่า", "XSS ในหน้าค้นหา", "GET /search?q=1 รันสคริปต์"},
		{"XSS", "XSS in the q parameter", "GET /search?q=1&lang=en", "XSS in the lang parameter", "GET /search?q=1&lang=en"},
		{"SQL Injection", "SQLi in the search", "GET /search?q=1", "Confirmed again", "GET /search?q=2"},
	} {
		for _, m := range []struct {
			name  string
			model *pageTriage
			want  int
		}{
			{"different", &pageTriage{conf: 0.9}, 2},
			{"same", &pageTriage{same: true, conf: 0.9}, 1},
			{"not sure", &pageTriage{same: true, conf: 0.3}, 2},
			{"error", &pageTriage{same: true, conf: 0.9, err: errors.New("down")}, 2},
			{"absent", nil, 2},
		} {
			var p *onePage
			if m.model == nil {
				p = newPage(t, nil)
			} else {
				p = newPage(t, m.model)
			}
			id, _ := p.stored(p.say(tc.class, tc.name1, tc.s1))
			res := p.say(tc.class, tc.name2, tc.s2)
			if got := p.findings(); got != m.want {
				t.Errorf("%s: %q and %q: %d findings, want %d\n%s", m.name, tc.name1, tc.name2, got, m.want, firstLine(res.Flatten(), 200))
			}
			if m.model == nil {
				continue
			}
			if len(m.model.asked) != 1 || m.model.first[0].FindingID != id || m.model.asked[0].Name != tc.name2 || m.model.first[0].Name != tc.name1 {
				t.Fatalf("%s: %q: asked %+v about %+v", m.name, tc.name2, m.model.asked, m.model.first)
			}
			if !strings.Contains(m.model.asked[0].Place, "path /") || !strings.Contains(m.model.first[0].Place, "path /") {
				t.Errorf("no place in the question: %+v %+v", m.model.asked[0], m.model.first[0])
			}
		}
	}
}

// What is certain is decided without a question, whatever the model would say.
func TestOnePageCertain(t *testing.T) {
	for _, tc := range []struct {
		class, name1, s1 string
		name2, s2        string
	}{
		{"XSS", "Stored XSS ในช่องค้นหา", "ช่องค้นหาบน /profile", "stored xss ใน“ช่องค้นหา”", "สคริปต์ทำงานที่ /profile"},
		{"XSS", "Stored XSS ในช่องค้นหา", "ช่องค้นหาบน /profile", "Stored XSS ในช่อง \"ค้นหา\"", "สคริปต์ทำงานที่ /profile"},
		{"XSS", "Stored XSS in the avatar", "the avatar on /profile", "  Stored XSS: in the 'Avatar'!", "script runs on /profile"},
		{"IDOR", "IDOR อ่านคำสั่งซื้อ", "GET /orders ของคนอื่น", "IDOR อ่านคำสั่งซื้อ", "/orders ไม่ตรวจเจ้าของ"},
		{"XSS", "Stored XSS ในช่อง name", "ช่อง name บน /profile ถูกเก็บ", "พบช่องโหว่ Stored XSS", "พารามิเตอร์ name ของ /profile ไม่ถูกกรอง"},
		{"XSS", "Stored XSS ในช่อง name", "ช่อง name บน /profile ถูกเก็บ", "Stored XSS in the name field", "The name field on /profile is stored"},
		{"XSS", "Reflected XSS", "the q parameter on /search is reflected", "Reflected XSS", "GET /search?q=1 runs script"},
		// One parameter, one method, nearly the same name.
		{"SQL Injection", "SQLi in the search", "GET /search?q=1", "SQL injection in search (confirmed)", "GET /search?q=2 again"},
		{"SQL Injection", "SQL injection in the id parameter", "GET /orders?id=1", "SQLi: id parameter", "GET /orders?id=2 is injectable"},
		{"SQL Injection", "SQL injection", "GET /orders?id=1", "SQLi", "GET /orders?id=2 is injectable"},
		{"IDOR", "IDOR in order view", "GET /orders?id=1", "Re-verified IDOR in the order view", "curl https://example.com/orders?id=2"},
		{"IDOR", "IDOR in orders", "POST /orders?id=1&action=cancel", "IDOR in orders", "POST /orders?id=7&action=cancel again"},
	} {
		model := &pageTriage{conf: 0.9}
		p := newPage(t, model)
		id, _ := p.stored(p.say(tc.class, tc.name1, tc.s1))
		p.repeated(p.say(tc.class, tc.name2, tc.s2), id)
		if len(model.asked) != 0 {
			t.Errorf("%q: asked about a certain repeat", tc.name2)
		}
	}
	// Two parameters are two findings also without a model.
	for _, tc := range [][4]string{
		{"Stored XSS ในช่อง name", "ช่อง name บน /profile ถูกเก็บ", "Stored XSS ในช่อง email", "ช่อง email บน /profile ถูกเก็บ"},
		{"Stored XSS", "ช่อง First name ที่ /profile", "Stored XSS", "ช่อง Last name ที่ /profile"},
		{"Stored XSS in the first name field", "stored on /profile", "Stored XSS in the last name field", "stored on /profile"},
		{"XSS ผ่าน header X-Forwarded-Host", "หน้า /login", "XSS ผ่าน header Referer", "หน้า /login"},
	} {
		p := newPage(t, nil)
		p.stored(p.say("XSS", tc[0], tc[1]))
		if p.stored(p.say("XSS", tc[2], tc[3])); p.findings() != 2 {
			t.Error(tc)
		}
	}
}

// A refused asset id and a name of a missing header are no way around the question.
func TestSystemicRepeatNeedsTheSameHeader(t *testing.T) {
	t.Parallel()
	in := func(name string) db.RecordFindingInput {
		return db.RecordFindingInput{VulnClass: "misconfiguration", Name: name, Summary: "https://example.com/login", DroppedAssetIDs: []int64{9}}
	}
	if !certainRepeat(in("Missing HSTS header"), in("HSTS is not set")) || certainRepeat(in("Missing HSTS header"), in("Missing CSP header")) {
		t.Error("a missing header is one finding, two headers are two")
	}
}

// The rule for pictures compares before the question: another method is not completed.
func TestAnotherMethodCompletesNothing(t *testing.T) {
	for _, forced := range []bool{false, true} {
		p := newPage(t, nil)
		for _, method := range []string{"GET", "POST"} {
			p.stored(p.call("XSS", "Stored XSS in the comment", "the comment on the profile page", map[string]any{
				"force_register": forced, "asset_ids": []int64{p.asset}, "evidence": method + " /profile"}))
		}
		if p.findings() != 2 {
			t.Error(forced, p.findings())
		}
	}
}

// A report asks at most once, and the same question is not asked again in a run.
func TestOnePageQuestions(t *testing.T) {
	model := &pageTriage{same: true, conf: 0.9}
	p := newPage(t, model)
	p.say("XSS", "Stored XSS in the avatar", "the avatar on /profile")
	for range 3 {
		p.say("XSS", "Stored XSS in the comment", "the comment on /profile")
	}
	if len(model.asked) != 1 || p.findings() != 1 {
		t.Fatal(len(model.asked), p.findings())
	}
	// Stored as another one, its repeat is certain.
	model.same = false
	p.say("XSS", "Stored XSS in the signature", "the signature on /profile")
	p.say("XSS", "Stored XSS in the signature", "the signature on /profile")
	if len(model.asked) != 2 || p.findings() != 2 {
		t.Fatal(len(model.asked), p.findings())
	}
	// The findings of the page come first in the question, also behind many newer ones.
	for i := range triageMaxExisting + 2 {
		p.call("XSS", fmt.Sprintf("XSS %c", 'A'+i), fmt.Sprintf("GET /other%d", i), map[string]any{"asset_ids": []int64{p.asset}})
	}
	n := len(model.asked)
	p.say("XSS", "Stored XSS in the footer", "the footer on /profile")
	if len(model.asked) != n+1 || model.offers[n] != triageMaxExisting || model.first[n].Name != "Stored XSS in the signature" {
		t.Fatalf("%d questions, %d offered, first %q", len(model.asked)-n, model.offers[n], model.first[n].Name)
	}
}
