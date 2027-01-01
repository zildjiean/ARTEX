package agent

import (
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

// Two defects of one page stay apart and one in other words stays one, in Thai and English.
func TestFindingsOfOnePage(t *testing.T) {
	r := browserRun(t)
	n := 0
	report := func(t *testing.T, asset int64, name, summary string) actool.Result {
		return r.call("XSS", name, summary, map[string]any{"force_register": false, "asset_ids": []int64{asset}})
	}
	for _, tc := range []struct {
		one       bool
		name1, s1 string
		name2, s2 string
	}{
		{false, "Stored XSS ในช่อง name", "ช่อง name บน /profile ถูกเก็บ", "Stored XSS ในช่อง email", "ช่อง email บน /profile ถูกเก็บ"},
		{false, "Stored XSS", "ฟิลด์ชื่อ 'name' ที่ /profile", "Stored XSS", "ฟิลด์ชื่อ 'email' ที่ /profile"},
		{false, "Stored XSS", "ช่อง First name ที่ /profile", "Stored XSS", "ช่อง Last name ที่ /profile"},
		{false, "Stored XSS in the first name field", "stored on /profile", "Stored XSS in the last name field", "stored on /profile"},
		{false, "XSS ผ่าน header X-Forwarded-Host", "หน้า /login", "XSS ผ่าน header Referer", "หน้า /login"},
		// No parameter to read: the names tell.
		{false, "Stored XSS ในช่องค้นหา", "หน้า /profile เก็บสคริปต์", "Stored XSS ในช่องความคิดเห็น", "หน้า /profile เก็บสคริปต์"},
		{false, "Stored XSS ในช่องที่อยู่", "หน้า /profile เก็บสคริปต์", "Stored XSS ในช่องชื่อเล่น", "หน้า /profile เก็บสคริปต์"},
		{false, "Stored XSS ตอนอัปโหลดรูปภาพ", "หน้า /profile เก็บสคริปต์", "Stored XSS ตอนอัปโหลดเอกสาร", "หน้า /profile เก็บสคริปต์"},
		{false, "Stored XSS in the avatar", "/profile stores it", "Stored XSS in the comment", "/profile stores it"},

		{true, "Stored XSS ในช่อง name", "ช่อง name บน /profile ถูกเก็บ", "พบช่องโหว่ Stored XSS", "พารามิเตอร์ name ของ /profile ไม่ถูกกรอง"},
		{true, "Stored XSS ในช่อง name", "ช่อง name บน /profile ถูกเก็บ", "Stored XSS in the name field", "The name field on /profile is stored"},
		{true, "Reflected XSS ในพารามิเตอร์ q", "พารามิเตอร์ q บน /search สะท้อนค่า", "XSS ในหน้าค้นหา", "GET /search?q=1 รันสคริปต์"},
		{true, "Stored XSS ในช่องค้นหา", "หน้า /profile เก็บสคริปต์", "พบ XSS ที่ช่องค้นหาสินค้า", "สคริปต์ทำงานที่ /profile"},
		{true, "IDOR อ่านคำสั่งซื้อของผู้อื่น", "เปลี่ยนเลขที่ /orders แล้วอ่านได้", "IDOR ดูข้อมูลคำสั่งซื้อผู้ใช้อื่น", "/orders ไม่ตรวจเจ้าของ"},
		{true, "Stored XSS in the avatar", "/profile stores it", "Persistent XSS via avatar upload", "script runs on /profile"},
		{true, "Stored XSS on the profile page", "/profile stores it", "Stored XSS in comments", "script runs on /profile"},
		{true, "Stored XSS ในช่องค้นหา", "หน้า /profile เก็บสคริปต์", "Stored XSS", "สคริปต์ทำงานที่ /profile"},
	} {
		n++
		var asset int64
		if err := r.d.QueryRow(`INSERT INTO assets(type,domain,root_domain,task_ids) VALUES('subdomain',$1,'example.com',ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("page%d.example.com", n), r.taskID).Scan(&asset); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = r.d.Exec(`DELETE FROM assets WHERE id=$1`, asset) })
		id, _ := r.stored(report(t, asset, tc.name1, tc.s1))
		res := report(t, asset, tc.name2, tc.s2)
		if matched := strings.HasPrefix(res.Flatten(), fmt.Sprintf("finding matched existing finding_id %d ", id)); matched != tc.one {
			t.Errorf("%q and %q: one finding = %v, want %v\n%s", tc.name1, tc.name2, matched, tc.one, firstLine(res.Flatten(), 200))
		}
	}
}
