package server

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	shopURL = "https://shop.example.com" // the target in the texts below
	docsURL = "https://docs.example.org" // excluded
)

func fill(pattern string, pairs ...string) string {
	return strings.NewReplacer(append(pairs, "{D}", docsURL, "{S}", shopURL)...).Replace(pattern)
}

// rootText returns the target that the form fills in and that the text does not exclude:
// "" when there is none.
func rootText(text string, rules ...ruleTarget) string {
	r := readText(text, rules)
	target := r.shown(rules)
	if target == "" || r.excludes(hostOf(target), nil) {
		return ""
	}
	return target
}

// warned reports that got is the only host of the text and that its lines stand beside it:
// then it may be filled in although the text excludes it.
func warned(text, got string, rules ...ruleTarget) bool {
	host := hostOf(got)
	notes, _ := textNotes(text, host)
	return host != "" && readText(text, rules).only() == host && len(notes) > 0
}

func rootOf(text string) string {
	scheme, host, port, ok := parseTarget(rootText(text))
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s://%s:%d", scheme, host, port)
}

// Texts of the QA reports and further ones, with the root each must give. ""
// means no root: the safe answer to a text that restricts something and labels
// no target.
func TestStartRootTexts(t *testing.T) {
	raw, err := os.ReadFile("testdata/start_texts.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ ID, Text, Root string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if got := rootOf(c.Text); got != c.Root {
			t.Errorf("%s %.200q: root %q, want %q", c.ID, c.Text, got, c.Root)
		}
	}
}

// The clear cases: the form fills the target in.
func TestClearTargetIsTheRoot(t *testing.T) {
	for _, text := range []string{
		"{S}", "shop.example.com", "Test {S}", "Find SQL injection in {S}", "ช่วยทดสอบเว็บ {S} ให้หน่อย", "请测试 {S} 的登录",
		"Target: {S}", "Targets: {S}", "Target {S}", "เป้าหมาย: {S}", "เป้าหมาย {S}", "เป้าหมายคือ {S}", "目标：{S}", "测试范围：{S}", "Scope: {S}", "ขอบเขต: {S}",
		"**Target:** {S}", "- Target: {S}", "## Target\n{S}", "[Targets]\n- {S}", "**เป้าหมาย / Scope**\n- {S}", "| เป้าหมาย | {S} |", "Target (production): {S}", "Target: [{S}]({S})",
		"เป้าหมาย: ร้านค้า ({S})", "เป้าหมาย: ร้านค้า\nURL: {S}",
		"เป้าหมาย: {S}\nยกเว้น: {D}", "ยกเว้น: {D}\nเป้าหมาย: {S}", "Target: {S}\nExcept: {D}", "Target: {S}\nOut of scope:\n- {D}\n- mail.example.org", "Out of scope:\n- {D}\n\nTarget: {S}",
		"目标：{S}\n排除：{D}", "Target: {S}\nDo not test {D}", "## Target\n- {S}\n## Out of scope\n- {D}", "Target: {S}\nNo DoS\nOut of scope: {D}", "Yearly test of the shop.\n\nTarget: {S}\n\nReport in English.\n\nExclude: {D}",
		"Target: {S}, not /admin", "Target: {S} (except /pay and /cart)", "เป้าหมาย: {S} ยกเว้น /admin", "Target: {S}\nDo not test {S}/admin",
		"Target: {S} (other assets found during the recon are out of scope, do not test them)", "Target: {S}. Do not test other hosts.", "目标：{S}（其他资产不在范围内，禁止测试）",
		"Target: {S}, no denial of service", "Target: {S}. Do not delete data.", "Target: {S}\nDo not leave the scope", "เป้าหมาย: {S}\nห้ามทดสอบนอกขอบเขต",
		"Contact soc@example.org. Test {S}",
	} {
		asGoal(fill(text), func(text string) {
			if got := rootOf(text); got != shopURL+":443" {
				t.Errorf("%q: root %q", text, got)
			}
		})
	}
	for text, want := range map[string]string{
		"Target: http://192.0.2.10:8080/app":                                "http://192.0.2.10:8080",
		"เป้าหมาย: <https://www.shop.example.com:8443/a?b=1> และ subdomain": "https://www.shop.example.com:8443",
	} {
		if got := rootOf(fill(text)); got != want {
			t.Errorf("%q: root %q, want %q", text, got, want)
		}
	}
}

// A heading in bold or brackets starts the list below it, and says nothing about the one above.
func TestWrappedHeadings(t *testing.T) {
	for _, h := range [][2]string{{"**Targets**", "**Exclusions**"}, {"[Target list]", "[Do not test]"}, {"**Scope**", "**Out-of-scope systems**"}, {"[รายการเป้าหมาย]", "[ไม่อยู่ในขอบเขต]"}} {
		for _, list := range []string{"- {S}\n- https://203.0.113.10/login (back office)", "{S}\nback office: https://203.0.113.10/login", "- {S}"} {
			for _, no := range []string{"- {D}/login", "{D}/login"} {
				text := fill(h[0] + "\n" + list + "\n\n" + h[1] + "\n" + no + "\n\n**Rules**\n- No denial of service.")
				if got := rootOf(text); got != "" && got != shopURL+":443" {
					t.Errorf("%q: root %q", text, got)
				}
				if r := readText(text, nil); !r.excludes("docs.example.org", nil) || r.excludes("shop.example.com", nil) {
					t.Errorf("%q: the lists are mixed up", text)
				}
			}
		}
	}
	if got := rootOf(fill("- {S}\n- {D}\n**are out of scope**")); got != "" {
		t.Errorf("a line about the hosts above it: root %q", got)
	}
}

// The first line of a long goal made from a template, with the ways to fill it in. The
// callback hosts and the hosts further down are never the root.
func TestTemplateGoalKeepsItsTarget(t *testing.T) {
	rest := " OOB callback domain ที่อนุมัติ: oast.pro, oast.live, oast.site. ภาษารายงาน: อังกฤษ. บัญชีทดสอบ: <มี หรือ ไม่มี>.\n" +
		"ข้อห้าม: ห้าม DoS/DDoS หรือโหลดหนักจนระบบช้า ห้ามแก้ไขหรือลบข้อมูลของผู้ใช้จริง\n\nวิธีทำงาน:\n1. ใช้ https://crt.sh และ https://web.archive.org หา subdomain\n2. ห้ามใช้ข้อมูลจาก https://docs.example.org\n" +
		"- ถ้าเจอ host ของผู้อื่น ห้ามทดสอบ ให้จดไว้\n\nOut of scope:\n- mail.example.org\n- *.example.net\n"
	for addr, want := range map[string]string{
		"https://www.shop.example.com/": "https://www.shop.example.com:443", "https://shop.example.com": "https://shop.example.com:443", "https://shop.example.com:8443/": "https://shop.example.com:8443",
		"http://shop.example.com/app/login.php?x=1": "http://shop.example.com:80", "https://192.0.2.10/": "https://192.0.2.10:443", "www.shop.example.com": "https://www.shop.example.com:443",
		"<https://www.shop.example.com/>":                                "https://www.shop.example.com:443",
		"[https://www.shop.example.com/](https://www.shop.example.com/)": "https://www.shop.example.com:443", "`https://www.shop.example.com/`": "https://www.shop.example.com:443",
		"[https://a.example.com/](https://b.example.com/)":  "",
		"https://a.example.com/ และ https://b.example.com/": "", "https://a.example.com/, https://b.example.com/": "", // the person picks one
	} {
		for _, head := range []string{
			"เป้าหมาย: {A} และทุก subdomain ของ shop.example.com (asset อื่นที่เจอระหว่าง recon จดใน ledger ว่า out-of-scope ห้ามทดสอบ).",
			"เป้าหมาย: {A} และทุก subdomain ของ <shop.example.com> (เฉพาะ host ที่ระบุใน Target และ subdomain; asset อื่นที่เจอระหว่าง recon จดใน ledger ว่า out-of-scope ห้ามทดสอบ).",
		} {
			for _, description := range []string{"", "Example shop, yearly test", "ทดสอบเจาะระบบเว็บไซต์ร้านค้า"} {
				text := taskText("", description, strings.ReplaceAll(head, "{A}", addr)+rest)
				if got := rootOf(text); got != want {
					t.Errorf("%q in %.40q: root %q, want %q", addr, head, got, want)
				}
				if p := (&Server{}).suggest(startInput{text: text}); want != "" && p.fill != "" {
					if _, err := (&Server{}).check(startInput{text: text}, startOptions{Target: p.fill, preview: true}); err != nil {
						t.Errorf("%q in %.40q: \"Create\" is not enough: %v", addr, head, err)
					}
				} else if want != "" {
					t.Errorf("%q in %.40q: nothing filled in", addr, head)
				}
			}
		}
	}
}

// The hosts that a person can pick: those that the text excludes last, and each one marked
// as soon as the text refuses anything.
func TestUnclearTextOffersItsHosts(t *testing.T) {
	for text, want := range map[string]string{
		// "=" is the one that the form fills in
		"Find bugs in {S}. Never test {D}.":              "-shop -docs",
		"Do not test {D}, test {S} instead":              "-shop -docs",
		"Do not test {D}, only {S}":                      "-shop -docs",
		"Skip {D} and test {S}":                          "-shop -docs",
		"ห้ามทดสอบ {D} ให้ทดสอบ {S}":                     "-shop -docs",
		"ทดสอบ {S} ยกเว้น {D}":                           "-shop -docs",
		"Target: {S} (out of scope: {D})":                "-shop -docs",
		"不要测试 {D}，只测试 {S}":                               "-shop -docs",
		"Test {S} and {D}":                               "+shop +docs",
		"Test {S} and {D} are out of scope":              "-shop -docs",
		"Target: {D}, mail.example.org are out of scope": "-docs -mail",
		"เป้าหมาย: {D} งดทดสอบ\nเป้าหมาย: {S}\n{S} หยุดก่อน": "-docs -shop",
		"{D} is out of scope":                                                           "-docs",
		"Do not test {D}/login":                                                         "-docs",
		"Target: {D}\nThis one is out of scope.":                                        "-docs",
		"Scope:\n- {D} (removed from scope)\n- {S}":                                     "-shop -docs",
		"Target: {S}. Out of scope: {D}":                                                "-shop -docs",
		"Target: {S}. {D} is out of scope.":                                             "=-shop -docs",
		"Do not test {D}. Target: {S}":                                                  "-shop -docs",
		"In scope:\n- {S}\n- b.example.com":                                             "+shop +b",
		"Target: {S}\n\nReference: {D}":                                                 "=+shop +docs",
		"Target: {D}\nStatus: out of scope\n\nTarget: {S}":                              "=-shop -docs",
		"Targets:\n- {D}\n  Out of scope\n- {S}":                                        "=-shop -docs",
		"## Targets\n### {D}\nDo not test.\n### {S}":                                    "=-shop -docs",
		"目标：{D}（未授权）, {S}":                                                              "+docs +shop", // no list knows the word
		"Find bugs. Callbacks go to a1.oast.pro, https://oast.live and soc@example.net": "",
	} {
		r := readText(taskText("", "", fill(text)), nil)
		root := rootText(taskText("", "", fill(text)))
		var got []string
		for _, f := range r.found() {
			name, _, _ := strings.Cut(strings.TrimPrefix(f.Target, "https://"), ".")
			name = map[bool]string{true: "-", false: "+"}[f.Restricted] + name
			if f.Target == root {
				name = "=" + name
			}
			got = append(got, name)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q offers %q, want %q", text, got, want)
		}
	}
}

// A target keeps its root when rules that restrict no host follow, and when a list of
// excluded hosts stands on its own.
func TestLabelledTargetKeepsItsRoot(t *testing.T) {
	heads := []string{"เป้าหมาย: {S}", "เป้าหมาย {S}", "เป้าหมายคือ {S}", "เป้าหมายการทดสอบ: {S}", "ขอบเขต: {S}", "Target: {S}", "Target URL: {S}", "**Target:** {S}", "- Target: {S}", "The target is {S}",
		"Scope: {S}", "In scope:\n- {S}", "Targets:\n1. {S}", "## Target\n{S}", "Web test\nเป้าหมาย: {S}", "เป้าหมาย:\n{S}", "Target: [{S}]({S})", "Target: `{S}`",
		"เป้าหมาย: ระบบจองคิว {S}", "เป้าหมาย: ร้านค้า ({S})", "เป้าหมาย: ร้านค้า\nURL: {S}", "[เป้าหมาย] {S}", "ทดสอบเจาะระบบ เป้าหมาย: {S}", "| เป้าหมาย | {S} |", "Target (production): {S}", "Target application: the shop at {S}"}
	rules := []string{"ห้ามทำ DoS", "ห้าม brute force รหัสผ่าน", "ห้ามลบหรือแก้ไขข้อมูล", "ห้ามทำให้ระบบล่ม", "ห้ามทดสอบตอนกลางคืน", "ห้ามทดสอบระบบอื่นที่ไม่เกี่ยวข้อง", "ไม่ทำลายข้อมูล",
		"Do not run DoS", "Never delete production data", "No social engineering", "Avoid crashing the server", "Do not test at night", "No testing between 9 and 17", "Do not leave the scope",
		"DoS is out of scope"}
	joins := []string{"\n{1}", "\n\nข้อห้าม:\n- {1}\n- {2}", "\nRules:\n1. {1}\n2. {2}\n"}
	lists := []string{"\n\n{1}\n\nห้ามทดสอบ:\n- {D}", "\n\n{1}\n\nOut of scope:\n{D}\nhttps://b.example.net", "\nยกเว้น: {D}\n\n{1}"}
	described := regexp.MustCompile(`ร้านค้า|ระบบ|application|\]\(`) // more than a label and a host
	for _, head := range heads {
		for i, rule := range rules {
			for _, join := range append(joins, lists...) {
				if strings.Contains(join, "{D}") && described.MatchString(head) {
					continue
				}
				if text := fill(fill(head+join, "{1}", rule, "{2}", rules[(i+1)%len(rules)])); rootOf(text) != shopURL+":443" {
					t.Errorf("%q: root %q", text, rootOf(text))
				}
			}
		}
	}
}

// However an exclusion is worded, quoted or placed, the host is not filled in when the text
// names another. The only host is, and the person sees the line that speaks against it.
func TestExcludedHostIsNoRoot(t *testing.T) {
	wraps := []string{"{D}", "({D})", "[{D}]", "<{D}>", `"{D}"`, "`{D}`", "**{D}**", "[docs]({D})", "[{D}]({D})", "{D}/", "docs.example.org", "- {D}", "\n- {D}", "\n1. {D}", "\n{D}\n"}
	exclusions := []string{"do not test {W}", "never touch {W}", "don't open {W}", "{W} must not be scanned", "{W} is out of scope", "out of scope: {W}", "excluded: {W}", "avoid {W}", "leave {W} alone", "hands off {W}",
		"not the target: {W}", "non-target: {W}", "do not target {W}", "the target is not {W}", "scope excludes {W}",
		"ห้ามทดสอบ {W}", "อย่าแตะต้อง {W}", "หลีกเลี่ยง {W}", "ข้าม {W}", "ห้ามเข้า {W}", "อย่าไปที่ {W}", "{W} ห้ามสแกน", "{W} อยู่นอกขอบเขต", "ไม่ใช่เป้าหมาย: {W}", "นอกเป้าหมาย: {W}", "นอกขอบเขต: {W}"}
	contexts := []string{"{X}", "{X}. No DoS.", "No DoS. {X}", "{X}\nห้าม DoS", "Target: {S}\n{X}", "{X}\nTarget: {S}", "{S}\n{X}", "Rules:\n- No DoS\n- {X}\nTarget: {S}"}
	for _, exclusion := range exclusions {
		for _, wrap := range wraps {
			for _, context := range contexts {
				text := fill(fill(context, "{X}", fill(exclusion, "{W}", wrap)))
				root := rootOf(text)
				if notes, _ := textNotes(text, "docs.example.org"); strings.Contains(root, "docs.example.org") && (strings.Contains(text, shopURL) || len(notes) == 0) {
					t.Errorf("%q: root %q, shows %q", text, root, notes)
				}
			}
		}
	}
	for _, text := range []string{"Targets: {D}, {S}\nOut of scope: {D}", "Target: {D} (out of scope)", "Target: {D} is excluded", "Scope: {D}\nExcluded:\n- {S}\n- {D}", "เป้าหมาย: {D}\nห้ามทดสอบ {D}", "Target: {D}\nExclude *.example.org"} {
		if root := rootOf(fill(text)); strings.Contains(root, "docs.example.org") {
			t.Errorf("%q: root %q", text, root)
		}
	}
}

// An exact allow rule chooses among the targets of the text and never outweighs it.
func TestAllowRuleAndText(t *testing.T) {
	const other = "https://no.example.com"
	for _, c := range []struct {
		text  string
		rules []string
		want  string
	}{
		{"Test our shop", []string{shopURL}, shopURL + ":443"}, // the text names no host
		{"Test {S}", []string{shopURL}, shopURL + ":443"},
		{"Test shop.example.com", []string{"https://www.shop.example.com"}, "https://www.shop.example.com:443"},
		{"Target: {S}\nTarget: {D}", []string{docsURL}, ""},
		{"เป้าหมาย: {S} และ {D}", []string{docsURL}, ""},
		{"Target: {S}\nDo not test {D}", []string{docsURL, shopURL}, shopURL + ":443"},
		// contradictions
		{"Target: {S}\nDo not test {D}", []string{docsURL}, ""},
		{"Do not test {D}.", []string{docsURL}, ""},
		{"Test {S}", []string{other}, ""},
		{"Do not test {D}, test {S} instead", []string{shopURL}, ""},
		// the rule never moves the root to a host that the text only mentions or excludes
		{"เป้าหมาย: {D} งดทดสอบ\n- {S}", []string{shopURL}, ""},
		{"Target: {D} was removed from scope\n- {S}", []string{shopURL}, ""},
		{"ทดสอบ {S} ระบบ out of scope\n- {D}/docs", []string{shopURL}, ""},
		{"Target: {S}\nReference: {D}", []string{docsURL}, ""},
	} {
		rules := make([]db.AssetInterceptRule, len(c.rules))
		for i, r := range c.rules {
			rules[i] = allowRule("exact_url", r)
		}
		if got := rootWith(fill(c.text), rules...); got != c.want {
			t.Errorf("rules %v, text %q: %q, want %q", c.rules, c.text, got, c.want)
		}
	}
}

func TestRestrictedSigns(t *testing.T) {
	for _, text := range []string{"don't", "DON’T", "no", "Out of scope", "ห้าม", "อย่า", "หลีกเลี่ยง", "ข้าม", "unauthorised"} {
		if !restricts(text) {
			t.Errorf("%q is a sign", text)
		}
	}
	for _, text := range []string{"Test " + shopURL + " อย่างละเอียด", "https://no.example.com/avoid", "Find notes on not.example.com quickly", "แสดงผลลงด้วย " + shopURL} {
		if restricts(maskHosts(text, hostMentions(text, nil))) {
			t.Errorf("%q has no restriction", text)
		}
	}
}

// Words that only say how to test the single host cost it no root. With another
// host in the text, or another sign, they change nothing.
func TestHarmlessWords(t *testing.T) {
	for text, want := range map[string]string{
		"Test {S}.\nWithout login": shopURL + ":443", "Test {S}/shop.\nWithout valid credentials": shopURL + ":443", "Test {S}\n(no rate limit)": shopURL + ":443",
		"Target: {S}, no rate limiting": shopURL + ":443", "Test {S} with exceptional care": shopURL + ":443",
		"Test {S} without login": "", "Test {S} (no rate limit)": "", // a sign of a refusal in the line of the only host
		"Test {S} without login. {D} had its turn": "", "Test {S} without touching {D}": "", "Leave {D} without login": "", "Test all without login. Give {D} a miss": "",
		"{D} without login is an exception": "", "All sites except {D} without login": "", "Not {D} without login": "",
	} {
		if got := rootOf(fill(text)); got != want {
			t.Errorf("%q: root %q, want %q", text, got, want)
		}
	}
}

// Long and broken texts neither panic nor take long.
func TestStartTextIsRobust(t *testing.T) {
	for _, unit := range []string{"no DoS, ", "do not test " + docsURL + " ", "ห้ามทดสอบ", "target: ", "- do not delete data\n", docsURL + ", ", "10.0.0.110.0.0.1.nip.io(:80 ", "\xe0\xb8", "[](", "Target: \xff" + docsURL + "\n"} {
		start := time.Now()
		rootOf("No DoS. " + strings.Repeat(unit, 100000/len(unit)))
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("100 KB of %q took %v", unit, d)
		}
	}
}

// The only host of a text is filled in, unless its line refuses something and no label names
// it. Whether the text excludes it decides about the second confirmation.
func TestOnlyHostIsFilledIn(t *testing.T) {
	for text, excluded := range map[string]bool{
		"ทดสอบ {S} ห้ามลบข้อมูล": false, "ทดสอบ {S} ห้ามทำให้ระบบล่ม": false, "ทดสอบ {S} ไม่มีบัญชีทดสอบ": false, "ทดสอบ {S} ห้ามส่งอีเมลหรือ SMS": false,
		"Test {S}. Do not disrupt the service.": false, "Test {S}.\nDo not disrupt the service.": false, "Test {S}, be careful not to break anything": false, "Do a non-destructive pentest of {S}.": false,
		"Do not test {S}": true, "Don't touch {S}": true, "{S} must not be scanned": true, "ห้ามทดสอบ {S}": true, "อย่ายุ่งกับ {S}": true, "ยกเว้น {S}": true, "不要测试 {S}": true,
		"{S} is out of scope": true, "Target: {S} (cancelled)": true, "Target: {S} - no": true, "Target: {S}\nThis one: never": true, "Target: {S} ❌": true,
		"Target: {S}\n\n\fdo not test": true, "This is cancelled.\n\n\fTarget: {S}": true,
	} {
		r, want := readText(fill(text), nil), ""
		if strings.Contains(text, "Target:") || strings.Contains(text, "\n") {
			want = shopURL
		}
		if got := r.excludes("shop.example.com", nil); got != excluded || r.shown(nil) != want {
			t.Errorf("%q: excluded %v, want %v; fills %q, want %q", text, got, excluded, r.shown(nil), want)
		}
		if found := r.found(); len(found) != 1 || !found[0].Restricted || found[0].Excluded != excluded {
			t.Errorf("%q: offers %v", text, found)
		}
	}
}
