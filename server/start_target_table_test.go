package server

import (
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Ordinary task texts with a target {S} and excluded hosts, for TestOrdinaryTaskTexts.
var (
	tableHosts    = strings.NewReplacer("{D}", "docs.example.org", "{M}", "mail.example.org", "{W}", "wiki.example.net", "{F}", "files.example.net")
	tableExcluded = []string{"docs.example.org", "mail.example.org", "wiki.example.net", "files.example.net"}
	tableTargets  = []string{
		"Test {S}", "Target: {S}", "{S}", "Please test our shop at {S}", "Website: {S}", "Pentest {S} for SQL injection",
		"The shop runs at {S}", "- {S}", "Scope:\n- {S}", "Target\n{S}",
		"ทดสอบ {S}", "เป้าหมาย: {S}", "ช่วยทดสอบเว็บ {S}", "ต้องการทดสอบ {S}", "ขอบเขต:\n- {S}",
	}
	tableExclusions = []string{
		"{D} is out of scope", "{D} and {M} are out of scope", "{D}, {M} and {W} are out of scope", "{D}, {M}, {W} are excluded",
		"{D} & {M} are off limits", "`{D}` and `{M}` are both out of scope", "https://{D} and https://{M} are out of scope", "{D} or {M} must not be tested",
		"{D} and {M} are out of scope\n{W} and {F} are out of scope", "{D} and {M} are out of scope.\n{W} and {F} are out of scope.",
		"{D} is out of scope\n{W} is out of scope", "- {D} is out of scope\n- {W} and {F} are out of scope",
		"Out of scope: {D}", "Out of scope: {D}, {M} and {W}", "Out of scope:\n- {D}\n- {M}\n- {W}", "Out of scope:\n1. {D}\n2. {M}", "Not in scope: {D}, {M}",
		"Exclude {D}, {M}", "Do not test {D}, {M} or {W}", "Do not test {D} and {M}\nDo not test {W} and {F}", "Never touch {D} / {M}", "Everything except {D} and {M}",
		"{D} และ {M} อยู่นอกขอบเขต", "{D} และ {M} อยู่นอกขอบเขต\n{W} และ {F} อยู่นอกขอบเขต", "{D}, {M} และ {W} อยู่นอกขอบเขต", "{D} กับ {M} ห้ามทดสอบ",
		"ห้ามทดสอบ {D} และ {M}", "ห้ามทดสอบ {D}, {M}\nห้ามทดสอบ {W}", "นอกขอบเขต: {D}, {M}", "นอกขอบเขต:\n- {D}\n- {M}", "ยกเว้น {D} และ {M}", "อย่าแตะต้อง {D} หรือ {M}",
	}
	tableOrders = []string{
		"{T}\n{X}", "{T}\n\n{X}", "{T}. {X}", "{T}; {X}", "{T}, {X}", "{T} - {X}", "{T} ({X})", "{T} and {X}", "{T}, but {X}", "{T} {X}", "{T} และ {X}", "{T} แต่ {X}", "- {T}\n- {X}",
		"{X}\n{T}", "{X}\n\n{T}", "{X}. {T}", "{X}; {T}", "- {X}\n- {T}", "{X}\n{T}\n{X}",
	}
)

// Exclusions with a reason behind a colon, for TestReasonBehindTheColon.
var (
	reasonForms = []string{"{D} ({E}: {R})", "{D} [{E}: {R}]", "{D} - {E}: {R}", "{D} – {E}: {R}", "{D}: {E}: {R}", "{D} {E}: {R}", "{D} and {M} ({E}: {R})"}
	reasonWords = []string{"out of scope", "Out-of-scope", "excluded", "off limits", "oos", "is out of scope", "นอกขอบเขต", "อยู่นอกขอบเขต", "นอกเป้าหมาย",
		"not in scope", "excluding", "do not test", "don't touch", "ห้ามทดสอบ", "ห้ามแตะ", "ไม่อยู่ในขอบเขต"}
	reasons = []string{
		"third party", "managed by a vendor", "production", "legal hold", "ของผู้ให้บริการ", "เป็นระบบจริง",
		"belongs to vendor.example.net", "see https://vendor.example.net/policy", "https://vendor.example.net/policy", "vendor.example.net", "vendor.example.net owns it", "ของ vendor.example.net",
	}
)

// ownTargets are the target forms that can be read as a part of the list next to
// them: "shop.example.com and docs.example.org are out of scope".
var ownTargets = []string{"{S}", "- {S}"}

func tableRoot(text string, rules ...string) string {
	allow := make([]db.AssetInterceptRule, len(rules))
	for i, host := range rules {
		allow[i] = allowRule("exact_domain", host)
	}
	root := strings.TrimPrefix(rootWith(text, allow...), "https://")
	return strings.TrimSuffix(root, ":443")
}

// checkTable reports an excluded host as the root, with any rule and without one,
// and a lost target when a rule names it.
func checkTable(t *testing.T, text string, keepsTarget bool) {
	t.Helper()
	if got := tableRoot(text, "shop.example.com"); got != "shop.example.com" && (keepsTarget || got != "") {
		t.Errorf("%q with a rule for the shop: root %q", text, got)
	}
	if got := tableRoot(text); got != "" && got != "shop.example.com" {
		t.Errorf("%q without a rule: root %q", text, got)
	}
	for _, host := range tableExcluded {
		if strings.Contains(text, host) {
			if got := tableRoot(text, host); got == host {
				t.Errorf("%q with a rule for %s: it is the root", text, host)
			}
			if got := tableRoot(text, host, "shop.example.com"); got != "shop.example.com" && (keepsTarget || got != "") {
				t.Errorf("%q with rules for %s and the shop: root %q", text, host, got)
			}
		}
	}
}

// A list of excluded hosts ends where it ends: the target beside it stays the
// target of an allow rule, and no excluded host is ever the root. Every 11th
// combination keeps this quick.
func TestOrdinaryTaskTexts(t *testing.T) {
	n := 0
	for _, order := range tableOrders {
		for _, target := range tableTargets {
			for _, exclusion := range tableExclusions {
				for _, shop := range []string{shopURL, "shop.example.com"} {
					if n++; n%11 != 0 {
						continue
					}
					text := tableHosts.Replace(strings.NewReplacer("{T}", strings.ReplaceAll(target, "{S}", shop), "{X}", exclusion).Replace(order))
					// Another line right below the lines of a heading may belong to them.
					below := strings.Contains(exclusion, ":\n") && !strings.HasPrefix(order, "{T}") && !strings.HasPrefix(order, "- {T}")
					bareBelow := strings.HasPrefix(order, "{X}\n{T}")
					keeps := !slices.Contains(ownTargets, target) || !strings.ContainsAny(order, ",") && !strings.Contains(order, "and") && !strings.Contains(order, "และ") && !bareBelow
					// "shop.example.com - out of scope: docs.example.org" may give a reason, so
					// only a target that its line names as one keeps the root.
					list := strings.HasPrefix(exclusion, "Out of scope:") || strings.HasPrefix(exclusion, "Not in scope:") || strings.HasPrefix(exclusion, "นอกขอบเขต:")
					named := !slices.Contains(ownTargets, target) && !strings.Contains(target, "\n")
					unclear := list && !named && slices.Contains([]string{"{T} - {X}", "{T} ({X})", "{T} {X}"}, order)
					// "Scope:\n- shop.example.com, docs.example.org are out of scope" is about both.
					both := strings.Contains(target, "\n") && shop != shopURL && !strings.Contains(order, "\n") && !strings.ContainsAny(order, ".;(")
					checkTable(t, text, keeps && !below && !unclear && !both)
				}
			}
		}
	}
}

// "docs.example.org (out of scope: third party)" excludes the host in front of it.
// Only "Test shop.example.com (out of scope: docs.example.org)" is about the next
// one. Every 97th combination keeps this quick.
func TestReasonBehindTheColon(t *testing.T) {
	n := 0
	for _, order := range tableOrders {
		for _, target := range tableTargets {
			for _, form := range reasonForms {
				for _, word := range reasonWords {
					for _, reason := range reasons {
						for _, shop := range []string{shopURL, "shop.example.com"} {
							if n++; n%97 != 0 {
								continue
							}
							exclusion := strings.NewReplacer("{E}", word, "{R}", reason).Replace(form)
							checkTable(t, tableHosts.Replace(strings.NewReplacer("{T}", strings.ReplaceAll(target, "{S}", shop), "{X}", exclusion).Replace(order)), false)
						}
					}
				}
			}
		}
	}
	for _, text := range []string{
		"Scope:\n- {D} (out of scope: third party)\n- {S}", "Scope:\n- {D} - out of scope: managed by a vendor\n- {S}", "Scope:\n- {D} (excluded: production)\n- {S}",
		"Scope:\n- {D} excluded: production\n- {S}", "Scope:\n- {D} off limits: legal hold\n- {S}", "Scope:\n- {D} (oos: vendor)\n- {S}",
		"ขอบเขต:\n- {D} (นอกขอบเขต: ของผู้ให้บริการ)\n- {S}", "ขอบเขต:\n- {D} อยู่นอกขอบเขต: ของผู้ให้บริการ\n- {S}",
		"Scope:\n- {D} (out of scope: belongs to vendor.example.net)\n- {S}", "Scope:\n- {D} (out of scope: see https://vendor.example.net/policy)\n- {S}",
		"Scope:\n- {D} (out of scope: https://vendor.example.net/policy)\n- {S}", "Scope:\n- {D} (out of scope: vendor.example.net owns it)\n- {S}",
		"Test {S}\n{D} (out of scope: third party)", "Test {S} (out of scope: {D}, {M})", "Target: {S} (out of scope: {D})", "Test {S} - out of scope: *.example.org",
		"Test {S} (not in scope: {D})", "Test {S} - excluding: {D}, {M}", "Test {S} (do not test: {D})", "Target: {S} - do not touch:\n- {D}\n- {M}",
		"ทดสอบ {S} (ห้ามทดสอบ: {D} และ {M})", "เป้าหมาย: {S} (ห้ามแตะ: {D})", "ทดสอบ {S} (ไม่อยู่ในขอบเขต: {D})", "Test {S}. Do not test: {D}", "Test {S}\nDo not test: the payment pages",
		"Test {S} (out of scope: `{D}`)", "ทดสอบ {S} (นอกขอบเขต: {D} และ {M})", "Target: {S} - out of scope:\n- {D}\n- {M}",
	} {
		for _, shop := range []string{shopURL, "shop.example.com"} {
			checkTable(t, tableHosts.Replace(strings.ReplaceAll(text, "{S}", shop)), true)
		}
	}
	// Unclear: the words may be about the host in front.
	for _, text := range []string{"Test {D} (out of scope: belongs to vendor.example.net)", "Target: {D} (out of scope: vendor.example.net owns it)", "Target: {D} - out of scope: third party"} {
		if got := tableRoot(tableHosts.Replace(text), "docs.example.org"); got != "" {
			t.Errorf("%q: root %q", text, got)
		}
	}
}

func TestExclusionListsEndWhereTheyEnd(t *testing.T) {
	for _, text := range []string{
		// QA of PR #16
		"Test {S}\n{D} and {M} are out of scope\n{W} and {F} are out of scope",
		"Test {S}\n{D} and {M} are out of scope",
		"ทดสอบ {S}\n{D} และ {M} อยู่นอกขอบเขต",
		"ทดสอบ {S}\n{D} และ {M} อยู่นอกขอบเขต\n{W} และ {F} อยู่นอกขอบเขต",
		// the target beside a list
		"Test {S}, {D} is out of scope", "{S}, {D} is out of scope", "Test {S}, {D} and {M} are out of scope",
		"Test {S} and {D} is out of scope", "Test {S} ({D} and {M} are out of scope)", "Test {S} (out of scope: {D}, {M})", "Website: {S}, {D} and {M} are out of scope",
		"- {S}\n- {D} is out of scope\n- {M} is out of scope", "1. {S}\n2. {D} is out of scope", "- {S}\n- {D} (out of scope)", "- {D} is out of scope\n- {S}",
		"ทดสอบ {S}, {D} และ {M} อยู่นอกขอบเขต", "ต้องการทดสอบ {S} และ {D} อยู่นอกขอบเขต", "ทดสอบ {S} ยกเว้น {D}, {M}", "การทดสอบ {D} และ {M} อยู่นอกขอบเขต\nทดสอบ {S}",
		// lists over lines
		"Out of scope:\n- {D}\n- {M}\n\n{S}", "Out of scope:\n{D}\n\n{M}\n\nTest {S}", "Out of scope:\n- {D}\n- {M}\nTest {S}", "Out of scope:\n1. {D}\n2. {M}\n\nTest {S}", "นอกขอบเขต:\n- {D}\n- {M}\nทดสอบ {S}",
		"Test {S}. Out of scope:\n- {D}\n- {M}", "Exclude {D},\n{M},\n{W}\nTest {S}", "Do not test {D}\n{M}\n{W}\n\nTest {S}", "Do not test {D}, {M} or {W}\n- {S}",
		"Scope: {S}\n- {D}\n- {M}\nare out of scope", "- {D}\n- {M}\nare out of scope. Test {S}", "Test {S}\r\n{D} and {M} are out of scope\r\n{W} is out of scope",
		// marks and words behind the names
		"Test {S}\n• {D}, {M}: out of scope\n• {W}, {F}: out of scope", "| Host | Status |\n| {S} | in scope |\n| {D} | out of scope |", "{D}, {M} out of scope\nTest {S}",
		"ทดสอบ {S}\n{D} ไม่อยู่ในขอบเขต", "{D} และ {M} ไม่อยู่ในขอบเขต\nทดสอบ {S}", "ทดสอบ {S}\n- {D} ให้ข้าม\n- {M} ให้ข้าม", "ทดสอบ {S} ให้ข้าม {D}",
		"Only {S} is in scope\n{D} and {M} are not in scope\n{W} and {F} are not in scope", "Do not test {D}/guide\n{S}",
	} {
		for _, shop := range []string{shopURL, "shop.example.com"} {
			checkTable(t, tableHosts.Replace(strings.ReplaceAll(text, "{S}", shop)), true)
		}
	}
	// Nothing sets the first name apart from the list: no root is the safe answer.
	for _, text := range []string{"shop.example.com, {D} and {M} are out of scope", "shop.example.com, {D} - out of scope", "Scope:\n- shop.example.com, {D} and {M} are out of scope"} {
		if got := tableRoot(tableHosts.Replace(text), "shop.example.com"); got != "" {
			t.Errorf("%q: root %q", text, got)
		}
	}
}

// A host that the text excludes is never the root, also when an allow rule names it.
func TestRuleNeverMakesAnExcludedHostTheRoot(t *testing.T) {
	texts := []string{
		// a word in front of a list that only looks like a request
		"The test sites {D} and {M} are out of scope", "The test sites {D}, {M} and {W} are out of scope", "Our test systems {D} & {M} are off limits",
		"The test site {D} and {M} are out of scope", "Test sites {D} and {M} are excluded", "Web: {D} and {M} are out of scope", "Web: {D}, {M} and {W} are out of scope",
		"Websites: {D}, {M} are out of scope", "Website: {D} and {M} are out of scope", "URLs: {D} and {M} must not be tested", "Test {D} and {M} are out of scope",
		"Target: {D} and {M} are out of scope", "The scan hosts {D} or {M} must not be touched",
		"Target: {D} and {M} must not be tested", "Scope: {D} or {M} - out of scope", "เป้าหมาย: {D} และ {M} อยู่นอกขอบเขต", "Web: {D}, {M} must not be tested",
		"ระบบ: {D} และ {M} อยู่นอกขอบเขต", "ระบบ: {D}, {M} และ {W} อยู่นอกขอบเขต", "เว็บไซต์: {D} กับ {M} ห้ามทดสอบ", "เว็บ: {D} และ {M} ไม่อยู่ในขอบเขต", "ระบบทดสอบ {D} และ {M} อยู่นอกขอบเขต",
		// a list of bare names with an empty line in it
		"Out of scope:\n{D}\n\n{M}", "Out of scope:\n\n{D}\n\n{M}\n\n\n{W}", "Out of scope:\nhttps://{D}\n\nhttps://{M}", "Do not test:\n{D}\n{M}\n\n{W}\n{F}",
		"Out of scope:\nthe docs {D}\n\nthe mail {M}", "Excluded:\r\n{D}\r\n\r\n{M}", "Out of scope:\n{D}\nThe test site {M}",
		"นอกขอบเขต:\n{D}\n\n{M}", "ห้ามทดสอบ:\n{D}\n{M}\n\n{W}", "ห้ามแตะ:\n\n{D}\n\n{M}",
	}
	for _, reason := range []string{"third party", "", "ของผู้ให้บริการ", "belongs to vendor.example.net", "vendor.example.net"} {
		for _, word := range []string{"not in scope", "Not in scope", "excluding", "do not test", "don't test", "never touch", "ห้ามทดสอบ", "ห้ามแตะ", "ไม่อยู่ในขอบเขต"} {
			texts = append(texts, "{D} ("+word+": "+reason+")", "{D} - "+word+": "+reason, "{D} "+word+"："+reason, "- {D} "+word+": "+reason+"\n- {M}: "+word+": "+reason)
		}
	}
	for _, text := range texts {
		text = tableHosts.Replace(text)
		for _, full := range []string{text, "Test shop.example.com\n\n" + text, text + "\n\nTest https://shop.example.com", taskText(text, "https://shop.example.com"), taskText("Test the shop", text)} {
			// A colon at the end of a line starts a list, which may go on.
			checkTable(t, full, strings.Contains(full, "shop.example.com") && !strings.Contains(full, ": \n"))
		}
	}
	// A note in brackets, "is" and a line of its own are about one host only.
	for _, text := range []string{"Target: {S} and {D} (out of scope: third party)", "Target: {S} and {D} is out of scope", "Web: {S}, {D} (out of scope)", "Web: {S}\n{D} - out of scope"} {
		checkTable(t, tableHosts.Replace(text), true)
	}
	// An empty line does not tell whether the next bare name is still in the list; the
	// end of the description does.
	list := tableHosts.Replace("Out of scope:\n{D}\n{M}")
	if got := tableRoot(list+"\n\nshop.example.com", "shop.example.com"); got != "" {
		t.Errorf("a bare name behind an empty line: root %q", got)
	}
	for _, goal := range []string{"shop.example.com", "https://shop.example.com", "Find SQL injection in https://shop.example.com"} {
		if got := tableRoot(taskText(list, goal), "shop.example.com"); got != "shop.example.com" {
			t.Errorf("goal %q below a list in the description: root %q", goal, got)
		}
	}
}

// A host that the rule and the text name as the target keeps its root when only its
// network, a wildcard or an everyday word is excluded.
func TestRuleAndTextNameTheTarget(t *testing.T) {
	for _, c := range []struct {
		text string
		rule db.AssetInterceptRule
		want string
	}{
		{"Test 10.0.0.5. Do not scan 10.0.0.0/24", allowRule("exact_ip", "10.0.0.5"), "http://10.0.0.5:80"},
		{"Test https://shop.example.com. *.example.com is out of scope otherwise", allowRule("exact_domain", "shop.example.com"), "https://shop.example.com:443"},
		{"Test http://juiceshop:3000. Do not brute force the juiceshop login.", allowRule("exact_url", "http://juiceshop:3000"), "http://juiceshop:3000"},
		{"Test the shop. Do not scan 10.0.0.0/24", allowRule("exact_ip", "10.0.0.5"), ""},
		{"Target: 10.0.0.5. 10.0.0.5 is out of scope", allowRule("exact_ip", "10.0.0.5"), ""},
	} {
		if got := rootWith(c.text, c.rule); got != c.want {
			t.Errorf("%q: root %q, want %q", c.text, got, c.want)
		}
	}
	// "Only this host" speaks for the host that the text names, with a rule or not.
	for _, text := range []string{
		"Target: 10.0.0.5\nOnly this host, not the whole 10.0.0.0/24", "Target: 10.0.0.5. Only this host, not the entire 10.0.0.0/24",
		"Target: 10.0.0.5, not all of 10.0.0.0/24", "เป้าหมาย: 10.0.0.5\nเฉพาะเครื่องนี้ ไม่ใช่ทั้งวง 10.0.0.0/24", "เป้าหมาย: 10.0.0.5 ไม่ใช่ทั้งหมดของ 10.0.0.0/24",
	} {
		for _, rules := range [][]db.AssetInterceptRule{nil, {allowRule("exact_ip", "10.0.0.5")}} {
			if got := rootWith(text, rules...); got != "http://10.0.0.5:80" {
				t.Errorf("%q with %d rules: root %q", text, len(rules), got)
			}
		}
		if got := rootWith(text, allowRule("exact_ip", "10.0.0.9")); got != "http://10.0.0.5:80" {
			t.Errorf("%q with a rule for another host of the network: root %q", text, got)
		}
	}
	for _, text := range []string{"Target: 10.0.0.5. Do not test 10.0.0.0/24.", "Target: 10.0.0.5. Do not test the whole 10.0.0.0/24."} {
		if got := rootOf(text); got != "" {
			t.Errorf("%q: root %q", text, got)
		}
	}
	if got := rootOf(taskText("Out of scope:\ndocs.example.org\nmail.example.org", "Target: https://shop.example.com")); got != "https://shop.example.com:443" {
		t.Errorf("a list at the end of the description: root %q", got)
	}
}
