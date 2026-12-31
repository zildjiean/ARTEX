package server

import (
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func soleOf(text string, rules ...db.AssetInterceptRule) string {
	return readText(text, exactAllowTargets(rules)).sole(rules)
}

// Without the form only a task that names one host and refuses nothing has a target.
func TestOnlyHostWithoutARefusalIsTaken(t *testing.T) {
	for _, text := range []string{"{S}", "Test {S}", "Target: {S}", "ช่วยทดสอบเว็บ {S} ให้หน่อย", "目标：{S}", "Test {S}/login?a=1 and {S}/cart", "shop.example.com\n\n\fFind bugs in {S}", "Find SQL injection in {S}. Report each finding with a proof."} {
		for _, text := range []string{fill(text), strings.ReplaceAll(fill(text), "\n", "\r\n")} {
			if got := soleOf(text); got != shopURL {
				t.Errorf("%q: %q", text, got)
			}
		}
	}
	if got := soleOf("shop.example.com\n\n\fTest http://shop.example.com:8080/a"); got != "http://shop.example.com:8080" {
		t.Errorf("the URL says where the host listens: %q", got)
	}
	for _, text := range []string{"Test 例子.example.net", "Target: example.com.münchen.example", "Target: ร้านค้า.shop.example.com"} {
		if got, fills := soleOf(text), readText(text, nil).shown(nil); got != "" || fills != "" {
			t.Errorf("%q is read as a part of its name: %q, %q", text, got, fills)
		}
	}
	others := []string{"{D}", "docs.example.org", "www.shop.example.com", "10.0.0.7", "10.0.0.1 -- 10.0.0.9", "10.0.0.0/24", "10.0.0.xxx", "between 10.0.0.1 and 10.0.0.9", "ร้านค้า.ไทย", "localhost", "shop[.]example[.]com", "soc@example.org", "a1.oast.pro", "any subdomain of example.com",
		"http://shop.example.com:8080", "report.pdf"}
	refusals := []string{"No DoS.", "Do not test.", "This is cancelled.", "ห้ามลบข้อมูล", "Out of scope:", "Exclusions:\n- the shop", "The first target is out of scope.", "The shop is out of scope.", "禁止测试", "don't", "without login", "ยกเลิก", "❌"}
	for _, extra := range append(others, refusals...) {
		for _, form := range []string{"Target: {S}\n\n{X}", "{X}\n\nTarget: {S}", "Target: {S}\n\n\f{X}", "{X}\n\n\fTarget: {S}", "Test {S} {X}", "{X}\n\n\fShop\n\n\fTest {S}"} {
			if text := fill(form, "{X}", fill(extra)); soleOf(text) != "" {
				t.Errorf("%q: %q", text, soleOf(text))
			}
		}
	}
	rule := func(action, kind, pattern, note string) db.AssetInterceptRule {
		return db.AssetInterceptRule{Enabled: true, Action: action, Kind: kind, Pattern: pattern, Note: note}
	}
	allow := rule("allow", "exact_domain", "shop.example.com", "")
	for _, c := range []struct {
		text  string
		rules []db.AssetInterceptRule
		want  string
	}{
		{"Test our shop", []db.AssetInterceptRule{allow}, shopURL},
		{"Test {S}", []db.AssetInterceptRule{allow}, shopURL},
		{"Test our shop", []db.AssetInterceptRule{allow, rule("allow", "exact_domain", "api.example.com", "")}, ""},
		{"Test our shop, no DoS", []db.AssetInterceptRule{allow}, ""},
		{"Test {S}", []db.AssetInterceptRule{rule("allow", "exact_domain", "shop.example.com", "out of scope since May")}, ""},
		{"Test {S}", []db.AssetInterceptRule{rule("block", "exact_domain", "docs.example.org", "")}, ""},
		{"Test {S}", []db.AssetInterceptRule{rule("allow", "domain_suffix", "example.com", "")}, ""},
		{"Test {S}", []db.AssetInterceptRule{{Action: "block", Kind: "exact_domain", Pattern: "docs.example.org"}}, shopURL}, // switched off
		{"Test our shop", nil, ""},
	} {
		if got := soleOf(fill(c.text), c.rules...); got != c.want {
			t.Errorf("%q with %v: %q, want %q", c.text, c.rules, got, c.want)
		}
	}
}

// As soon as a text with several hosts refuses anything, none of them stands there as if it
// were fine. Without a refusal none has a mark.
func TestHostsAreMarkedWhenTheTextRefuses(t *testing.T) {
	for _, note := range []string{"Note: the first one is out of scope.", "The docs host is off limits.", "#1: out of scope", "No DoS.", "ห้ามลบข้อมูล", "Exclusions:\n- the first"} {
		for _, form := range []string{"Targets: {D}, {S}.\n{X}", "{X}\n\n\fTargets: {D}, {S}", "Targets:\n- {D}\n- {S}\n\n\f{X}"} {
			text := fill(form, "{X}", note)
			found := readText(text, nil).found()
			if len(found) != 2 || slices.ContainsFunc(found, func(f foundHost) bool { return !f.Restricted }) || rootOf(text) != "" {
				t.Errorf("%q: %v, fills %q", text, found, rootOf(text))
			}
			if lines, _ := textNotes(text, "docs.example.org"); !strings.Contains(strings.Join(lines, "\n"), strings.Split(note, "\n")[0]) {
				t.Errorf("%q shows %q", text, lines)
			}
		}
	}
	for _, f := range readText(fill("Targets: {D}, {S}"), nil).found() {
		if f.Restricted || f.Excluded {
			t.Errorf("a mark without a refusal: %v", f)
		}
	}
}

// The lines beside the target: every refusal, the lists below one, and every other name.
func TestTextNotes(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{"Test {S}", ""},
		{"Target: {S}\nReport in English.\nCallback: a1.oast.pro", ""},
		{"Target: {S}\n\nThis is cancelled.\n\nOut of scope: {D}", "This is cancelled.|Out of scope: {D}"},
		{"Target: {S}\n\nOut of scope:\n- the old shop\n- juiceshop\n\nReport in English.", "Out of scope:|- the old shop|- juiceshop"},
		{"Target: {S}\nNo DoS\nDo not test\nUse {D}", "Do not test|Use {D}|No DoS"},
		{"Target: {S}\n\n\fdo not test", "do not test"},
		{"Target: {S}\nใช้ {D} แทน (ยกเลิกเป้าหมายข้างต้น)", "ใช้ {D} แทน (ยกเลิกเป้าหมายข้างต้น)"},
		{"Target: 10.0.0.5\nExclusions: 10.0.0.1 -- 10.0.0.9", "Exclusions: 10.0.0.1 -- 10.0.0.9"},
		{"Target: {S}. " + strings.Repeat("Report each finding with a proof. ", 10) + "The docs are off limits. Thanks.", "The docs are off limits."},
	} {
		host := "shop.example.com"
		if strings.Contains(c.text, "10.0.0.5") {
			host = "10.0.0.5"
		}
		for _, end := range []string{"\n", "\r\n"} {
			lines, more := textNotes(strings.ReplaceAll(fill(c.text), "\n", end), host)
			if got := strings.Join(lines, "|"); got != fill(c.want) || more != 0 {
				t.Errorf("%q shows %q, want %q", c.text, got, fill(c.want))
			}
		}
	}
	lines, more := textNotes(strings.Repeat("do not test\n", 100)+"never "+strings.Repeat("x", 2000), "shop.example.com")
	if len(lines) != maxNotes || more != 101-maxNotes {
		t.Errorf("%d lines, %d more", len(lines), more)
	}
}

// The target that a rule adds to the list has the same marks as the hosts of the text.
func TestHostOfARuleIsMarked(t *testing.T) {
	allow := []db.AssetInterceptRule{{Enabled: true, Action: "allow", Kind: "exact_url", Pattern: "http://shop.example.com:8080/"}}
	p := (&Server{}).readStart(startInput{text: fill("Target: {S}\nOut of scope: {D}"), allow: allow})
	if p.fill != "http://shop.example.com:8080" || len(p.found) != 3 || slices.ContainsFunc(p.found, func(f foundHost) bool { return !f.Restricted }) {
		t.Errorf("fills %q, %v", p.fill, p.found)
	}
}

// With several hosts and a refusal, a rule does not settle which host the refusal is about:
// the target that it picks out needs the second confirmation, the only labelled one does not.
func TestHostOfARuleNeedsTheSecondConfirmation(t *testing.T) {
	rule := func(host string) []db.AssetInterceptRule {
		return []db.AssetInterceptRule{{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: host}}
	}
	for _, c := range []struct {
		text, target string
		allow        []db.AssetInterceptRule
		again        bool
	}{
		{"[In scope]\n* {S}\n\n[Do not test]\n* {D}", docsURL, rule("docs.example.org"), true},
		{"Target: {S}\nOut of scope: {D}", shopURL, rule("shop.example.com"), true},
		{"Target: {S}\nOut of scope: {D}", shopURL, nil, false},
		{"Target: {S}\nOut of scope: {D}", docsURL, nil, true},
		{"Targets: {S}, {D}", docsURL, rule("docs.example.org"), false},
		{"**Targets**\n- {S}\n\n**Rules**\n- No DoS.\n- Use {D}", shopURL, nil, true},
	} {
		_, err := (&Server{}).check(startInput{text: fill(c.text), allow: c.allow}, startOptions{Target: c.target, preview: true})
		if again := err != nil; again != c.again {
			t.Errorf("%q, %s with %v: %v", c.text, c.target, c.allow, err)
		}
	}
}
