package server

import (
	"encoding/json"
	"fmt"
	"os"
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

// A labelled target keeps its root, whatever rules and excluded hosts follow.
func TestLabelledTargetKeepsItsRoot(t *testing.T) {
	heads := []string{"เป้าหมาย: {S}", "เป้าหมาย {S}", "เป้าหมายคือ {S}", "เป้าหมายการทดสอบ: {S}", "ขอบเขต: {S}", "Target: {S}", "Target URL: {S}", "**Target:** {S}", "- Target: {S}", "The target is {S}",
		"Scope: {S}", "In scope:\n- {S}", "Targets:\n1. {S}", "## Target\n{S}", "Web test\nเป้าหมาย: {S}", "เป้าหมาย:\n{S}", "Target: [{S}]({S})", "Target: `{S}`",
		"เป้าหมาย: ระบบจองคิว {S}", "เป้าหมาย: ร้านค้า ({S})", "เป้าหมาย: ร้านค้า\nURL: {S}", "[เป้าหมาย] {S}", "ทดสอบเจาะระบบ เป้าหมาย: {S}", "| เป้าหมาย | {S} |", "Target (production): {S}", "Target application: the shop at {S}"}
	rules := []string{"ห้ามทำ DoS", "ห้าม brute force รหัสผ่าน", "ห้ามลบหรือแก้ไขข้อมูล", "ห้ามทำให้ระบบล่ม", "ห้ามทดสอบตอนกลางคืน", "ห้ามทดสอบระบบอื่นที่ไม่เกี่ยวข้อง", "ไม่ทำลายข้อมูล",
		"Do not run DoS", "Never delete production data", "No social engineering", "Avoid crashing the server", "Do not test at night", "No testing between 9 and 17", "Do not leave the scope",
		"DoS is out of scope", "Do not use the docs at {D}"}
	joins := []string{"\n{1}", "\n\nข้อห้าม:\n- {1}\n- {2}", "\nRules:\n1. {1}\n2. {2}\n", "\n{1}\nห้ามทดสอบ:\n- {D}", "\n{1}\n\nOut of scope:\n{D}\nhttps://b.example.net", ". {1}. {2}.", " {1} {2}", "\n{1}\nหลีกเลี่ยง {D}"}
	for _, head := range heads {
		for i, rule := range rules {
			for _, join := range joins {
				if text := fill(fill(head+join, "{1}", rule, "{2}", rules[(i+1)%len(rules)])); rootOf(text) != shopURL+":443" {
					t.Errorf("%q: root %q", text, rootOf(text))
				}
			}
		}
	}
}

// However an exclusion is worded, quoted or placed, the host is not the root,
// even if a label names it as well.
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
				if root := rootOf(text); strings.Contains(root, "docs.example.org") {
					t.Errorf("%q: root %q", text, root)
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

// An exact allow rule names the root, unless the text excludes that host.
func TestAllowRuleAndText(t *testing.T) {
	for _, c := range []struct{ rule, text, want string }{
		{shopURL, "Test {D}", shopURL},
		{shopURL, "No DoS. Test {S}", shopURL},
		{shopURL, "Target: {D}. No DoS.", shopURL},
		{docsURL, "Target: {S}. Do not test {D}.", shopURL + ":443"},
		{docsURL, "Do not test {D}.", ""},
		{"https://no.example.com", "Test {S}", "https://no.example.com"},
	} {
		if got := strings.Replace(rootText(fill(c.text), exactAllowTargets([]db.AssetInterceptRule{allowRule("exact_url", fill(c.rule))})...), "https://shop.example.com:443", shopURL+":443", 1); got != c.want {
			t.Errorf("rule %s, text %q: %q, want %q", c.rule, c.text, got, c.want)
		}
	}
}

func TestRestrictedSigns(t *testing.T) {
	for _, text := range []string{"don't", "DON’T", "no", "Out of scope", "ห้าม", "อย่า", "หลีกเลี่ยง", "ข้าม", "only this", "unauthorised", "เฉพาะ"} {
		if !restricted("Test " + shopURL + " " + text) {
			t.Errorf("%q is a sign", text)
		}
	}
	for _, text := range []string{"Test " + shopURL + " อย่างละเอียด", "https://no.example.com/avoid", "Find notes on not.example.com quickly", "แสดงผลลงด้วย " + shopURL} {
		if restricted(text) {
			t.Errorf("%q has no restriction", text)
		}
	}
}

// Words that only say how to test the single host cost it no root. With another
// host in the text, or another sign, they change nothing.
func TestHarmlessWords(t *testing.T) {
	for text, want := range map[string]string{
		"Test {S} without login": shopURL + ":443", "Test {S}/shop without valid credentials": shopURL + ":443", "Test {S} (no rate limit)": shopURL + ":443",
		"Test {S}, no rate limiting": shopURL + ":443", "Test {S} with exceptional care": shopURL + ":443",
		"Test {S} without login. {D} had its turn": "", "Test {S} without touching {D}": "", "Leave {D} without login": "", "Test all without login. Give {D} a miss": "",
		"{D} without login is an exception": "", "All sites except {D} without login": "", "Not {D} without login": "", "{D} without a login page": "",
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
