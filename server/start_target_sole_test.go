package server

import (
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A text names only the confirmed host when nothing in it is, or may be, another one.
func TestTextNamesOnlyTheConfirmedHost(t *testing.T) {
	only := func(text string, port int) bool {
		return readText(text, []ruleTarget{{host: "shop.example.com"}}).namesOnly("shop.example.com", port)
	}
	for _, text := range []string{"Look at the login again", "{S}", "Test {S}", "Target: {S}", "ช่วยทดสอบเว็บ {S} ให้หน่อย", "Test {S}/login?a=1 and shop.example.com/cart", "Test {S}, but no DoS", "Test http://shop.example.com:8080/a"} {
		for _, text := range []string{fill(text), strings.ReplaceAll(fill(text), " ", "\r\n")} {
			if !only(text, 0) {
				t.Errorf("%q names another host", text)
			}
		}
	}
	others := []string{"{D}", "docs.example.org", "www.shop.example.com", "example.com", "10.0.0.7", "10.0.0.1 -- 10.0.0.9", "10.0.0.0/24", "10.0.0.xxx", "between 10.0.0.1 and 10.0.0.9", "ร้านค้า.ไทย", "localhost", "shop[.]example[.]com", "juiceshop:3000",
		"a1.oast.pro", "any subdomain of example.com", "*.shop.example.com", "例子.example.net", "example.com.münchen.example", "ร้านค้า.shop.example.com", "2001:db8::7", "pay.internal"}
	for _, extra := range others {
		for _, form := range []string{"{X}", "Test {S} and {X}", "{X}\n\n\fTest {S}", "Test {S}\n\n\f{X}"} {
			if text := fill(form, "{X}", fill(extra)); only(text, 0) {
				t.Errorf("%q names only the shop", text)
			}
		}
	}
	for text, want := range map[string]bool{
		"Test the shop": true, "Test shop.example.com": true, "Test shop.example.com/login": true, "Test shop.example.com:8443": true, "Test https://shop.example.com:8443/login": true,
		"Test {S}": false, "Test {S}/login": false, "Test shop.example.com:9000": false, "Test http://shop.example.com:8080": false,
		"Test https://shop.example.com:8443 and shop.example.com:9000": false,
	} {
		if only(fill(text), 8443) != want {
			t.Errorf("%q on port 8443: %v", text, !want)
		}
	}
	for text, want := range map[string]bool{"[2001:db8::7]:8443": true, "2001:db8::7": true, "[2001:db8::7]:9000": false, "2001:db8::8": false} {
		if readText(text, []ruleTarget{{host: "2001:db8::7"}}).namesOnly("2001:db8::7", 8443) != want {
			t.Errorf("%q: %v", text, !want)
		}
	}
}

// A later note may be about the host as soon as it names it, whatever it says.
func TestNoteMayNameTheHost(t *testing.T) {
	for text, want := range map[string]bool{
		"The contract for shop.example.com has expired": true, "หมดสัญญา {S}/login แล้ว": true, "Leave www.shop.example.com": true, "Nothing below example.com": true, "*.example.com": true, "Only shop[.]example[.]com": true,
		"No DoS": false, "Use docs.example.org": false, "pay.example.com is out of scope": false, "Stay below pay.shop.example.com": false, "10.0.0.0/24": false,
	} {
		if got := readText(fill(text), []ruleTarget{{host: "shop.example.com"}}).mayName("shop.example.com"); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
	for text, want := range map[string]bool{"10.0.0.0/24": true, "10.0.0.1-10.0.0.9": true, "10.0.0.6": false, "10.0.1.0/24": false, "10.0.0.xxx": true} {
		if got := readText(text, []ruleTarget{{host: "10.0.0.5"}}).mayName("10.0.0.5"); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

// The form fills in where the only host listens.
func TestURLOfTheOnlyHostIsFilledIn(t *testing.T) {
	allow := func(kind, pattern string) []db.AssetInterceptRule {
		return []db.AssetInterceptRule{{Enabled: true, Action: "allow", Kind: kind, Pattern: pattern}}
	}
	for _, c := range []struct {
		text  string
		rules []db.AssetInterceptRule
		want  string
	}{
		{"shop.example.com\n\n\fTest http://shop.example.com:8080/a", nil, "http://shop.example.com:8080"},
		{"shop.example.com\n\n\fTest http://shop.example.com:8080/a", allow("exact_domain", "shop.example.com"), "http://shop.example.com:8080"},
		{"Test shop.example.com", allow("exact_url", "http://shop.example.com:8080/"), "http://shop.example.com:8080"},
		{"Test our shop", allow("exact_domain", "shop.example.com"), shopURL},
		{"Test {S}", nil, shopURL},
	} {
		if p := (&Server{}).suggest(startInput{text: fill(c.text), allow: c.rules}); p.fill != c.want || !p.waits() {
			t.Errorf("%q with %v: %+v", c.text, c.rules, p)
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
	p := (&Server{}).suggest(startInput{text: fill("Target: {S}\nOut of scope: {D}"), allow: allow})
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
