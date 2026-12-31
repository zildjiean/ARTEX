package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func allowRule(kind, pattern string) db.AssetInterceptRule {
	return db.AssetInterceptRule{Enabled: true, Action: "allow", Kind: kind, Pattern: pattern}
}

// rootWith is the root of a task with these allow rules, "" for none.
func rootWith(text string, rules ...db.AssetInterceptRule) string {
	for i := range rules {
		rules[i].ID = int64(i + 1)
	}
	scheme, host, port, ok := parseTarget(rootText(text, exactAllowTargets(rules)...))
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s://%s:%d", scheme, host, port)
}

// What the text excludes is never the root, also when an exact allow rule of the
// task names it. A rule for a host that the text does not name is no target beside a text
// that names others.
func TestExcludedAllowRuleGivesNoRoot(t *testing.T) {
	type rules = []db.AssetInterceptRule
	domain := func(p string) db.AssetInterceptRule { return allowRule("exact_domain", p) }
	ip := func(p string) db.AssetInterceptRule { return allowRule("exact_ip", p) }
	page := func(p string) db.AssetInterceptRule { return allowRule("exact_url", p) }
	for _, c := range []struct {
		name, text string
		allow      rules
		want       string
	}{
		{"domain", "Test the shop. Do not test docs.example.org.", rules{domain("docs.example.org")}, ""},
		{"domain, other rule", "Do not test docs.example.org.", rules{domain("docs.example.org"), domain("shop.example.com")}, ""},
		{"domain behind its name", "docs.example.org is out of scope.", rules{domain("docs.example.org")}, ""},
		{"domain in another spelling", "Do not test Docs.Example.ORG", rules{domain("docs.example.org.")}, ""},
		{"internationalized domain", "Do not test bücher.example.", rules{domain("xn--bcher-kva.example")}, ""},
		{"domain with an underscore", "Do not test my_app.example.com.", rules{domain("my_app.example.com")}, ""},
		{"list in quotes", "Exclude `docs.example.org`, `www.example.org`.", rules{domain("docs.example.org"), domain("www.example.org")}, ""},
		{"list behind the names", "a.example.org, b.example.org and c.example.org are out of scope.", rules{domain("a.example.org"), domain("b.example.org"), domain("c.example.org")}, ""},
		{"both", "a.example.org and b.example.org are both out of scope.", rules{domain("a.example.org")}, ""},
		{"next to the target", "Target: shop.example.com\nOut of scope: docs.example.org", rules{domain("docs.example.org"), domain("shop.example.com")}, "https://shop.example.com:443"},
		{"list with a page", "Do not test a.example.org/guide, b.example.org.", rules{domain("b.example.org")}, ""},
		{"list with slashes", "Do not test a.example.org/b.example.org.", rules{domain("b.example.org")}, ""},
		{"subdomain of an excluded domain", "Do not test example.org.", rules{domain("docs.example.org")}, ""},
		{"subdomain that the text names", "Target: docs.example.org\nDo not test: example.org", rules{domain("docs.example.org")}, "https://docs.example.org:443"},
		{"parent of an excluded domain", "Do not test docs.example.org.", rules{domain("example.org")}, ""},
		{"rule for a URL on it", "Do not test docs.example.org.", rules{page("https://docs.example.org/login")}, ""},
		{"Thai", "ห้ามทดสอบ docs.example.org", rules{domain("docs.example.org")}, ""},

		{"host without a dot", "Do not test juiceshop.", rules{page("http://juiceshop:3000/")}, ""},
		{"host without a dot, port", "Do not test juiceshop:3000", rules{page("http://juiceshop:3000/")}, ""},
		{"host without a dot behind its name", "juiceshop is out of scope", rules{page("http://juiceshop:3000/")}, ""},
		{"host without a dot, Thai", "ห้ามทดสอบ juiceshop", rules{page("http://juiceshop:3000/")}, ""},
		{"host without a dot, Thai glued", "ห้ามทดสอบjuiceshop", rules{page("http://juiceshop:3000/")}, ""},
		{"a text without a host", "Do not test webgoat.", rules{page("http://juiceshop:3000/")}, "http://juiceshop:3000"},

		{"IPv4", "Do not test 10.0.0.5.", rules{ip("10.0.0.5")}, ""},
		{"IPv6 in another spelling", "Do not test 2001:DB8:0::7.", rules{ip("2001:db8::7")}, ""},
		{"IPv6 URL", "Do not test http://[2001:db8::7]:80/", rules{page("http://[2001:db8::7]/")}, ""},
		{"IPv6 behind its name", "[2001:db8::7]:8080 is out of scope", rules{page("http://[2001:db8::7]/")}, ""},
		{"network", "Exclude 10.0.0.0/24.", rules{ip("10.0.0.5"), ip("10.0.1.5")}, ""},
		{"network behind its name", "10.0.0.0/24 is out of scope", rules{ip("10.0.0.5")}, ""},
		{"network with host bits", "Exclude 10.0.0.9/24", rules{ip("10.0.0.5")}, ""},
		{"network, Thai", "ห้ามทดสอบ 10.0.0.0/24", rules{ip("10.0.0.5")}, ""},
		{"network, Thai heading", "นอกขอบเขต:\n- 10.0.0.0/24\n- 10.0.2.0/24", rules{ip("10.0.2.5")}, ""},
		{"IPv6 network", "Exclude 2001:db8::/32", rules{page("http://[2001:db8::7]/")}, ""},
		{"range", "Exclude 10.0.0.1-10.0.0.20 and 10.0.0.40-50.", rules{ip("10.0.0.5"), ip("10.0.0.45"), ip("10.0.0.30")}, ""},
		{"range with spaces", "Exclude 10.0.0.1 - 10.0.0.20", rules{ip("10.0.0.5")}, ""},

		{"URL", "Do not test https://docs.example.org", rules{page("https://docs.example.org")}, ""},
		{"not to use a page is not to use its host", "Do not use https://docs.example.org/guide.", rules{domain("docs.example.org")}, ""},
		{"the same with words between", "Do not use the docs at https://docs.example.org/guide.", rules{domain("docs.example.org")}, ""},
		{"the same in Thai", "ห้ามใช้ https://docs.example.org/guide", rules{domain("docs.example.org")}, ""},
		{"excluded page", "Do not test https://shop.example.com/admin.", rules{page("https://shop.example.com/admin")}, ""},
		{"page below an excluded one", "Do not test shop.example.com/admin", rules{page("https://shop.example.com/admin/users?id=1")}, ""},
		{"another page", "Do not test https://shop.example.com/admin.", rules{page("https://shop.example.com/administration")}, ""},
		{"excluded page, its host", "Do not test https://shop.example.com/admin.", rules{domain("shop.example.com")}, ""},
		{"excluded page of the target", "Target: https://shop.example.com\nDo not test https://shop.example.com/admin", rules{domain("shop.example.com")}, "https://shop.example.com:443"},
		{"excluded page that the rule names", "Target: https://shop.example.com\nDo not test https://shop.example.com/admin", rules{page("https://shop.example.com/admin/users")}, ""},

		{"port", "Do not test shop.example.com:8443.", rules{page("https://shop.example.com:8443/login")}, ""},
		{"default port", "Do not test shop.example.com:443.", rules{domain("shop.example.com")}, ""},

		{"wildcard", "Do not test *.example.org.", rules{domain("docs.example.org")}, ""},
		{"wildcard and its own name", "Do not test *.example.org.", rules{domain("example.org")}, ""},
		{"wildcard behind its name", "*.example.org is out of scope", rules{domain("a.docs.example.org")}, ""},
		{"wildcard URL", "Exclude https://*.example.org", rules{domain("docs.example.org")}, ""},
		{"wildcards in a list", "Exclude *.example.org, *.example.net", rules{domain("docs.example.net")}, ""},
		{"all other hosts", "Target: shop.example.com; all other *.example.org are out of scope", rules{domain("docs.example.org")}, ""},
		{"wildcard of another domain", "Do not test *.example.org.", rules{domain("notexample.org")}, ""},
	} {
		if got := rootWith(c.text, c.allow...); got != c.want && !(c.want == "" && warned(c.text, got)) {
			t.Errorf("%s: %q gives %q, want %q", c.name, c.text, got, c.want)
		}
	}
}

// The same kinds hold for the target that the text itself names. A narrower
// exclusion leaves a wide target its root.
func TestExclusionKindsApplyToLabelledTarget(t *testing.T) {
	for text, want := range map[string]string{
		"Target: 10.0.0.5. Do not test 10.0.0.0/24.":                                  "",
		"Target: 10.0.0.5. Exclude 10.0.0.1-10.0.0.20.":                               "",
		"เป้าหมาย: 10.0.0.5\nห้ามทดสอบ 10.0.0.0/24":                                   "",
		"Target: 10.0.0.5\nDo not test 10.0.0.6":                                      "http://10.0.0.5:80",
		"Target: 10.0.0.5. Do not scan the rest of 10.0.0.0/24.":                      "",
		"เป้าหมาย: 10.0.0.5\nห้ามสแกนเครื่องอื่นใน 10.0.0.0/24":                       "",
		"Exclude 10.0.0.0/24\nTarget: https://shop.example.com":                       "https://shop.example.com:443",
		"Target: https://shop.example.com. Do not test shop.example.com:443.":         "",
		"Target: https://example.com\nDo not test admin.example.com.":                 "https://example.com:443",
		"Target: https://example.com. Do not test *.example.com.":                     "",
		"Target: https://example.com\nOut of scope: https://example.com/admin":        "https://example.com:443",
		"Target: https://example.com. Do not use https://example.com/old":             "https://example.com:443",
		"Target: the shop (2001:db8::7) https://shop.example.com\nห้ามทำ DoS":         "",
		"Target: https://shop.example.com\nExcluded: a.example.org and b.example.org": "https://shop.example.com:443",
	} {
		if got := rootOf(text); got != want {
			t.Errorf("%q: root %q, want %q", text, got, want)
		}
	}
}

// Where this fork is stricter than BaaRai/ARTEX#1273 on purpose (patch V): any
// word of a restriction before a host counts, also one that limits only a port or
// an action. The agents still read the whole text; only the root asset is missing.
func TestExclusionStaysStricterThanUpstream(t *testing.T) {
	for _, c := range []struct {
		text string
		rule db.AssetInterceptRule
	}{
		{"Do not test shop.example.com:8443.", allowRule("exact_url", "https://shop.example.com/login")},
		{"Do not brute force juiceshop.", allowRule("exact_url", "http://juiceshop:3000/")},
		{"Do not brute force shop.example.com.", allowRule("exact_domain", "shop.example.com")},
		{"Do not test shop.example.com/admin.", allowRule("exact_domain", "shop.example.com")},
		{"Do not exclude shop.example.com.", allowRule("exact_domain", "shop.example.com")},
	} {
		if got := rootWith(c.text, c.rule); got != "" && !warned(c.text, got, exactAllowTargets([]db.AssetInterceptRule{c.rule})...) {
			t.Errorf("%q: root %q, want none", c.text, got)
		}
	}
	if got := rootOf("Target: https://a.example.com; all other *.example.com are out of scope"); got != "" {
		t.Errorf("all other hosts: root %q, want none", got)
	}
}

// With ARTEX_START_FINGERPRINT=on the server fetches a page only for a text
// without any restriction, so no excluded page is a probe or a redirect target.
func TestNoStartFingerprintWithAnExclusion(t *testing.T) {
	t.Setenv("ARTEX_START_FINGERPRINT", "on")
	if !startFingerprint("Capture the flag on https://shop.example.com/") {
		t.Fatal("the setting has no effect")
	}
	for _, what := range []string{"https://shop.example.com/login", "shop.example.com/admin", "10.0.0.0/24", "10.0.0.1-20", "*.example.com", "juiceshop", "2001:db8::7", "shop.example.com:8443"} {
		for _, text := range []string{"Do not test {W}", "Exclude {W}", "{W} is out of scope", "Avoid {W}", "Never touch {W}", "Skip {W}", "Everything except {W}", "ห้ามทดสอบ {W}", "ยกเว้น {W}"} {
			text = strings.ReplaceAll(text, "{W}", what) + "\nCapture the flag on https://shop.example.com/"
			if startFingerprint(text) {
				t.Errorf("%q: the server would fetch the page", text)
			}
		}
	}
}

func TestExclusionsAreFastInLongTexts(t *testing.T) {
	for _, unit := range []string{"10.0.0.0/24, ", "2001:db8::7 ", "a.example.org/x, ", "juiceshop ", "*.example.org and ", ":::::", "10.0.0.1-", "a.example.org/"} {
		start := time.Now()
		rootWith("Do not test "+strings.Repeat(unit, 20000/len(unit))+" are out of scope", allowRule("exact_url", "http://juiceshop:3000/"), allowRule("exact_domain", "b.example.net"))
		d := time.Since(start)
		t.Logf("%q: %v", unit, d)
		if d > 10*time.Second {
			t.Errorf("20 KB of %q took %v", unit, d)
		}
	}
}
