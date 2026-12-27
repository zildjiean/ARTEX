package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestParseTargetURLFollowedByPunctuation(t *testing.T) {
	cases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		{"Assess http://juiceshop:3000, then report.", "http", "juiceshop", 3000},
		{"Assess http://juiceshop:3000.", "http", "juiceshop", 3000},
		{"Scope: http://juiceshop:3000; nothing else", "http", "juiceshop", 3000},
		{"The lab (http://juiceshop:3000) is ours", "http", "juiceshop", 3000},
		{"Test https://app.example.com:8080, only the API", "https", "app.example.com", 8080},
		{"Target is https://example.com.", "https", "example.com", 443},
		{"Start at https://example.com/login?next=/a, then pivot", "https", "example.com", 443},
		{"http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Assess http://juiceshop.", "http", "juiceshop", 80},
		{"Assess http://10.0.0.5.", "http", "10.0.0.5", 80},
		{"Assess http://juiceshop:3000。", "http", "juiceshop", 3000},
		{"Assess “http://juiceshop:3000”", "http", "juiceshop", 3000},
		{"See https://en.wikipedia.org/wiki/Foo_(bar).", "https", "en.wikipedia.org", 443},
		{"(https://en.wikipedia.org/wiki/Foo_(bar))", "https", "en.wikipedia.org", 443},
		{"http://[::1]", "http", "::1", 80},
		{"http://[::1]:8080", "http", "::1", 8080},
		{"Assess http://[fd00::10].", "http", "fd00::10", 80},
		{"[http://[::1]:8080]", "http", "::1", 8080},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = %q, %q, %d, %v; want %q, %q, %d, true",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
}

func TestParseTargetPrefersURLOverIncidentalNames(t *testing.T) {
	cases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		// A path, a file or a product before the URL is not the target.
		{"Test SQLi on /login.php at http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Test SQLi on login.php at http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Target login.do at http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Test admin/login.do at https://shop.example.com", "https", "shop.example.com", 443},
		{"Follow notes.md, then test http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Test the ASP.NET login at https://shop.example.com", "https", "shop.example.com", 443},
		{"Mail admin@example.org, then test https://shop.example.com", "https", "shop.example.com", 443},
		{"Assess http://juiceshop:3000 and compare with example.com", "http", "juiceshop", 3000},
		// A URL on the named target is more precise than the bare name.
		{"Target example.com, start at https://app.example.com:8443/login", "https", "app.example.com", 8443},
		// An excluded name is not the target.
		{"Do not target example.org; test https://shop.example.com", "https", "shop.example.com", 443},
		{"Exclude *.example.org and test https://shop.example.com", "https", "shop.example.com", 443},
		// A name the text calls the target wins over a later reference URL.
		{"Full pentest of *.example.co.th. Resolve names with DoH at https://dns.google/resolve.", "https", "example.co.th", 443},
		{"Target example.com; use https://crt.sh for OSINT", "https", "example.com", 443},
		{"Target 10.0.0.5:8080, check https://example.org later", "http", "10.0.0.5", 8080},
		// File names are skipped, longer names under the same TLDs are not.
		{"Read notes.md and report.pdf, then test example.com", "https", "example.com", 443},
		{"Test www.example.com.py", "https", "www.example.com.py", 443},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = %q, %q, %d, %v; want %q, %q, %d, true",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
	if _, h, _, ok := parseTarget("Summarise README.md and config.yml"); ok {
		t.Errorf("file names only: got target %q", h)
	}
}

// The earliest name in the text is the target unless its own surroundings say
// otherwise, whatever its form, its language and the length of the text.
func TestParseTargetKeepsEarliestTarget(t *testing.T) {
	cases := []struct{ text, want string }{
		// A later excluded or reference URL is not the target.
		{"Scan example.com, do not use https://dns.google", "https://example.com:443"},
		{"No, target example.com; https://dns.google", "https://example.com:443"},
		{"Scan example.com and https://dns.google", "https://example.com:443"},
		{"Scan example.com with resolver at https://dns.google", "https://example.com:443"},
		{"Scan example.com; docs at https://docs.example.com", "https://example.com:443"},
		{"Target " + strings.Repeat("x", 250) + " example.com https://dns.google", "https://example.com:443"},
		// Neither is a later IP; an earlier one is.
		{"Scan example.com from 10.0.0.5", "https://example.com:443"},
		{"Pentest example.com using resolver 10.0.0.5", "https://example.com:443"},
		{"Test example.com and 10.0.0.5", "https://example.com:443"},
		{"Test 10.0.0.5 and example.com", "http://10.0.0.5:80"},
		// Only the excluded names are passed over.
		{"exclude admin.example.com, target app.example.com; resolver https://dns.google", "https://app.example.com:443"},
		{"Exclude a.example.com, b.example.com and c.example.com; target example.org", "https://example.org:443"},
		{"Do not use https://dns.google, scan example.com", "https://example.com:443"},
		{"Do not target example.com", "https://example.com:443"},
		// A limit on an action, a part of a site or a double negation excludes no host.
		{"Do not scan example.com at night; resolver https://dns.google", "https://example.com:443"},
		{"Exclude example.com/admin; resolver https://dns.google", "https://example.com:443"},
		{"Do not test https://example.com/admin. Resolver https://dns.google", "https://example.com:443"},
		{"Do not exclude example.com; resolver https://dns.google", "https://example.com:443"},
		{"Target example.com, do not start at https://app.example.com", "https://example.com:443"},
		// Thai.
		{"เป้าหมาย example.com ใช้ resolver https://dns.google/dns-query", "https://example.com:443"},
		{"ทดสอบ example.com จาก 10.0.0.5 ห้ามใช้ https://dns.google", "https://example.com:443"},
		{"ยกเว้น admin.example.com, เป้าหมาย app.example.com; resolver https://dns.google", "https://app.example.com:443"},
		{"ห้ามทดสอบ example.org ให้ทดสอบ https://shop.example.com", "https://shop.example.com:443"},
		{"ทดสอบ SQLi ที่ /login.php บน http://juiceshop:3000", "http://juiceshop:3000"},
		// A bare "at" does not move a host name to another host; explicit wording does.
		{"Audit of example.com at https://dns.google", "https://example.com:443"},
		{"Scan example.com at https://dns.google", "https://example.com:443"},
		{"Test example.com at https://dns.google", "https://example.com:443"},
		{"Target example.com (at https://dns.google)", "https://example.com:443"},
		{"ทดสอบ example.com ที่ https://dns.google", "https://example.com:443"},
		{"Scan example.com at https://example.com:8443", "https://example.com:8443"},
		{"Target example.com is at https://shop.example.org", "https://shop.example.org:443"},
		{"login.do at http://juiceshop:3000", "http://juiceshop:3000"},
		{"Target example.com ห้ามเริ่มที่ https://app.example.com", "https://example.com:443"},
		// Pages, paths and mail addresses, but not other names after a slash or @.
		{"Check login.php for SQLi. Site: http://juiceshop:3000", "http://juiceshop:3000"},
		{"Contact john.smith@example.org, target example.com", "https://example.com:443"},
		{"ssh root@host.example.com, docs https://example.org", "https://host.example.com:443"},
		{"Scan wss://ws.example.com, docs https://example.org", "https://ws.example.com:443"},
		{"Scan dev/staging.example.com, docs https://example.org", "https://staging.example.com:443"},
		{"app.example.com staging on https://juiceshop:3000", "https://juiceshop:3000"},
		// A name that may be a file gives way to any other.
		{"Read www.example.com.md, then test http://juiceshop:3000", "http://juiceshop:3000"},
		{"Read report.final.md, unpack example.com.zip", "://:0"},
	}
	for _, c := range cases {
		scheme, host, port, _ := parseTarget(c.text)
		if got := fmt.Sprintf("%s://%s:%d", scheme, host, port); got != c.want {
			t.Errorf("parseTarget(%q) = %s, want %s", c.text, got, c.want)
		}
	}
}

// Every negating cue before every exclusion cue the parser knows keeps the name.
func TestParseTargetExclusionCues(t *testing.T) {
	check := func(text, want string) {
		t.Helper()
		if _, host, _, _ := parseTarget(text); host != want {
			t.Errorf("parseTarget(%q) = %s, want %s", text, host, want)
		}
	}
	cues := slices.Clone(exclusionCues)
	for _, p := range prohibitionCues {
		cues = append(cues, p)
		for _, action := range prohibitedActions {
			cues = append(cues, p+" "+action)
			if action[0] >= utf8.RuneSelf {
				cues = append(cues, p+action)
			}
		}
	}
	for _, cue := range cues {
		check(cue+" example.com; test https://shop.example.com", "shop.example.com")
		for _, neg := range negatingCues {
			for _, sep := range []string{" ", ""} {
				if sep == "" && neg[0] < utf8.RuneSelf && cue[0] < utf8.RuneSelf {
					continue // two English words need a space
				}
				check(neg+sep+cue+" example.com; resolver https://dns.google", "example.com")
				check(neg+sep+cue+" example.com ให้ทดสอบ https://shop.example.com", "example.com")
			}
		}
	}
}

func TestExactAllowTargets(t *testing.T) {
	rules := []db.AssetInterceptRule{
		{ID: 5, Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "www.example.com"},
		{ID: 2, Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: "example.co.th"},
		{ID: 1, Enabled: false, Action: "allow", Kind: "exact_domain", Pattern: "disabled.example"},
		{ID: 3, Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "blocked.example"},
		{ID: 4, Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "example.co.th"},
	}
	first := func(rules []db.AssetInterceptRule) string {
		if r := exactAllowTargets(rules); len(r) > 0 {
			return r[0].seed
		}
		return ""
	}
	if got := first(rules); got != "https://example.co.th" {
		t.Fatalf("exactAllowTargets: first is %q, want https://example.co.th", got)
	}
	if got := first([]db.AssetInterceptRule{{ID: 1, Enabled: true, Action: "allow", Kind: "exact_ip", Pattern: "10.0.0.7"}}); got != "10.0.0.7" {
		t.Fatalf("exact_ip: got %q", got)
	}
	if got := first([]db.AssetInterceptRule{{ID: 1, Enabled: true, Action: "allow", Kind: "exact_url", Pattern: "http://app.local:8080/login"}}); got != "http://app.local:8080/login" {
		t.Fatalf("exact_url: got %q", got)
	}
	if got := first([]db.AssetInterceptRule{{ID: 1, Enabled: true, Action: "allow", Kind: "cidr", Pattern: "10.0.0.0/24"}}); got != "" {
		t.Fatalf("cidr must not seed: got %q", got)
	}
}
