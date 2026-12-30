package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestParseTargetURLFollowedByPunctuation(t *testing.T) {
	t.Parallel()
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

func TestGoalHostWithIPv4PrefixIsNotTheIP(t *testing.T) {
	t.Parallel()
	cases := []struct{ target, host, targetURL string }{
		{"10.0.0.1.nip.io:8080", "10.0.0.1.nip.io", "http://10.0.0.1.nip.io:8080"},
		// With one label after the address, a port or a path shows that it is a host.
		{"10.0.0.1.com:8080", "10.0.0.1.com", "http://10.0.0.1.com:8080"},
		{"10.0.0.1.com:8080/login", "10.0.0.1.com", "http://10.0.0.1.com:8080/login"},
		// An IP named after the host is not the target.
		{"10.0.0.1.nip.io:8080 and 10.0.0.2", "10.0.0.1.nip.io", "http://10.0.0.1.nip.io:8080"},
		// An IP in the path of that host is not the target.
		{"10.0.0.1.nip.io:8080/192.168.1.5", "10.0.0.1.nip.io", "http://10.0.0.1.nip.io:8080/192.168.1.5"},
		{"10.0.0.1.api.xn--p1ai:8080", "10.0.0.1.api.xn--p1ai", "http://10.0.0.1.api.xn--p1ai:8080"},
		{"10.0.0.1.api.XN--P1AI:8080", "10.0.0.1.api.xn--p1ai", "http://10.0.0.1.api.xn--p1ai:8080"},
	}
	for _, c := range cases {
		goal := "Audit " + c.target + " for SQL injection"
		if scheme, host, port, ok := parseTarget(goal); !ok || scheme != "http" || host != c.host || port != 8080 {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, %v); want (http, %s, 8080, true)", goal, scheme, host, port, ok, c.host)
		}
		if kind, value, u, ok := parseInitialGoalTarget(goal, nil, false); !ok || kind != "subdomain" || value != c.host || u != c.targetURL {
			t.Errorf("parseInitialGoalTarget(%q) = (%q, %q, %q, %v); want (subdomain, %s, %s, true)", goal, kind, value, u, ok, c.host, c.targetURL)
		}
	}
}

// A long dotted run must be scanned once, not once per IPv4 match in it. The
// linear scan takes milliseconds; the quadratic one takes far over the limit.
func TestGoalLongDottedRunIsLinear(t *testing.T) {
	host := strings.Repeat("1.1.1.1.", 32<<10) + "nip.io"
	start := time.Now()
	if _, got, port, ok := parseTarget(host + ":8080"); !ok || got != host || port != 8080 {
		t.Errorf("parseTarget: got a %d-byte host, port %d, %v; want the full %d-byte host on 8080", len(got), port, ok, len(host))
	}
	if kind, got, _, ok := parseInitialGoalTarget(host+":8080", nil, false); !ok || kind != "subdomain" || got != host {
		t.Errorf("parseInitialGoalTarget: got kind %q, a %d-byte host, %v; want the full %d-byte host", kind, len(got), ok, len(host))
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("parsing a %d-byte goal took %v", len(host), d)
	}
}

func TestGoalTargetIPv4Controls(t *testing.T) {
	t.Parallel()
	cases := []struct {
		text      string
		scheme    string
		host      string
		port      int
		kind      string
		targetURL string
	}{
		{"Audit 10.0.0.1 for SQL injection", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.1:8080 for SQL injection", "http", "10.0.0.1", 8080, "ip", "http://10.0.0.1:8080"},
		{"Audit 10.0.0.1.", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit http://10.0.0.1/ for XSS", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1/"},
		{"Scan 10.0.0.1-10.0.0.20", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Scan 10.0.0.1-20", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Scan 10.0.0.1:8080-8090", "http", "10.0.0.1", 8080, "ip", "http://10.0.0.1:8080"},
		{"Audit 10.0.0.1.Then report", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Read 10.0.0.1.md", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.2 and 10.0.0.1.nip.io", "http", "10.0.0.2", 80, "ip", "http://10.0.0.2"},
		{"Audit 10.0.0.1.foo.notatld and 10.0.0.2", "http", "10.0.0.2", 80, "ip", "http://10.0.0.2"},
		{"Audit 10.0.0.1.foo.notatld and 10.0.0.2:8080 and example.com:9090", "http", "10.0.0.2", 8080, "ip", "http://10.0.0.2:8080"},
		// A match that ends inside a longer name is not a host.
		{"Audit 10.0.0.1.foo.com1", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.1.foo.com-2", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Audit 10.0.0.1.foo.com.c0m", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		{"Mail bob@10.0.0.1.nip.io about 10.0.0.2", "http", "10.0.0.1", 80, "ip", "http://10.0.0.1"},
		// An invalid IP does not hide the domain after it.
		{"Audit 10.0.0.1.foo.notatld and 999.999.999.999 and example.com", "https", "example.com", 443, "subdomain", "https://example.com"},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, %v); want (%q, %q, %d, true)",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
		kind, value, u, ok := parseInitialGoalTarget(c.text, nil, false)
		if !ok || kind != c.kind || value != c.host || u != c.targetURL {
			t.Errorf("parseInitialGoalTarget(%q) = (%q, %q, %q, %v); want (%q, %q, %q, true)",
				c.text, kind, value, u, ok, c.kind, c.host, c.targetURL)
		}
	}
}

func TestParseTargetSkipsAndroidPackagesAndKeepsWebDomains(t *testing.T) {
	t.Parallel()
	nonWebCases := []string{
		"Assess Android APK oversecured.ovaa for security vulnerabilities",
		"Audit b3nac.injuredandroid on emulator-5554",
		"Pentest jakhar.aseem.diva Android application",
		"Analyze com.insecureshop APK in /workspace/insecureshop.apk",
		"Analyze /workspace/ovaa.apk for hardcoded secrets",
		"Inspect package com.example.shop for exported activities",
		"Test Android app com.example.app deep links",
		"Check android:com.example.bank and content://com.example.bank.provider/users",
		"Launch oversecured.ovaa/.activities.WebViewActivity",
		"Inspect intent oversecured://ovaa.app/open",
	}
	for _, text := range nonWebCases {
		if scheme, host, port, ok := parseTarget(text); ok {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, true); want ok=false", text, scheme, host, port)
		}
	}

	webCases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		{"Assess example.com for vulnerabilities", "https", "example.com", 443},
		{"Audit api.target.io endpoints", "https", "api.target.io", 443},
		{"Assess demo.github.io static site", "https", "demo.github.io", 443},
		{"Test http://app.local:8080/login", "http", "app.local", 8080},
		{"Test http://ctf.local/flag", "http", "ctf.local", 80},
		{"Test ctf.local challenges", "https", "ctf.local", 443},
		{"Test app.local:8080 directly", "http", "app.local", 8080},
		{"Assess Android app oversecured.ovaa against backend api.target.io", "https", "api.target.io", 443},
		{"Assess com.insecureshop with API https://shop.example.com/api", "https", "shop.example.com", 443},
	}
	for _, c := range webCases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = (%q, %q, %d, %v); want (%q, %q, %d, true)",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
}

func TestParseTargetForTaskRespectsAppScopeAndAndroidProfile(t *testing.T) {
	t.Parallel()
	// Even when a package ID ends in a real ICANN gTLD (.shop, .app, .bank),
	// matching an app scope or running under android_apk must never seed it as
	// a web service/domain asset.
	appScopes := map[string]bool{
		"com.example.shop": true,
		"acme.mobile.app":  true,
	}
	for _, text := range []string{
		"Assess com.example.shop",
		"Assess acme.mobile.app",
		"Test oversecured.ovaa and com.insecureshop",
	} {
		if scheme, host, port, ok := parseTargetForTask(text, appScopes, false); ok {
			t.Errorf("parseTargetForTask(%q, appScopes, false) = (%q, %q, %d, true); want ok=false", text, scheme, host, port)
		}
	}

	// Under android_apk profile (before app scopes may even be inserted), bare
	// reverse-DNS packages like com.example.shop are skipped, while explicit
	// backend URLs or real web domains are still parsed.
	if scheme, host, port, ok := parseTargetForTask("Assess com.example.shop", nil, true); ok {
		t.Errorf("parseTargetForTask android_apk(%q) = (%q, %q, %d, true); want ok=false", "Assess com.example.shop", scheme, host, port)
	}
	if scheme, host, port, ok := parseTargetForTask("Assess com.example.shop backend https://api.example.com", appScopes, true); !ok || scheme != "https" || host != "api.example.com" || port != 443 {
		t.Errorf("parseTargetForTask explicit backend = (%q, %q, %d, %v); want (https, api.example.com, 443, true)", scheme, host, port, ok)
	}
	if scheme, host, port, ok := parseTargetForTask("Assess com.example.shop backend api.target.io", appScopes, true); !ok || scheme != "https" || host != "api.target.io" || port != 443 {
		t.Errorf("parseTargetForTask bare backend = (%q, %q, %d, %v); want (https, api.target.io, 443, true)", scheme, host, port, ok)
	}
}
