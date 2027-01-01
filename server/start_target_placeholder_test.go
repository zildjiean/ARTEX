package server

import (
	"bufio"
	"os"
	"slices"
	"strings"
	"testing"
)

// The example in a template is never offered and never taken, and the form says that the
// placeholder is still there.
func TestPlaceholderIsNoTarget(t *testing.T) {
	const thai = "เป้าหมาย: <TARGET URL เต็ม เช่น https://www.shop.example.com/> และทุก subdomain ของ shop.example.com (asset อื่นจดว่า out-of-scope ห้ามทดสอบ).\nใช้ https://crt.sh และ https://docs.example.org"
	for _, c := range []struct{ text, placeholder, fill, found string }{
		{thai, "<TARGET URL เต็ม เช่น https://www.shop.example.com/>", "", docsURL + " https://crt.sh"},
		{strings.Replace(thai, "<TARGET URL เต็ม เช่น https://www.shop.example.com/>", "https://pay.example.net", 1), "", "https://pay.example.net", "https://pay.example.net " + shopURL + " " + docsURL + " https://crt.sh"},
		{"Target: <your host, for example shop.example.com>", "<your host, for example shop.example.com>", "", ""},
		{"Target: <TARGET URL>", "<TARGET URL>", "", ""},
		{"Target: {{target}}\nTest it", "{{target}}", "", ""},
		{"Target: [URL, e.g. https://shop.example.com]", "[URL, e.g. https://shop.example.com]", "", ""},
		{"Target: <https://shop.example.com>", "", shopURL, shopURL},
		{"Target: <https://shop.example.com|the shop>", "", shopURL, shopURL},
		{"Test {S}. Report: <table> <time of the test>", "", shopURL, shopURL},
		{"Test {S} with <img src=https://docs.example.org/x>", "", "", shopURL + " " + docsURL},
		{`Send {"url": "https://shop.example.com"}`, "", "", shopURL},
		{"Test {S} [the page of the shop]", "", shopURL, shopURL},
	} {
		p := (&Server{}).suggest(startInput{text: fill(c.text)})
		var found []string
		for _, f := range p.found {
			found = append(found, f.Target)
		}
		if p.unfilled != c.placeholder || p.fill != fill(c.fill) || strings.Join(found, " ") != fill(c.found) || !p.waits() {
			t.Errorf("%q: placeholder %q, fills %q, offers %q", c.text, p.unfilled, p.fill, found)
		}
	}
	// Every host needs the second confirmation when it stands in the placeholder, and no more.
	for target, doubtful := range map[string]bool{"https://www.shop.example.com/": true, "shop.example.com": true, "http://shop.example.com:8080": true, "pay.shop.example.com": false, "https://pay.example.net": false} {
		_, err := (&Server{}).check(startInput{text: thai}, startOptions{Target: target, preview: true})
		refusal, _ := err.(*targetRefusal)
		if doubtful != (refusal != nil && refusal.Code == "target_confirm" && slices.Contains(refusal.Reasons, confirmBracket)) {
			t.Errorf("%s: %v", target, err)
		}
		if _, err := (&Server{}).check(startInput{text: thai}, startOptions{Target: target, ConfirmTarget: true}); err != nil {
			t.Errorf("%s, confirmed: %v", target, err)
		}
	}
}

// A host that stands only in brackets or quotes beside other words may be a placeholder in a
// form that no list has. It is not filled in, and it needs the second confirmation. A person
// can still choose it.
func TestHostInBracketsIsDoubtful(t *testing.T) {
	doubtful := []string{
		"Target: <TARGET URL\nhttps://shop.example.com>",
		"Target: ＜TARGET URL https://shop.example.com＞",
		"Target: (TARGET URL https://shop.example.com)",
		"Target: «TARGET URL https://shop.example.com»",
		"Target: “TARGET URL https://shop.example.com”",
		`Target: "TARGET URL https://shop.example.com"`,
		"Target: 'TARGET URL https://shop.example.com'",
		"Target: `TARGET URL https://shop.example.com`",
		"Target: <TARGET URL | https://shop.example.com>",
		"Target: ${TARGET_URL:-https://shop.example.com}",
		"Target: «the shop [https://shop.example.com]»",
		"Target: <TARGET URL [https://shop.example.com]>",
		"Target: <TARGET URL, for example https://shop.example.com>",
		"Target: <<TARGET <URL> https://shop.example.com>>",
		"Target: <" + strings.Repeat("the address of the shop ", 20) + "https://shop.example.com>",
		"Target:\n[TARGET URL https://shop.example.com]",
		strings.Repeat("＜", 200) + "TARGET URL https://shop.example.com＞",
		"Contact: <admin of shop.example.com>",
		"เป้าหมาย: [https://shop.example.com หน้าร้าน]",
		"Target: 【https://shop.example.com 商店】",
	}
	for _, text := range doubtful {
		in := startInput{text: text}
		if p := (&Server{}).suggest(in); p.fill != "" {
			t.Errorf("%q: fills in %q", text, p.fill)
		}
		_, err := (&Server{}).check(in, startOptions{Target: shopURL})
		if refusal, _ := err.(*targetRefusal); refusal == nil || refusal.Code != "target_confirm" || !slices.Contains(refusal.Reasons, confirmBracket) {
			t.Errorf("%q: %v", text, err)
		}
		plan, err := (&Server{}).check(in, startOptions{Target: shopURL, ConfirmTarget: true})
		if err != nil {
			t.Errorf("%q, confirmed: %v", text, err)
		}
		if len(plan.lines) == 0 {
			t.Errorf("%q: no line to compare", text)
		}
	}
	for _, text := range []string{
		"Target: https://shop.example.com",
		"Target: <https://shop.example.com>",
		"Target: (https://shop.example.com)",
		`Target: "https://shop.example.com/login?a=b"`,
		"Target: [https://shop.example.com](https://shop.example.com)",
		"Target: https://shop.example.com (the shop)",
		"Target: https://shop.example.com\nIt's the customer's shop.",
		"Target: shop.example.com และทุก subdomain ของ shop.example.com (ทั้งหมด)\nAccount: <มี (ใส่ไว้ใน credential ของ task) หรือ ไม่มี>",
	} {
		p := (&Server{}).suggest(startInput{text: text})
		if _, err := (&Server{}).check(startInput{text: text}, startOptions{Target: p.fill}); hostOf(p.fill) != "shop.example.com" || p.unfilled != "" || err != nil {
			t.Errorf("%q: fills in %q, placeholder %q, %v", text, p.fill, p.unfilled, err)
		}
	}
}

// A placeholder needs no brackets: behind a target label stand words that call the host an
// example, or the word "target" once more. It is named, and its example is neither filled in
// nor offered, unless the text names the host elsewhere, too.
func TestPlaceholderWithoutBrackets(t *testing.T) {
	const own = "\nReport: https://docs.example.org"
	for _, c := range []struct {
		text, placeholder string
	}{
		{"Target: TARGET URL, for example {S}", "TARGET URL, for example {S}"},
		{"Target: TARGET URL, for example {S}.\nTest it in full.", "TARGET URL, for example {S}."},
		{"**Target:** TARGET URL, for example {S}", "** TARGET URL, for example {S}"},
		{"| Target | TARGET URL, for example {S} |", "TARGET URL, for example {S} |"},
		{"Target URL (required): e.g. {S}", "e.g. {S}"},
		{"Target = such as {S}", "such as {S}"},
		{"Target:\nTARGET URL, for example {S}", "TARGET URL, for example {S}"},
		{"# Target\n\nfor example {S}", "for example {S}"},
		{"Target: TARGET URL,\nfor example {S}", "TARGET URL, for example {S}"},
		{"เป้าหมาย: TARGET URL เต็ม เช่น {S}/ และทุก subdomain ของ shop.example.com", "TARGET URL เต็ม เช่น {S}/ และทุก subdomain ของ shop.example.com"},
		{"目标：例如 {S}", "例如 {S}"},
		{"Target: {S} (replace with the target)", "{S} (replace with the target)"},
		{"Target: {S} (replace with your real target URL)", "{S} (replace with your real target URL)"},
		{"Target: {S} - put the target here", "{S} - put the target here"},
		{"Target: {S} (replace with the target) and all subdomains of shop.example.com", "{S} (replace with the target) and all subdomains of shop.example.com"},
		{"Target:\n{S} (replace with the target)", "{S} (replace with the target)"},
		{"เป้าหมาย: {S} (แทนที่ด้วยเป้าหมายจริง)", "{S} (แทนที่ด้วยเป้าหมายจริง)"},
		{"Target: TARGET URL {S}", "TARGET URL {S}"},
		// These may be the target itself.
		{"Target: pages such as {S}/login", "pages such as {S}/login"},
		{"เป้าหมาย: ทุกหน้าของระบบ เช่น {S}/login", "ทุกหน้าของระบบ เช่น {S}/login"},
		{"Target: Example Shop {S}", "Example Shop {S}"},
		{"Target: our target {S}", "our target {S}"},
	} {
		text, name := fill(c.text), fill(c.placeholder)
		p := (&Server{}).suggest(startInput{text: text})
		if p.fill != "" || len(p.found) != 0 || p.unfilled != name {
			t.Errorf("%q: placeholder %q, fills %q, offers %v", text, p.unfilled, p.fill, p.found)
		}
		_, err := (&Server{}).check(startInput{text: text}, startOptions{Target: shopURL, preview: true})
		if refusal, _ := err.(*targetRefusal); refusal == nil || refusal.Code != "target_confirm" || !slices.Contains(refusal.Reasons, confirmBracket) {
			t.Errorf("%q: one click: %v", text, err)
		}
		if _, err := (&Server{}).check(startInput{text: text}, startOptions{Target: shopURL, ConfirmTarget: true}); err != nil {
			t.Errorf("%q: confirmed: %v", text, err)
		}
		// The other hosts of the text are still there.
		if p := (&Server{}).suggest(startInput{text: text + fill(own)}); p.fill != "" || len(p.found) != 1 || p.found[0].Target != docsURL {
			t.Errorf("%q: with another host: fills %q, offers %v", text, p.fill, p.found)
		}
		// The text names the host elsewhere: it is offered, and needs the second confirmation.
		text += "\n\nThe login page is " + shopURL + "/login"
		if p := (&Server{}).suggest(startInput{text: text}); p.fill != "" || len(p.found) != 1 || p.found[0].Target != shopURL || p.unfilled != name {
			t.Errorf("%q: placeholder %q, fills %q, offers %v", text, p.unfilled, p.fill, p.found)
		}
		if _, err := (&Server{}).check(startInput{text: text}, startOptions{Target: shopURL, ConfirmTarget: true}); err != nil {
			t.Errorf("%q: confirmed: %v", text, err)
		}
	}
	for _, text := range []string{
		"Target: {S}",
		"Target URL: {S}",
		"Target: {S} (main target)",
		"Target: {S} (this is the target)",
		"Target: {S} (the shop)",
		"Target: {S} (do not test other targets)",
		"Target: {S}, test things such as SQL injection",
		"Target: {S}. The report names the target.",
		"Target: {S} (only hosts named in Target and its subdomains)",
		"Scope: target {S}",
		"Test {S}, for example its login page",
		"เป้าหมาย: {S} และทุก subdomain ของ shop.example.com (เฉพาะ host ที่ระบุใน Target และ subdomain)",
	} {
		text = fill(text)
		p := (&Server{}).suggest(startInput{text: text})
		if _, err := (&Server{}).check(startInput{text: text}, startOptions{Target: p.fill, preview: true}); hostOf(p.fill) != "shop.example.com" || p.unfilled != "" || err != nil {
			t.Errorf("%q: fills %q, placeholder %q, %v", text, p.fill, p.unfilled, err)
		}
	}
}

// An address that the creation refuses is not offered.
func TestRefusedAddressIsNotOffered(t *testing.T) {
	if p := (&Server{}).suggest(startInput{text: "Target: http://168364297/"}); p.fill != "" || len(p.found) != 0 {
		t.Errorf("fills in %q, offers %v", p.fill, p.found)
	}
}

// Lookup services come last and do not push out the hosts of the text.
func TestLookupServicesComeLast(t *testing.T) {
	text := "Sources: https://crt.sh, https://web.archive.org, dns.google, https://urlscan.io\nTargets: a.example.com, b.example.com, c.example.com, d.example.com, e.example.com, f.example.com, g.example.com"
	var got []string
	for _, f := range readText(text, nil).found() {
		if f.Lookup != isLookupHost(hostOf(f.Target)) {
			t.Errorf("%+v", f)
		}
		got = append(got, hostOf(f.Target))
	}
	want := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com", "f.example.com", "crt.sh", "web.archive.org", "dns.google", "urlscan.io"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v", got)
	}
}

// Every passive source that the egress guard lets through is a lookup service here.
func TestLookupServicesAreThoseOfTheEgressGuard(t *testing.T) {
	f, err := os.Open("../egress-guard/lists/base-domains.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	passive, n := false, 0
	for lines := bufio.NewScanner(f); lines.Scan(); {
		switch line := strings.TrimSpace(lines.Text()); {
		case strings.HasPrefix(line, "# ---"):
			passive = strings.Contains(line, "Passive recon")
		case passive && line != "" && line[0] != '#':
			if n++; !isLookupHost(line) {
				t.Errorf("%s is no lookup service", line)
			}
		}
	}
	if n < 5 {
		t.Fatalf("read %d passive sources", n)
	}
}

// One host in a line with a restriction is not filled in, and needs the second confirmation.
func TestOneHostBesideARestriction(t *testing.T) {
	for text, again := range map[string]bool{
		"Not in scope: /admin1, /admin2, docs.example.org": true,
		"Test docs.example.org, no DoS":                    true,
		"ทดสอบ docs.example.org ห้ามลบข้อมูล":              true,
		"Test docs.example.org\n\nDo not delete data.":     false,
		"Target: docs.example.org. Do not delete data.":    false,
		"Test docs.example.org":                            false,
	} {
		p := (&Server{}).suggest(startInput{text: text})
		_, err := (&Server{}).check(startInput{text: text}, startOptions{Target: docsURL, preview: true})
		if (p.fill == "") != again || (err != nil) != again || len(p.found) != 1 {
			t.Errorf("%q: fills %q, offers %v, %v", text, p.fill, p.found, err)
		}
	}
}
