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
		{`Send {"url": "https://shop.example.com"}`, "", shopURL, shopURL},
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
	for target, taken := range map[string]bool{"https://www.shop.example.com/": false, "shop.example.com": false, "http://shop.example.com:8080": false, "pay.shop.example.com": true, "https://pay.example.net": true} {
		_, err := (&Server{}).check(startInput{text: thai}, startOptions{Target: target, ConfirmTarget: true})
		refusal, _ := err.(*targetRefusal)
		if taken != (err == nil) || !taken && (refusal == nil || refusal.Code != "target_placeholder" || !strings.HasPrefix(refusal.Example, "<TARGET URL")) {
			t.Errorf("%s: %v", target, err)
		}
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
