package db

import (
	"maps"
	"slices"
	"testing"
)

func TestAffectsOnly(t *testing.T) {
	const domain = "app.example.org"
	for text, want := range map[string]bool{
		"xss\nXSS\nXSS on https://app.example.org/search?q=1":                      true,
		"xss\nXSS\nReflected XSS in the search at app.example.org.":                true,
		"rate\nMissing rate limit\nAffected host: app.example.org":                 true,
		"xss\nXSS\nStored XSS in the upload endpoint on `app.example.org:8443`":    true,
		"xss\nXSS\nXSS in the search":                                              false,
		"xss\nXSS\napp.example.org":                                                false, // the part of the host is not said
		"xss\nXSS\nThe login redirects to a page on https://app.example.org/":      false,
		"open_redirect\nLogin\nFound on https://app.example.org/":                  false,
		"cors\nCORS\nThe API accepts requests made on https://app.example.org":     false,
		"ssrf\nSSRF\nReaches the service on app.example.org":                       false,
		"xss\nXSS\nThe header Origin: https://app.example.org is reflected":        false,
		"xss\nXSS\nA host, for example on app.example.org":                         false,
		"xss\nXSS\nXSS on /proxy/app.example.org/a":                                false,
		"xss\nXSS\nXSS on https://other.example.com/?next=https://app.example.org": false,
		"xss\nXSS\nAccount on app.example.org@evil.example.com":                    false,
		"xss\nXSS\nMail of admin@app.example.org":                                  false,
		"xss\nXSS\nCertificate on *.app.example.org":                               false,
		"xss\nXSS\nXSS on app.example.org.evil.example.com":                        false,
		"xss\nXSS\nXSS on my-app.example.org":                                      false,
		"xss\nXSS\nXSS on app.example.org and login.example.org":                   false,
		"xss\nXSS\nXSS on app.example.org behind http://intern/":                   false,
		"xss\nXSS\nพบช่องโหว่ on app.example.org":                                  false,
	} {
		if got := affectsOnly(text, domain); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
	if affectsOnly("XSS on http://192.0.2.5/", "192.0.2.5") || affectsOnly("XSS on http://app.internal/", "app.internal") {
		t.Error("an address or an internal name is not unique")
	}
}

func TestPossibleHosts(t *testing.T) {
	for text, want := range map[string][]string{
		"HTTP/1.1 200, nginx 1.18.0, see search.php":   {},
		"GET / HTTP/1.1\nHost: db01\n":                 {"db01"},
		"http://db01:8080/a and http://[2001:DB8::1]/": {"2001:db8::1", "db01"},
		"One.Example.com. and one.example.com:443":     {"one.example.com"},
		"srv.corp, ::1, 192.0.2.1, 12:30:45":           {"192.0.2.1", "::1", "srv.corp"},
		"u=https%3A%2F%2Fdb02%2Fx":                     {"db02"},
	} {
		if got := slices.Sorted(maps.Keys(possibleHosts(text))); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

func TestOnlyIn(t *testing.T) {
	own := ownHosts{hosts: map[string]bool{"two.example.com": true}}
	for text, want := range map[string]bool{
		"GET https://two.example.com/v1/login2, 100 requests, no 429":                   true,
		"The login on two.example.com has no rate limit over 100 requests":              true,
		"GET /api/v2/login HTTP/1.1\nHost: two.example.com\n\nHTTP/2 200, TLSv1.2, MD5": true,
		"two.example.com and web01":                       false,
		"two.example.com and db-2":                        false,
		"two.example.com behind the firewall":             false,
		"On intern: two.example.com answers":              false,
		"two.example.com forwards it":                     false,
		"two.example.com (192.0.2.7)":                     false,
		"two.example.com และเครื่องเว็บ":                  false,
		"https://two.example.com/a,web01":                 false,
		"two.example.com, same as on the production host": true, // no sign of a name
	} {
		if got := own.onlyIn(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

func TestStepTexts(t *testing.T) {
	for raw, want := range map[string]string{
		``:     "",
		`null`: "",
		`[{"action":"Open","url":"https://a.example.com","traffic_id":"t1"}]`: "action: Open\nurl: https://a.example.com\n",
		`"[{\"detail\":{\"Host\":\"db01\"}}]"`:                                "Host: db01\n",
		`["Open db01"]`:                                                       "step: Open db01\n",
	} {
		if got := stepTexts([]byte(raw)); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
}
