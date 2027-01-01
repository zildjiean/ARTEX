package agent

import (
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestNamedParams(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]string{
		"the q parameter is reflected":             {"q"},
		"the `next` query parameter":               {"next"},
		"XSS in the name field on /profile":        {"name"},
		"parameter q of the search":                {"q"},
		"vulnerable parameter id":                  {"id"},
		"query parameter id":                       {"id"},
		"the search parameter q":                   {"q"},
		"the POST parameter 'id'":                  {"id"},
		"the url parameter is fetched":             {"url"},
		"the text field on /a, the url field on /": {"text", "url"},
		"the 'to' field":                           {"to"},
		"param=to and parameter: \"from\"":         {"to", "from"},
		"the user[] field":                         {"user"},
		"in the field for the city":                nil,
		"this parameter is not checked":            nil,
		"the field\noutput of the tool":            nil,
		"the last\nfield is empty":                 nil,
		"two parameters are merged, fieldwork too": nil,
	} {
		if got := namedParams(text, -1); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

// The fingerprint drops a report, so two parameters of one page must not look alike, and
// one parameter in other words must.
func TestFingerprintReadsTheParameterBesideItsWord(t *testing.T) {
	t.Parallel()
	fp := func(name, summary string) string {
		return FindingFingerprint(db.RecordFindingInput{VulnClass: "XSS", AssetIDs: []int64{7}, Name: name, Summary: summary, Evidence: "output"})
	}
	for _, tc := range [][2][2]string{
		{{"Stored XSS in the name field", "The name field on /profile is stored"}, {"Stored XSS in the email field", "The email field on /profile is stored"}},
		{{"XSS", "GET /search reflects the q parameter in the page"}, {"XSS", "GET /search reflects the sort parameter in the page"}},
		{{"XSS", "the 'to' field of /send"}, {"XSS", "the 'from' field of /send"}},
	} {
		if a, b := fp(tc[0][0], tc[0][1]), fp(tc[1][0], tc[1][1]); a == "" || a == b {
			t.Errorf("%q and %q: %q and %q", tc[0], tc[1], a, b)
		}
	}
	a, b := fp("Reflected XSS", "the q parameter on /search is reflected"), fp("XSS in the search", "GET /search?q=1 runs script")
	if a == "" || a != b {
		t.Errorf("one parameter in two forms: %q and %q", a, b)
	}
	// No parameter and no path: nothing to compare. The next word is not a name.
	if got := fp("Search page defect", "the first field"); got != "" {
		t.Error(got)
	}
}
