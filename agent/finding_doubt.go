package agent

import (
	"strings"

	"github.com/Autumn-27/artex/db"
)

// When is a report a repeat without asking? Class, asset and path are equal for two defects
// of one page too, so they decide nothing alone. A lost finding cannot be found again and a
// double can be merged, so:
//
//   - a parameter that both reports have decides, and so does the same name;
//   - anything else on the same page is a doubt: the decision model is asked, with that
//     finding first in the question. Without a clear answer the report is stored.

// findingPlace is where a finding is, without its parameters: class, asset and path. It is
// "" when one of them is not known.
func findingPlace(in db.RecordFindingInput) (place string, params bool) {
	corpus := findingCorpus(in)
	class := normalizeFingerprintToken(in.VulnClass)
	asset, host := canonicalFindingAssetKey(in.AssetIDs, corpus)
	path, names, _ := strings.Cut(canonicalFindingEndpointKey(corpus, host), "|params:")
	if class == "" || asset == "" || path == "" {
		return "", false
	}
	return class + "\x00" + asset + "\x00" + path, names != ""
}

func findingCorpus(in db.RecordFindingInput) string {
	return strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
}

// certainRepeat: two reports with one fingerprint are one finding.
func certainRepeat(a, b db.RecordFindingInput) bool {
	if systemicFindingKey(a, findingCorpus(a)) != "" {
		return true // one per host, whatever the page
	}
	if sameName(a, b) {
		return true
	}
	if !strings.Contains(canonicalFindingEndpointKey(findingCorpus(a), ""), "|params:") {
		return false
	}
	// The address of a page has parameters of its own ("/product?id=5"). For an XSS one of
	// the reports has to say in words that the parameter is the defect.
	return !(findingClaim{class: a.VulnClass, name: a.Name}).isXSS() || len(namedParams(findingCorpus(a), 1))+len(namedParams(findingCorpus(b), 1)) > 0
}

// sameName compares class and name, and the summary where the name says no place.
func sameName(a, b db.RecordFindingInput) bool {
	return sameClaim(findingClaim{class: a.VulnClass, name: a.Name, summary: a.Summary}, findingClaim{class: b.VulnClass, name: b.Name, summary: b.Summary}, false)
}

// placeText says in the question to the model where a finding is.
func placeText(in db.RecordFindingInput) string {
	places := placesOf(findingCorpus(in))
	var out []string
	for i, label := range []string{"host ", "path ", "parameter "} {
		if names := dedupSortedStrings(places[i]); len(names) > 0 {
			out = append(out, label+strings.Join(names, ", "))
		}
	}
	return capText(strings.Join(out, "; "), 200)
}
