package agent

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// When is a report a repeat without asking? Class, asset and path are equal for two defects
// of one page too, so they decide nothing alone. A lost finding cannot be found again and a
// double can be merged, so:
//
//   - the same name decides, and the same parameter when the names say nothing different
//     (certainRepeat), but never when the reports name different methods or actions;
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

// certainRepeat: two reports with one fingerprint are one finding, and nobody has to be
// asked. The parameter alone is no proof: "/orders?id=1" is the address of every operation
// on an order. So the methods must not differ, and the names must not say different things.
func certainRepeat(a, b db.RecordFindingInput) bool {
	if key := systemicFindingKey(a, findingCorpus(a)); key != "" && key == systemicFindingKey(b, findingCorpus(b)) {
		return true // one per host, whatever the page
	}
	if otherOperation(a, b) {
		return false
	}
	if sameName(a, b) {
		return true
	}
	_, params, _ := strings.Cut(canonicalFindingEndpointKey(findingCorpus(a), ""), "|params:")
	if params == "" {
		return false
	}
	x, y := nameWords(a), nameWords(b)
	fits := within(x, y) || within(y, x)
	if slices.ContainsFunc(namedParams(a.Name, -1), func(p string) bool { return slices.Contains(namedParams(b.Name, -1), p) }) {
		return fits // "the id parameter" in both, and not one "cancel" and the other "refund"
	}
	if saysPlace(x) || saysPlace(y) {
		return strings.Join(x, "") == strings.Join(y, "") // "Login SQLi", "Re-verified login SQLi"
	}
	// Both names say only the kind. In an injection the parameter is the defect, in an IDOR
	// it is not. The address of a page has parameters of its own ("/product?id=5"), so for
	// an XSS one of the reports has to say in words which one it is.
	if !fits {
		return false
	}
	inWords := func(in db.RecordFindingInput) bool { return len(namedParams(findingCorpus(in), 1)) > 0 }
	one := !strings.Contains(params, ",")
	switch {
	case sqlClassRe.MatchString(plainText(a.VulnClass)):
		return one || inWords(a) && inWords(b)
	case (findingClaim{class: a.VulnClass, name: a.Name}).isXSS():
		return inWords(a) && inWords(b) || one && (inWords(a) || inWords(b))
	}
	return false
}

var (
	sqlClassRe = regexp.MustCompile(`sql|^cwe (?:89|564|943)$`)
	// Words of a name that say the kind of defect, that it was seen again, or nothing.
	nameKindRe  = regexp.MustCompile(` (?:(?:no)?sqli?(?: injection)?|xss|cross site scripting|idor|bola|insecure direct object references?|re ?(?:verified|confirmed|tested)|verified|confirmed|again|still|vulnerability|vulnerable|in|on|of|at|via|the|a|an) `)
	nameThaiRe  = regexp.MustCompile(`ยืนยัน(?:แล้ว)?|อีกครั้ง|ซ้ำ`)
	httpMethods = `GET|POST|PUT|PATCH|DELETE`
	// "POST /orders", "post https://example.com/orders"
	requestRe = regexp.MustCompile(`(?i)\b(` + httpMethods + `)\s+(https?://[^\s"'<>\]\)]+|/[^\s"'<>\]\)]*)`)
	methodRe  = regexp.MustCompile(`\b(` + httpMethods + `)\b`) // "a POST request", "-X DELETE"
	curlRe    = regexp.MustCompile(`\bcurl\b.*\s(?:-d|--data[a-z-]*)[\s=]`)
	// "action=cancel", `"action":"cancel"`, "action cancel": one address, many operations
	actionRe = regexp.MustCompile(`(?i)\b(?:(?:_method|act|op)["']?\s*[=:]|(?:action|operation)(?:["']?\s*[=:]|\s))\s*["'\x60]?([a-z][a-z0-9_.-]*)`)
)

// nameWords are the words of a name without the kind of defect and the parameter.
func nameWords(in db.RecordFindingInput) []string {
	name := strings.ToLower(in.Name)
	params := strings.FieldsSeq(plainText(strings.Join(namedParams(name, -1), " ")))
	name = genericThaiRe.ReplaceAllString(nameThaiRe.ReplaceAllString(name, " "), " ")
	name = plainText(fpParamWordRe.ReplaceAllString(name, " "))
	// Every word gets its own spaces, but a kind of several words is found first.
	name = " " + name + " "
	if class := plainText(in.VulnClass); class != "" {
		name = strings.ReplaceAll(name, " "+class+" ", "  ")
	}
	for again := ""; again != name; {
		again, name = name, nameKindRe.ReplaceAllString(name, "  ")
	}
	words := strings.Fields(name)
	for p := range params {
		if i := slices.Index(words, p); i >= 0 {
			words = slices.Delete(words, i, i+1)
		}
	}
	return words
}

// saysPlace: more than "stored", "blind" or "page".
func saysPlace(words []string) bool {
	return strings.TrimSpace(genericNameRe.ReplaceAllString(" "+strings.Join(words, "  ")+" ", "")) != ""
}

// otherOperation: the reports name different methods for one path, different actions
// ("action=cancel"), or different parameters in words. A report that names none is not
// different. As in samePlace the evidence counts where the name and summary of one say
// nothing: it can hold other requests too.
func otherOperation(a, b db.RecordFindingInput) bool {
	both := func(read func(string) []string) bool {
		x, y := read(a.Name+"\n"+a.Summary), read(b.Name+"\n"+b.Summary)
		if len(x) == 0 || len(y) == 0 {
			x, y = read(findingCorpus(a)), read(findingCorpus(b))
		}
		return len(x) > 0 && len(y) > 0 && !slices.ContainsFunc(x, func(s string) bool { return slices.Contains(y, s) })
	}
	if both(methodsOf) || both(actionsOf) || both(func(s string) []string { return namedParams(s, -1) }) {
		return true
	}
	// A login that both mention hides nothing: each path is compared for itself.
	paths := map[string]bool{}
	for _, m := range requestRe.FindAllStringSubmatch(findingCorpus(a), -1) {
		paths[requestPath(m[2])] = true
	}
	for path := range paths {
		if both(func(s string) (out []string) {
			for _, m := range requestRe.FindAllStringSubmatch(s, -1) {
				if requestPath(m[2]) == path {
					out = append(out, strings.ToUpper(m[1]))
				}
			}
			return out
		}) {
			return true
		}
	}
	return false
}

func requestPath(raw string) string {
	if u, err := url.Parse(strings.TrimRight(raw, ".,;:!?)")); err == nil {
		return normalizeEndpointPath(u.EscapedPath())
	}
	return raw
}

// methodsOf are the HTTP methods that a text names.
func methodsOf(text string) (out []string) {
	for _, re := range []*regexp.Regexp{requestRe, methodRe} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			out = append(out, strings.ToUpper(m[1]))
		}
	}
	if len(out) == 0 && curlRe.MatchString(text) {
		out = append(out, "POST")
	}
	return dedupSortedStrings(out)
}

func actionsOf(text string) (out []string) {
	for _, m := range actionRe.FindAllStringSubmatch(text, -1) {
		if v := strings.ToLower(strings.TrimRight(m[1], ".-")); !noFieldNames[v] {
			out = append(out, v)
		}
	}
	return dedupSortedStrings(out)
}

// sameName compares class and name, and the summary where the name says no place.
func sameName(a, b db.RecordFindingInput) bool {
	return sameClaim(findingClaim{class: a.VulnClass, name: a.Name, summary: a.Summary}, findingClaim{class: b.VulnClass, name: b.Name, summary: b.Summary}, false)
}

// placeText says in the question to the model where a finding is.
func placeText(in db.RecordFindingInput) string {
	places := placesOf(findingCorpus(in))
	var out []string
	if methods := methodsOf(findingCorpus(in)); len(methods) > 0 {
		out = append(out, "method "+strings.Join(methods, ", "))
	}
	for i, label := range []string{"host ", "path ", "parameter "} {
		if names := dedupSortedStrings(places[i]); len(names) > 0 {
			out = append(out, label+strings.Join(names, ", "))
		}
	}
	return capText(strings.Join(out, "; "), 200)
}
