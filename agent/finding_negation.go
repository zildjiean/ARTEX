package agent

import (
	"regexp"
	"slices"
	"strings"
)

// A text that says that something is not there is no claim of it: "No XSS found", "no_xss",
// "no open redirect in login", "XSS: not found". Only such plain forms are read. What is
// missing beside a defect denies nothing: "XSS, no CSP", "No output encoding allows XSS" and
// "No XSS filter" are still about an XSS. The rule for chains (finding_chains.go) is wider
// on purpose: there "possible XSS" counts as none, here it must not.

const (
	hardStop = " | " // a sentence or a part of one ends
	softStop = " : " // a colon or a bracket: what follows still speaks of the words before
)

var (
	hardStopRe = regexp.MustCompile(`[,;!?\n|]+|\.(?:\s|$)`)
	softStopRe = regexp.MustCompile(`[:()\[\]–—]+|\s-+\s`)

	// The words between a negation and what it denies.
	claimDeniedBeforeRe = regexp.MustCompile(` (?:no|non|not|without|never|zero|neither|nor|cannot|(?:is|was|are|were|do|does|did|has|have|had|can|could|would)n? ?t)` +
		`(?: (?:an?|any|the|other|further|more|single|longer|evidence|signs?|indications?|traces?|instances?|cases?|proof|of|for|to|by|be|have|has|find|found|show|shows|contain|contains|report|reports|allow|allows|lead|leads|detect|detected|identify|identified|observe|observed|vulnerable|affected|susceptible|exposed|prone|access|data` +
		`|real|actual|known|obvious|exploitable|possible|working|reflected|stored|persistent|dom|based|blind|self|client|server|side|universal|mutation|type|vulnerabilit(?:y|ies)|issues?|findings?|bugs?|flaws?|or|nor|denied)){0,8} $`)
	claimDismissedBeforeRe = regexp.MustCompile(`^(?:.* [|:])? (?:(?:likely|probable|known|confirmed|fixed|resolved) )?(?:false positives?|fixed|resolved|remediated)(?: (?:for|of|on|the|an?|old|reflected|stored|persistent|dom|based|blind|:))* $`)
	claimDeniedAfterRe     = regexp.MustCompile(`^ (?:(?:vulnerabilit(?:y|ies)|issues?|attacks?|bugs?|flaws?|injection) )?(?:: )?(?:(?:is|was|are|were|has|have|been|be|an?|the|could|can|did|does|do) )*` +
		`((?:not|isn t|wasn t|weren t|aren t) (?:be )?(?:found|detected|present|possible|identified|observed|vulnerable|affected|applicable|there)|(?:does|do|did) not exist|cannot be found|couldn t be found|none(?: found| detected)?|absent|ruled out|false positives?|fixed|resolved|remediated) (.*)$`)
	// The next words, when they show that the negation is about something else.
	claimDefenceAfterRe = regexp.MustCompile(`^ (?:vulnerabilit(?:y|ies) )?(?:filter\w*|protections?|saniti[sz]\w+|encoding|escaping|validation|prevention|defen[cs]es?|auditor|checks?|mitigations?) `)
	claimPlaceAfterRe   = regexp.MustCompile(`^(?:page|pages|handler|error|errors|response|route|template|screen|of|the) `)
	claimFixedRe        = regexp.MustCompile(`^(?:false|fixed|resolved|remediated)`)
	claimBackRe         = regexp.MustCompile(` (?:still|again|back|bypass\w*|incomplete\w*|partial\w*|regress\w*|reappear\w*|returned) `)
)

// markedWords are the small words of a text between single spaces, with its stops.
func markedWords(s string) string {
	s = softStopRe.ReplaceAllString(hardStopRe.ReplaceAllString(s, "\x01"), "\x02")
	var b strings.Builder
	b.WriteByte(' ')
	start := 0
	word := func(part string) {
		if w := normalizeFingerprintToken(part); w != "" {
			b.WriteString(strings.ReplaceAll(w, "_", " ") + " ")
		}
	}
	for i := range len(s) {
		if s[i] == 1 || s[i] == 2 {
			word(s[start:i])
			b.WriteString(map[byte]string{1: "| ", 2: ": "}[s[i]])
			start = i + 1
		}
	}
	word(s[start:])
	return b.String()
}

// withoutDenied replaces what the words deny with "denied", and takes the stops away.
func withoutDenied(words string, claims ...*regexp.Regexp) string {
	// Twice: in "no open redirect or XSS" the first denial makes way for the second.
	for _, re := range slices.Concat(claims, claims) {
		for at := 0; at < len(words); {
			m := re.FindStringIndex(words[at:])
			if m == nil {
				break
			}
			from, to := at+m[0], at+m[1]
			if denied(words, words[:from+1], words[to-1:]) {
				words = words[:from] + " denied " + words[to:]
				to = from + len(" denied ")
			}
			at = to - 1
		}
	}
	return strings.ReplaceAll(strings.ReplaceAll(words, hardStop, " "), softStop, " ")
}

// denied looks at the words before and after a claim; both have the space beside it. A
// defect that was fixed can be back, wherever the text says so.
func denied(all, before, after string) bool {
	if i := strings.LastIndex(before, hardStop); i >= 0 {
		before = before[i+len(hardStop)-1:]
	}
	if i := strings.Index(after, hardStop); i >= 0 {
		after = after[:i+1]
	}
	if claimDismissedBeforeRe.MatchString(before) {
		return !claimBackRe.MatchString(all)
	}
	if m := claimDeniedAfterRe.FindStringSubmatch(after); m != nil && !claimPlaceAfterRe.MatchString(m[2]) {
		return !claimFixedRe.MatchString(m[1]) || !claimBackRe.MatchString(all)
	}
	if i := strings.LastIndex(before, softStop); i >= 0 {
		before = before[i+len(softStop)-1:]
	}
	return claimDeniedBeforeRe.MatchString(before) && !claimDefenceAfterRe.MatchString(after)
}
