package server

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"
)

// A task that waits for its target does not hold back every deletion of traffic, as long as
// its text says which hosts it is about. agingNames finds every recorded host that a text
// names in plain form. These are the signs of a name in another form, of a file that nobody
// has read, and of no name at all. In doubt the traffic stays.

var (
	agingOdd = regexp.MustCompile(`(?i)` + strings.Join([]string{
		`[a-z0-9][\s\[\](){}<>"'_-]+dot[\s\[\](){}<>"'_-]+[a-z0-9]`, // old dot example dot com
		`[a-z0-9]\s*[\[({]?\s*(?:จุด|点|點)\s*[\])}]?\s*[a-z0-9]`,
		`[\pL\pN][ \t]+\.[ \t]*[\pL\pN]`, // old . example . com
		`[\pL\pN][·•‧∙・⋅][\pL\pN]`,
		`&#?[a-z0-9]{1,8};`,                              // old&#46;example&#46;com
		`[a-z0-9][.-][ \t]*\n[ \t]*[a-z0-9-]+\.[a-z0-9]`, // a name over two lines
		`[a-z][\p{Cyrillic}\p{Greek}]|[\p{Cyrillic}\p{Greek}][a-z]`,
		`\b\d{1,3}(?:[ \t]*[.,][ \t]+|[ \t]+[.,]?[ \t]*)\d{1,3}(?:[ \t]*[.,]?[ \t]*)\b\d{1,3}(?:[ \t]*[.,]?[ \t]*)\b\d{1,3}\b`, // 10 . 0 . 0 . 5
		`\b0x[0-9a-f]{1,8}\b`, `\b0\d{1,3}\.\d`, `\b\d{8,10}\b`, // an address as one number
		`/uploads/|\[Uploaded Files`, // what a file says is not known here
	}, "|"))
	agingForeignDigits = regexp.MustCompile(`[^\x00-\x7f]\s*\.\s*\p{Nd}|\p{Nd}\s*\.\s*[^\x00-\x7f]`)
	agingNotASCIIDigit = regexp.MustCompile(`[^\P{Nd}0-9]`)
	agingAfterDot      = regexp.MustCompile(`\.(?:[ \t]+|[ \t]*\n[ \t]*)([a-z0-9-]+(?:\.[a-z0-9-]+)*)`)
	agingLineEnd       = regexp.MustCompile(`([a-z0-9-]+(?:\.[a-z0-9-]+)+)[ \t]*\n([a-z.][a-z0-9.-]*)`)
)

// oddNames reports a text that may name a host in a form that agingNames does not find.
func oddNames(text string) bool {
	for _, s := range textsOf(text) {
		s = norm.NFKC.String(newlines.Replace(s))
		if agingOdd.MatchString(s) || agingNotASCIIDigit.MatchString(s) && agingForeignDigits.MatchString(s) {
			return true
		}
		for _, m := range agingAfterDot.FindAllStringSubmatch(s, -1) { // "shop. example. com"
			if knownTLD(m[1]) {
				return true
			}
		}
		for _, m := range agingLineEnd.FindAllStringSubmatch(s, -1) { // "shop.exam\nple.com"
			if !(knownTLD(m[1]) && strings.Contains(m[2], ".") && knownTLD(m[2])) {
				return true
			}
		}
	}
	return false
}

// textsOf returns a text, or the strings in it when it is JSON, as the facts of a task are.
func textsOf(text string) (out []string) {
	var v any
	if t := strings.TrimSpace(text); t == "" || t[0] != '{' && t[0] != '[' || json.Unmarshal([]byte(t), &v) != nil {
		return []string{text}
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			out = append(out, v)
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(v)
	return out
}

func knownTLD(name string) bool {
	_, icann := publicsuffix.PublicSuffix("a." + name[strings.LastIndexByte(name, '.')+1:])
	return icann
}

// namesAHost reports a text that names what is to be tested, and not only a lookup service.
func namesAHost(text string) bool {
	text = spacedOut(text)
	return slices.ContainsFunc(hostMentions(text, nil), func(m hostMention) bool {
		return !namesNoHost(text, m) && !(m.candidate != nil && m.candidate.incidental) &&
			(m.last.IsValid() || slices.ContainsFunc(m.names, func(n string) bool { return !isLookupHost(n) && !reCallback.MatchString(n) }))
	})
}
