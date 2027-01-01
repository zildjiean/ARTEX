package agent

import (
	"regexp"
	"strings"
)

// The name of a parameter or field stands before the word ("the q parameter") or after it
// ("parameter q", "param=q", "ช่อง q"). Only the word after the English ones used to be read,
// so "the name field on /profile" and "the email field on /profile" both named a field "on":
// two defects with one fingerprint, and the second was lost.
//
// Thai has no spaces between words, so beside a Thai word only a Latin identifier or a
// quoted text is a name: "ช่องโหว่ XSS" is a vulnerability and no field.

const (
	paramQuote  = "[\"'\x60“”‘’]"
	paramQuoted = paramQuote + `([\p{L}\p{M}\p{N}_ .\[\]-]{1,64})` + paramQuote
	paramIdent  = `([a-z_][a-z0-9_.-]{0,63})(?:\[\])?`
	paramCalled = `(?:(?:ที่)?(?:มี)?ชื่อ(?:ว่า)?[ \t]*)` // "named"
)

var (
	fpParamWordRe = regexp.MustCompile(`(?i)\b(?:param(?:eter)?|field)\b|ช่อง|ฟิลด์|ฟีลด์|พารามิเตอร์|พารามีเตอร์|ตัวแปร|อินพุต|อินพุท`)
	// A request has many headers and cookies that are not the defect, so these are read
	// only when nothing else has a name, and not in "Cookie: a=b".
	fpHeaderWordRe = regexp.MustCompile(`(?i)\b(?:header|cookie)\b|เฮดเดอร์|คุกกี้`)

	fpParamBeforeRe = regexp.MustCompile(`(?i)(?:` + paramQuoted + `|` + paramIdent + `)[ \t]+$`)
	fpParamAfterRe  = regexp.MustCompile(`(?i)^(?:[ \t]*([=:])|[ \t]|` + paramCalled + `)[ \t]*` + paramCalled + `?(?:` + paramQuoted + `|["'\x60]?` + paramIdent + `(?:[ \t]+` + paramIdent + `)?)`)
	fpParamThaiRe   = regexp.MustCompile(`(?i)^[ \t]*([=:])?[ \t]*` + paramCalled + `?\(?(?:` + paramQuoted + `|["'\x60]?` + paramIdent + `(?:[ \t]+` + paramIdent + `)?)`)
)

// noFieldNames are the words around "parameter" in a sentence that name none.
var noFieldNames = func() map[string]bool {
	out := map[string]bool{}
	for w := range strings.FieldsSeq(`a an the this that these those each every any some one another other same its their his her which whose what no all both single first second
		vulnerable affected injectable unsanitized unsanitised unvalidated unescaped hidden reflected stored supplied controlled user-supplied user-controlled given following specific certain new custom
		parameter param field
		in on of at to for from with without and or but as by via per into onto over under through inside within after before when where while if then than so because
		is are was were be been being has have had can could may might must should will would does do did not also only directly again here there it they
		allows allow lets let reflects reflect accepts accept takes take returns return gets leads lead results contains contain echoes executes execute shows show renders render stores store fails lacks
		html css js javascript script xss sql authorization content-type set-cookie httponly secure samesite flag flags attribute attributes theft stealing security response missing send sends sent steal steals read reads
		value values injection tampering pollution manipulation validation handling based`) {
		out[w] = true
	}
	return out
}()

// paramKinds say which kind of parameter it is ("the next query parameter"), and are the
// name when no other word is ("the url parameter").
var paramKinds = map[string]bool{"query": true, "body": true, "form": true, "json": true, "url": true, "post": true, "get": true, "put": true,
	"patch": true, "request": true, "input": true, "text": true, "http": true, "search": true}

// nameQualifiers belong to the name that follows: "the first name field", "ช่อง Last name".
var nameQualifiers = map[string]bool{"first": true, "last": true, "middle": true, "full": true, "billing": true, "shipping": true, "confirm": true}

// namedParams returns the names of the parameters and fields that the sentences of a text
// name, in small letters, at most limit of them (-1: all). A word that names none gives
// nothing: a wrong name would make two defects look like one.
func namedParams(text string, limit int) []string {
	read := func(words *regexp.Regexp, separator bool) (out []string) {
		for _, at := range words.FindAllStringIndex(text, -1) {
			if len(out) == limit {
				break
			}
			from := strings.LastIndexByte(text[:at[0]], '\n') + 1
			if name := paramBeside(text[max(from, at[0]-160):at[0]], text[at[0]:at[1]], text[at[1]:], separator); name != "" {
				out = append(out, name)
			}
		}
		return out
	}
	if out := read(fpParamWordRe, true); len(out) > 0 {
		return out
	}
	return read(fpHeaderWordRe, false)
}

// paramBeside reads the name from the text before and after the word for a parameter.
func paramBeside(before, word, after string, separator bool) string {
	plain := func(s string) string {
		return strings.ReplaceAll(strings.ToLower(strings.Trim(s, " .-[]")), " ", "_")
	}
	thai := word[0] >= 0x80
	re := fpParamAfterRe
	if thai {
		re = fpParamThaiRe
	}
	next := re.FindStringSubmatch(after) // separator, quoted, word, word after it
	if next != nil && next[1] != "" && !separator {
		return ""
	}
	if next != nil {
		if quoted := plain(next[2]); quoted != "" {
			return quoted
		}
		if next[1] != "" {
			return plain(next[3]) // param=to
		}
	}
	kind := ""
	for range 2 {
		m := fpParamBeforeRe.FindStringSubmatchIndex(before)
		if thai || m == nil {
			break
		}
		if m[2] >= 0 {
			if quoted := plain(before[m[2]:m[3]]); quoted != "" {
				return quoted
			}
			break
		}
		name := plain(before[m[4]:m[5]])
		if paramKinds[name] && kind == "" {
			kind, before = name, before[:m[0]]
			continue
		}
		if name == "" || noFieldNames[name] {
			break
		}
		if q := fpParamBeforeRe.FindStringSubmatch(before[:m[0]]); q != nil && nameQualifiers[plain(q[2])] {
			name = plain(q[2]) + "_" + name
		}
		return name
	}
	if next != nil {
		name, second := plain(next[3]), plain(next[4])
		if noFieldNames[second] {
			second = ""
		}
		switch {
		case second != "" && nameQualifiers[name]:
			return name + "_" + second
		case paramKinds[name] && second != "":
			return second
		case name != "" && !noFieldNames[name]:
			return name
		}
	}
	return kind
}
