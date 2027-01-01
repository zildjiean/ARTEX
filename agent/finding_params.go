package agent

import (
	"regexp"
	"strings"
)

// The name of a parameter or field stands before the word ("the q parameter") or after it
// ("parameter q", "param=q"). Only the word after it used to be read, so "the name field on
// /profile" and "the email field on /profile" both named a field "on": two defects with one
// fingerprint, and the second was lost.

var (
	fpParamBeforeRe = regexp.MustCompile(`(?i)(["'\x60]?)([a-z_][\w.-]{0,63})(?:\[\])?["'\x60]?[ \t]+$`)
	fpParamWordRe   = regexp.MustCompile(`(?i)\b(?:param(?:eter)?|field)\b`)
	fpParamAfterRe  = regexp.MustCompile(`(?i)^(?:[ \t]*([=:])|[ \t])[ \t]*(["'\x60]?)([a-z_][a-z0-9_.-]{0,63})`)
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
		value values injection tampering pollution manipulation validation handling based`) {
		out[w] = true
	}
	return out
}()

// paramKinds say which kind of parameter it is ("the next query parameter"), and are the
// name when no other word is ("the url parameter").
var paramKinds = map[string]bool{"query": true, "body": true, "form": true, "json": true, "url": true, "post": true, "get": true, "put": true,
	"patch": true, "request": true, "input": true, "text": true, "http": true, "search": true}

// namedParams returns the names of the parameters and fields that the sentences of a text
// name, in small letters, from at most limit places (-1: all). A word that names none gives
// nothing: a wrong name would make two defects look like one.
func namedParams(text string, limit int) []string {
	var out []string
	for _, at := range fpParamWordRe.FindAllStringIndex(text, limit) {
		plain := func(s string) string { return strings.ToLower(strings.Trim(s, ".-")) }
		name, kind := "", ""
		after := fpParamAfterRe.FindStringSubmatch(text[at[1]:])
		if after != nil && (after[1] != "" || after[2] != "") {
			name = plain(after[3]) // param=to, parameter "from"
		}
		from := strings.LastIndexByte(text[:at[0]], '\n') + 1
		before := text[max(from, at[0]-160):at[0]]
		for range 2 {
			m := fpParamBeforeRe.FindStringSubmatchIndex(before)
			if name != "" || m == nil {
				break
			}
			word := plain(before[m[4]:m[5]])
			if m[2] == m[3] && paramKinds[word] && kind == "" {
				kind, before = word, before[:m[0]]
				continue
			}
			if m[2] < m[3] || !noFieldNames[word] {
				name = word
			}
			break
		}
		if name == "" && after != nil && !noFieldNames[plain(after[3])] {
			name = plain(after[3])
		}
		if name == "" {
			name = kind
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}
