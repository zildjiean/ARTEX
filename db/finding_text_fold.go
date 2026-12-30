package db

import (
	"cmp"
	"html"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Comparing a hidden value with a text. The same word can be written in many ways: in
// other case, escaped in an address or in JSON, with invisible characters in it, or
// with its marks in another order. FoldText brings them to one form and remembers
// where each character came from.

// unspacedScripts write words without a space between them, or put endings right
// after a name. There a letter beside a word says nothing about where the word ends.
var unspacedScripts = []*unicode.RangeTable{
	unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar, unicode.Han, unicode.Hiragana, unicode.Katakana, unicode.Bopomofo, unicode.Hangul,
	unicode.Tibetan, unicode.Yi, unicode.Javanese, unicode.Balinese, unicode.Tai_Le, unicode.New_Tai_Lue, unicode.Tai_Tham, unicode.Tai_Viet,
}

// UnspacedScript reports whether r is a letter or digit of such a script.
func UnspacedScript(r rune) bool {
	return r == 'ー' || unicode.In(r, unspacedScripts...)
}

func alnum(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// TextLength counts the letters, digits and signs of s without the marks on them.
func TextLength(s string) (n int) {
	for _, r := range s {
		if !unicode.IsMark(r) {
			n++
		}
	}
	return n
}

// foldedRune is a character of the folded text and the bytes it came from.
type foldedRune struct {
	r        rune
	from, to int
}

// FoldedText is a text that is ready to be searched.
type FoldedText struct {
	text  string
	runes []foldedRune
	start []int // of each rune in text
}

// FoldText prepares s. Escapes are read up to three deep.
func FoldText(s string) FoldedText {
	in := make([]foldedRune, 0, len(s))
	for i, r := range s {
		in = append(in, foldedRune{r, i, i + max(1, len(string(r)))})
		if r == utf8.RuneError {
			_, n := utf8.DecodeRuneInString(s[i:])
			in[len(in)-1].to = i + n
		}
	}
	for range 3 {
		out, changed := unescapeRunes(in)
		if in = out; !changed {
			break
		}
	}
	out := make([]foldedRune, 0, len(in))
	for _, f := range in {
		switch {
		case unicode.IsSpace(f.r):
			if n := len(out); n > 0 && out[n-1].r == ' ' {
				out[n-1].to = f.to
			} else {
				out = append(out, foldedRune{' ', f.from, f.to})
			}
			continue
		case unicode.In(f.r, unicode.Cf, unicode.Variation_Selector) || f.r == '\u034f':
			continue
		case unicode.Is(unicode.Pd, f.r) || f.r == '\u2212':
			f.r = '-'
		case strings.ContainsRune("‘’ʼ′", f.r):
			f.r = '\''
		case strings.ContainsRune("“”″", f.r):
			f.r = '"'
		case f.r == 'ß' || f.r == 'ẞ':
			out = append(out, foldedRune{'s', f.from, f.to}, foldedRune{'s', f.from, f.to})
			continue
		}
		if f.r < utf8.RuneSelf {
			out = append(out, foldedRune{unicode.ToLower(f.r), f.from, f.to})
			continue
		}
		for _, r := range norm.NFKD.String(string(f.r)) {
			out = append(out, foldedRune{unicode.ToLower(unicode.ToUpper(r)), f.from, f.to})
		}
	}
	// Marks on one letter can be typed in any order.
	for i := 0; i < len(out); i++ {
		j := i
		for j < len(out) && unicode.Is(unicode.Mn, out[j].r) {
			j++
		}
		if j-i > 1 {
			slices.SortStableFunc(out[i:j], func(a, b foldedRune) int { return cmp.Compare(markOrder(a.r), markOrder(b.r)) })
		}
		i = max(i, j)
	}
	t := FoldedText{runes: out, start: make([]int, len(out))}
	var b strings.Builder
	for i, f := range out {
		t.start[i] = b.Len()
		b.WriteRune(f.r)
	}
	t.text = b.String()
	return t
}

// markOrder puts the ring of the Thai and Lao vowel am after the tone, as in the
// vowel written as one character.
func markOrder(r rune) int {
	if r == '\u0e4d' || r == '\u0ecd' {
		return 256 << 21
	}
	return int(norm.NFD.PropertiesString(string(r)).CCC())<<21 + int(r)
}

// unescapeRunes reads %E0%B8%AA, \u0e2a and &#3626; once.
func unescapeRunes(in []foldedRune) (out []foldedRune, changed bool) {
	hexAt := func(i, n int) (int64, bool) {
		if i+n > len(in) {
			return 0, false
		}
		var digits [8]byte
		for k := range n {
			r := in[i+k].r
			if r >= utf8.RuneSelf || r == '+' || r == '-' || r == '_' {
				return 0, false
			}
			digits[k] = byte(r)
		}
		v, err := strconv.ParseInt(string(digits[:n]), 16, 32)
		return v, err == nil
	}
	add := func(r rune, from, to int) {
		out, changed = append(out, foldedRune{r, in[from].from, in[to-1].to}), true
	}
	out = make([]foldedRune, 0, len(in))
	for i := 0; i < len(in); {
		switch in[i].r {
		case '%':
			var buf []byte
			for k := i; len(buf) < utf8.UTFMax && k < len(in) && in[k].r == '%'; k += 3 {
				v, ok := hexAt(k+1, 2)
				if !ok {
					break
				}
				buf = append(buf, byte(v))
			}
			if r, n := utf8.DecodeRune(buf); n > 0 && r != utf8.RuneError {
				add(r, i, i+3*n)
				i += 3 * n
				continue
			}
		case '\\':
			if i+1 < len(in) && in[i+1].r == 'u' {
				if v, ok := hexAt(i+2, 4); ok {
					n := 6
					if v >= 0xd800 && v < 0xdc00 && i+7 < len(in) && in[i+6].r == '\\' && in[i+7].r == 'u' {
						if low, ok := hexAt(i+8, 4); ok && low >= 0xdc00 && low < 0xe000 {
							v, n = 0x10000+(v-0xd800)<<10+(low-0xdc00), 12
						}
					}
					add(rune(v), i, i+n)
					i += n
					continue
				}
			}
		case '&':
			end := i + 1
			for end < len(in) && end-i < 34 && in[end].r < utf8.RuneSelf && (alnum(in[end].r) || in[end].r == '#') {
				end++
			}
			if end < len(in) && in[end].r == ';' && end > i+1 {
				var raw strings.Builder
				for _, f := range in[i : end+1] {
					raw.WriteRune(f.r)
				}
				if text := html.UnescapeString(raw.String()); text != raw.String() {
					for _, r := range text {
						add(r, i, end+1)
					}
					i = end + 1
					continue
				}
			}
		}
		out = append(out, in[i])
		i++
	}
	return out, changed
}

// HiddenForm is a hidden value in one of the ways in which it can stand in a text.
type HiddenForm struct {
	text        string
	first, last rune // without marks
	word        bool // counts only as a word of its own
}

// HiddenForms returns them for a value, ready to be searched.
func HiddenForms(value string) []HiddenForm {
	var out []HiddenForm
	for _, raw := range []string{value, url.QueryEscape(value), strings.ReplaceAll(value, " ", "-"), strings.ReplaceAll(value, " ", "_"), strings.ReplaceAll(value, " ", "")} {
		f := FoldText(strings.TrimSpace(raw))
		if f.text == "" || slices.ContainsFunc(out, func(o HiddenForm) bool { return o.text == f.text }) {
			continue
		}
		form := HiddenForm{text: f.text, word: TextLength(f.text) < 6}
		form.first, form.last = f.near(0, 1), f.near(len(f.runes)-1, -1)
		out = append(out, form)
	}
	return out
}

// near returns the first character at i or beyond it that is no mark, or 0.
func (t FoldedText) near(i, step int) rune {
	for ; i >= 0 && i < len(t.runes); i += step {
		if !unicode.IsMark(t.runes[i].r) {
			return t.runes[i].r
		}
	}
	return 0
}

// apart reports whether a word can end between the characters a and b.
func apart(a, b rune) bool {
	return !alnum(a) || !alnum(b) || UnspacedScript(a) || UnspacedScript(b)
}

// Find returns the places of the form in the text that was folded, in bytes. A short
// form counts only as a word: not where a letter or digit is beside it, unless one of
// the two belongs to a script that has no spaces.
func (t FoldedText) Find(form HiddenForm) [][2]int { return t.find(form, form.word) }

// FindInside is Find for a short form inside a longer word too.
func (t FoldedText) FindInside(form HiddenForm) [][2]int { return t.find(form, false) }

func (t FoldedText) find(form HiddenForm, word bool) (out [][2]int) {
	for at := 0; form.text != ""; {
		n := strings.Index(t.text[at:], form.text)
		if n < 0 {
			break
		}
		n += at
		first := sort.SearchInts(t.start, n)
		end := sort.SearchInts(t.start, n+len(form.text))
		next := end
		for next < len(t.runes) && unicode.IsMark(t.runes[next].r) {
			next++ // marks on the last letter belong to it
		}
		// The Korean letter goes on, so it is another one.
		other := next < len(t.runes) && t.runes[next].r >= '\u1160' && t.runes[next].r <= '\u11ff'
		if other || word && !(apart(t.near(first-1, -1), form.first) && apart(form.last, t.near(next, 1))) {
			_, size := utf8.DecodeRuneInString(t.text[n:])
			at = n + size
			continue
		}
		place := [2]int{t.runes[first].from, t.runes[first].to}
		for _, f := range t.runes[first:next] {
			place[0], place[1] = min(place[0], f.from), max(place[1], f.to)
		}
		out = append(out, place)
		at = n + len(form.text)
	}
	return out
}

// Has reports whether the value stands in the text, in any form.
func (t FoldedText) Has(value string) bool {
	return slices.ContainsFunc(HiddenForms(value), func(form HiddenForm) bool { return len(t.Find(form)) > 0 })
}
