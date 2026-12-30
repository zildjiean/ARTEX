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
	start []int    // of each rune in text
	pairs []uint64 // a bit for each two characters side by side; nil in a short text
}

// pairOf is the bit of two characters in FoldedText.pairs. Others can have the same.
func pairOf(a, b rune) uint16 { return uint16(uint32(a)*40503 ^ uint32(b)*30011) }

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
			if n := len(out); n > 0 && out[n-1].r == r && (r == 'เ' || r == 'ເ') {
				out[n-1] = foldedRune{r + 1, out[n-1].from, f.to} // two of them look like the one letter แ
				continue
			}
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
	if len(out) > 64 {
		t.pairs = make([]uint64, 1<<10)
		for i := 1; i < len(out); i++ {
			n := pairOf(out[i-1].r, out[i].r)
			t.pairs[n>>6] |= 1 << (n & 63)
		}
	}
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

// thaiByte reads a byte of TIS-620, the old Thai encoding.
func thaiByte(b byte) rune {
	if b >= 0xa1 && b <= 0xda || b >= 0xdf && b <= 0xfb {
		return 0x0e00 + rune(b) - 0xa0
	}
	return -1
}

// latinByte reads a byte of Latin-1.
func latinByte(b byte) rune {
	if b >= 0xa0 {
		return rune(b)
	}
	return -1
}

type sizedRune struct {
	r    rune // -1: no character
	size int  // in bytes
}

// decodeBytes reads UTF-8. When most of the bytes are none, old reads each of them.
func decodeBytes(buf []byte, old func(byte) rune) (out []sizedRune) {
	good, bad := 0, 0
	for i := 0; i < len(buf); {
		r, n := utf8.DecodeRune(buf[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			r = -1
			bad++
		case n > 1:
			good += n
		}
		out = append(out, sizedRune{r, n})
		i += n
	}
	if bad <= good {
		return out
	}
	single := make([]sizedRune, 0, len(buf))
	for _, b := range buf {
		r := rune(b)
		if b >= utf8.RuneSelf {
			if r = old(b); r < 0 {
				return out
			}
		}
		single = append(single, sizedRune{r, 1})
	}
	return single
}

// unescapeRunes reads one level of %E0%B8%AA, %u0E2A, \u0e2a, \u{e2a}, \xe0\xb8\xaa,
// \\, &#3626; and &#3626.
func unescapeRunes(in []foldedRune) (out []foldedRune, changed bool) {
	at := func(i int) rune {
		if i < len(in) {
			return in[i].r
		}
		return -1
	}
	number := func(i, n, base int) (int64, bool) {
		if n < 1 || n > 8 || i+n > len(in) {
			return 0, false
		}
		var digits [8]byte
		for k := range n {
			r := in[i+k].r
			if r >= utf8.RuneSelf || !alnum(r) {
				return 0, false
			}
			digits[k] = byte(r)
		}
		v, err := strconv.ParseInt(string(digits[:n]), base, 64)
		return v, err == nil
	}
	add := func(r rune, from, to int) {
		out, changed = append(out, foldedRune{r, in[from].from, in[to-1].to}), true
	}
	out = make([]foldedRune, 0, len(in))
	// Each returns how many characters it read at i, or 0.
	bytesAt := func(i int, sign string, old func(byte) rune) int {
		size := len(sign) + 2
		var buf []byte
		for k := i; at(k) == rune(sign[0]) && (len(sign) == 1 || at(k+1) == rune(sign[1])); k += size {
			v, ok := number(k+len(sign), 2, 16)
			if !ok {
				break
			}
			buf = append(buf, byte(v))
		}
		from := i
		for _, c := range decodeBytes(buf, old) {
			to := from + c.size*size
			if c.r < 0 {
				out = append(out, in[from:to]...)
			} else {
				add(c.r, from, to)
			}
			from = to
		}
		return from - i
	}
	utf16At := func(i int) int {
		v, ok := number(i+2, 4, 16)
		if !ok {
			return 0
		}
		n := 6
		if v >= 0xd800 && v < 0xdc00 && at(i+6) == at(i) && at(i+7) == 'u' {
			if low, ok := number(i+8, 4, 16); ok && low >= 0xdc00 && low < 0xe000 {
				v, n = 0x10000+(v-0xd800)<<10+(low-0xdc00), 12
			}
		}
		add(rune(v), i, i+n)
		return n
	}
	codeAt := func(v int64, ok bool, i, n int) int {
		if !ok || v == 0 || !utf8.ValidRune(rune(min(v, utf8.MaxRune+1))) {
			return 0
		}
		add(rune(v), i, i+n)
		return n
	}
	entityAt := func(i int) int {
		end := i + 1
		for end < len(in) && end-i < 34 && in[end].r < utf8.RuneSelf && (alnum(in[end].r) || in[end].r == '#') {
			end++
		}
		if at(end) == ';' && end > i+1 {
			var raw strings.Builder
			for _, f := range in[i : end+1] {
				raw.WriteRune(f.r)
			}
			if text := html.UnescapeString(raw.String()); text != raw.String() {
				for _, r := range text {
					add(r, i, end+1)
				}
				return end + 1 - i
			}
		}
		if at(i+1) != '#' {
			return 0
		}
		from, base, digits := i+2, 10, "0123456789"
		if at(from) == 'x' || at(from) == 'X' {
			from, base, digits = from+1, 16, "0123456789abcdefABCDEF"
		}
		n := 0
		for n < 7 && from+n < len(in) && strings.ContainsRune(digits, in[from+n].r) {
			n++
		}
		v, ok := number(from, n, base)
		return codeAt(v, ok, i, from+n-i)
	}
	for i := 0; i < len(in); {
		n := 0
		switch next := at(i + 1); in[i].r {
		case '%':
			if next == 'u' {
				n = utf16At(i)
			} else {
				n = bytesAt(i, "%", thaiByte)
			}
		case '\\':
			switch {
			case next == '\\':
				add('\\', i, i+2)
				n = 2
			case next == 'x':
				n = bytesAt(i, `\x`, latinByte)
			case next == 'u' && at(i+2) == '{':
				size := 0
				for size < 7 && at(i+3+size) != '}' {
					size++
				}
				v, ok := number(i+3, size, 16)
				n = codeAt(v, ok && at(i+3+size) == '}', i, size+4)
			case next == 'u':
				n = utf16At(i)
			}
		case '&':
			n = entityAt(i)
		}
		if n == 0 {
			out = append(out, in[i])
			n = 1
		}
		i += n
	}
	return out, changed
}

// HiddenForm is a hidden value in one of the ways in which it can stand in a text.
type HiddenForm struct {
	text        string
	first, last rune // without marks
	word        bool // counts only as a word of its own
	pairs       []uint16
}

// HiddenForms returns them for a value, ready to be searched.
func HiddenForms(value string) []HiddenForm {
	var out []HiddenForm
	raws := []string{value}
	// An escaped word without signs folds to the word itself.
	if strings.ContainsFunc(value, func(r rune) bool { return !alnum(r) && !unicode.IsMark(r) }) {
		raws = append(raws, url.QueryEscape(value))
	}
	if strings.Contains(value, " ") {
		raws = append(raws, strings.ReplaceAll(value, " ", "-"), strings.ReplaceAll(value, " ", "_"), strings.ReplaceAll(value, " ", ""))
	}
	for _, raw := range raws {
		f := FoldText(strings.TrimSpace(raw))
		if f.text == "" || slices.ContainsFunc(out, func(o HiddenForm) bool { return o.text == f.text }) {
			continue
		}
		form := HiddenForm{text: f.text, word: TextLength(f.text) < 6}
		form.first, form.last = f.near(0, 1), f.near(len(f.runes)-1, -1)
		for i := 1; i < len(f.runes); i++ {
			form.pairs = append(form.pairs, pairOf(f.runes[i-1].r, f.runes[i].r))
		}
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
func (t FoldedText) Find(form HiddenForm) [][2]int { return t.find(form, form.word, false) }

// HasForm reports whether Find finds the form.
func (t FoldedText) HasForm(form HiddenForm) bool { return len(t.find(form, form.word, true)) > 0 }

// HasInside is HasForm for a short form inside a longer word too.
func (t FoldedText) HasInside(form HiddenForm) bool { return len(t.find(form, false, true)) > 0 }

func (t FoldedText) find(form HiddenForm, word, one bool) (out [][2]int) {
	if t.pairs != nil {
		for _, n := range form.pairs {
			if t.pairs[n>>6]&(1<<(n&63)) == 0 {
				return nil
			}
		}
	}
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
		if out = append(out, place); one {
			break
		}
		at = n + len(form.text)
	}
	return out
}
