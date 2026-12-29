package evidence

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// Places on a picture that look like personal data or secrets, found by fixed
// patterns in the words of the page. No model is asked. They miss things, such as
// names in running text and text inside images: a person must look.

// PictureSuggestion is a place that a person may want to hide.
type PictureSuggestion struct {
	Kind string `json:"kind"`
	X    int    `json:"x"`
	Y    int    `json:"y"`
	W    int    `json:"w"`
	H    int    `json:"h"`
}

const maxPictureSuggestions = 80

// hiddenText stands for a hidden value in the texts of a copy.
const hiddenText = "***"

type textPattern struct {
	kind string
	re   *regexp.Regexp
	ok   func(string) bool
}

var textPatterns = []textPattern{
	{"token", regexp.MustCompile(`eyJ[\w-]{5,}\.[\w-]{5,}(?:\.[\w-]*)?`), nil},
	{"token", regexp.MustCompile(`\b(?:sk-|sk_|pk_|rk_|ghp_|gho_|ghs_|github_pat_|glpat-|xox[abp]-|AKIA|AIza)[\w-]{8,}`), nil},
	{"token", regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[\w.~+/=-]{8,}`), nil},
	{"token", regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`), nil},
	{"token", regexp.MustCompile(`[A-Za-z0-9_+-]{20,}={0,2}`), looksRandom},
	{"email", regexp.MustCompile(`(?i)[\w.+-]+(?:@|%40)[a-z0-9-]+(?:\.[a-z0-9-]+)+`), nil},
	{"card", regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`), luhn},
	{"card", regexp.MustCompile(`[*•xX]{2,}(?:[ -]?[*•xX]+)*[ -]?\d{3,4}\b`), nil},
	{"id_number", regexp.MustCompile(`\b\d[ -]?\d{4}[ -]?\d{5}[ -]?\d{2}[ -]?\d\b`), nil},
	{"id_number", regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), nil},
	{"phone", regexp.MustCompile(`(?:\+|\b)\(?\d{1,4}\)?(?:[ -]?\(?\d{2,4}\)?){1,4}\b`), looksLikePhone},
}

func digits(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

func looksLikePhone(s string) bool {
	n := len(digits(s))
	return n >= 9 && n <= 15 && (s[0] == '+' || s[0] == '0' || s[0] == '(')
}

func luhn(s string) bool {
	d, sum := digits(s), 0
	for i := range len(d) {
		n := int(d[len(d)-1-i] - '0')
		if i%2 == 1 {
			if n *= 2; n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	return sum%10 == 0
}

// looksRandom tells a token from a long word or a readable-name-of-a-page.
func looksRandom(s string) bool {
	letters, numbers, longest, run := 0, 0, 0, 0
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			numbers++
		case unicode.IsLetter(r):
			letters++
		}
		if r == '-' || r == '_' {
			run = 0
		} else if run++; run > longest {
			longest = run
		}
	}
	return numbers >= 3 && letters >= 3 && longest >= 16
}

// labels name a value that is personal or secret whatever it looks like.
var (
	secretLabel   = regexp.MustCompile(`(?i)^(?:.{0,20}\b)?(?:password|passwd|pass ?phrase|pin|otp|secret|token|api[ _-]?key|private key|session(?: id)?|cookie|รหัสผ่าน)\s*[:：]?\s*$`)
	personalLabel = regexp.MustCompile(`(?i)^(?:(?:full|first|last|middle|family|given|customer|user|contact|account|holder|billing|shipping|delivery|home|postal|street|mobile|national|tax|passport|citizen|bank|card|your)[ _-]?){0,2}(?:name|username|address|e-?mail|phone|tel|telephone|mobile|fax|id(?: card)?(?: (?:no\.?|number))?|passport|ssn|iban|(?:account|card|passport|tax|phone)?(?: (?:no\.?|number))|birthday|date of birth|dob|ชื่อ.{0,20}|นามสกุล|ที่อยู่.{0,20}|โทร.{0,20}|เบอร์.{0,20}|อีเมล|เลข.{0,30}|วันเกิด)\s*[:：]?\s*$`)
	inlineLabel   = regexp.MustCompile(`^([^:：]{2,40}[:：])\s*(\S.*)$`)
)

func labelKind(label string) string {
	switch label = strings.TrimSpace(label); {
	case label == "" || strings.Trim(label, ":：. ") == "":
		return ""
	case secretLabel.MatchString(label):
		return "secret"
	case personalLabel.MatchString(label):
		return "personal"
	}
	return ""
}

// textBlock is one block of text of the page with the place of each word in it.
type textBlock struct {
	text  string
	label string
	words []db.PictureWord
	start []int // byte offset of words[i] in text
}

func textBlocks(words []db.PictureWord) []*textBlock {
	var out []*textBlock
	byGroup := map[int]*textBlock{}
	for _, w := range words {
		if w.Field != "" || w.Text == "" {
			continue
		}
		b := byGroup[w.Group]
		if b == nil {
			b = &textBlock{label: w.Label}
			byGroup[w.Group] = b
			out = append(out, b)
		}
		if w.Space && b.text != "" {
			b.text += " "
		}
		b.start = append(b.start, len(b.text))
		b.text += w.Text
		b.words = append(b.words, w)
	}
	return out
}

func (b *textBlock) between(from, to int) []db.PictureWord {
	var out []db.PictureWord
	for i, w := range b.words {
		if b.start[i] < to && b.start[i]+len(w.Text) > from {
			out = append(out, w)
		}
	}
	return out
}

// SuggestPictureBoxes returns the places on a picture of this size to look at.
func SuggestPictureBoxes(words []db.PictureWord, width, height int) []PictureSuggestion {
	out := []PictureSuggestion{}
	add := func(kind string, words []db.PictureWord) {
		for i := 0; i < len(words); {
			// Words on one line become one box.
			box := rect(words[i])
			j := i + 1
			for ; j < len(words) && abs(words[j].Y-words[i].Y) < max(4, words[i].H/2); j++ {
				box = union(box, rect(words[j]))
			}
			i = j
			x1, y1 := max(0, box.X-3), max(0, box.Y-2)
			x2, y2 := min(width, box.X+box.W+3), min(height, box.Y+box.H+2)
			if x2-x1 < 4 || y2-y1 < 4 || len(out) >= maxPictureSuggestions {
				continue
			}
			s := PictureSuggestion{kind, x1, y1, x2 - x1, y2 - y1}
			if !slices.ContainsFunc(out, func(o PictureSuggestion) bool {
				return o.X <= s.X && o.Y <= s.Y && o.X+o.W >= s.X+s.W && o.Y+o.H >= s.Y+s.H
			}) {
				out = append(out, s)
			}
		}
	}
	for _, w := range words {
		if w.Field == "password" {
			add("secret", []db.PictureWord{w})
		} else if w.Field != "" && w.Text != "" {
			add("field", []db.PictureWord{w})
		}
	}
	for _, b := range textBlocks(words) {
		if kind := labelKind(b.label); kind != "" && utf8.RuneCountInString(b.text) <= 200 && labelKind(b.text) == "" {
			add(kind, b.words)
			continue
		}
		if m := inlineLabel.FindStringSubmatchIndex(b.text); m != nil && m[5]-m[4] <= 400 {
			if kind := labelKind(b.text[m[2]:m[3]]); kind != "" {
				add(kind, b.between(m[4], m[5]))
				continue
			}
		}
		taken := make([]bool, len(b.words))
		for _, p := range textPatterns {
			for _, at := range p.re.FindAllStringIndex(b.text, 50) {
				if p.ok != nil && !p.ok(b.text[at[0]:at[1]]) {
					continue
				}
				var hit []db.PictureWord
				for i, w := range b.words {
					if !taken[i] && b.start[i] < at[1] && b.start[i]+len(w.Text) > at[0] {
						taken[i] = true
						hit = append(hit, w)
					}
				}
				add(p.kind, hit)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b PictureSuggestion) int {
		if a.Y != b.Y {
			return a.Y - b.Y
		}
		return a.X - b.X
	})
	return out
}

func rect(w db.PictureWord) PictureSuggestion {
	return PictureSuggestion{X: w.X, Y: w.Y, W: w.W, H: w.H}
}

func union(a, b PictureSuggestion) PictureSuggestion {
	x1, y1, x2, y2 := min(a.X, b.X), min(a.Y, b.Y), max(a.X+a.W, b.X+b.W), max(a.Y+a.H, b.Y+b.H)
	return PictureSuggestion{X: x1, Y: y1, W: x2 - x1, H: y2 - y1}
}

func abs(n int) int { return max(n, -n) }

// HiddenValues are the texts under the hide boxes: whole phrases, and the single
// words of them.
type HiddenValues struct{ Phrases, Words []string }

// ValuesUnder returns what the page showed under the hide boxes.
func ValuesUnder(words []db.PictureWord, edits []db.PictureEdit) HiddenValues {
	covered := func(w db.PictureWord) bool {
		for _, e := range edits {
			if e.Kind != db.EditHide {
				continue
			}
			x := min(w.X+w.W, e.X+e.W) - max(w.X, e.X)
			y := min(w.Y+w.H, e.Y+e.H) - max(w.Y, e.Y)
			if x > 0 && y > 0 && x*y*10 >= w.W*w.H*4 {
				return true
			}
		}
		return false
	}
	var out HiddenValues
	word := func(s string) {
		if s = strings.TrimFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }); utf8.RuneCountInString(s) >= 3 {
			out.Words = append(out.Words, s)
		}
	}
	for _, w := range words {
		if w.Field != "" && w.Text != "" && covered(w) {
			out.Phrases = append(out.Phrases, w.Text)
		}
	}
	for _, b := range textBlocks(words) {
		phrase := ""
		end := func() {
			if utf8.RuneCountInString(phrase) >= 3 {
				out.Phrases = append(out.Phrases, phrase)
			}
			phrase = ""
		}
		for _, w := range b.words {
			if !covered(w) {
				end()
				continue
			}
			if phrase != "" && w.Space {
				phrase += " "
			}
			phrase += w.Text
			word(w.Text)
		}
		end()
	}
	longFirst := func(a, b string) int { return len(b) - len(a) }
	slices.SortFunc(out.Phrases, longFirst)
	slices.SortFunc(out.Words, longFirst)
	return out
}

// hidePatterns replaces what looks like personal data or a secret.
func hidePatterns(s string) string {
	for _, p := range textPatterns {
		s = p.re.ReplaceAllStringFunc(s, func(m string) string {
			if p.ok != nil && !p.ok(m) {
				return m
			}
			return hiddenText
		})
	}
	return s
}

// replaceFold replaces old in s, without regard to case. With whole, only where no
// letter or digit is beside it.
func replaceFold(s, old string, whole bool) string {
	expr := `(?i)` + regexp.QuoteMeta(old)
	re, err := regexp.Compile(expr)
	if err != nil || old == "" {
		return s
	}
	var out strings.Builder
	last := 0
	for _, at := range re.FindAllStringIndex(s, -1) {
		if whole {
			before, _ := utf8.DecodeLastRuneInString(s[:at[0]])
			after, _ := utf8.DecodeRuneInString(s[at[1]:])
			if alnum(before) || alnum(after) {
				continue
			}
		}
		out.WriteString(s[last:at[0]] + hiddenText)
		last = at[1]
	}
	return out.String() + s[last:]
}

func alnum(r rune) bool { return r != utf8.RuneError && (unicode.IsLetter(r) || unicode.IsDigit(r)) }

// Hide replaces the hidden values, and everything that looks like personal data
// or a secret, in a text that goes with the copy.
func (v HiddenValues) Hide(s string) string {
	for _, p := range v.Phrases {
		for _, form := range []string{p, url.PathEscape(p), url.QueryEscape(p), strings.ReplaceAll(p, " ", "-"), strings.ReplaceAll(p, " ", "_"), strings.ReplaceAll(p, " ", "")} {
			s = replaceFold(s, form, utf8.RuneCountInString(form) < 6)
		}
	}
	for _, w := range v.Words {
		s = replaceFold(replaceFold(s, w, true), url.PathEscape(w), true)
	}
	return hidePatterns(s)
}

// ShownIn reports whether a text still shows a hidden phrase.
func (v HiddenValues) ShownIn(s string) bool {
	return slices.ContainsFunc(v.Phrases, func(p string) bool {
		return utf8.RuneCountInString(p) >= 4 && replaceFold(s, p, true) != s
	})
}

// SafeAddress is the address for a masked report before a person changes it: no
// user, no fragment, no value of the query.
func SafeAddress(raw string) string {
	base, _, _ := strings.Cut(raw, "#")
	base, query, has := strings.Cut(base, "?")
	if u, err := url.Parse(base); err == nil && u.User != nil {
		u.User = nil
		base = u.String()
	}
	base = hidePatterns(base)
	if !has || query == "" {
		return base
	}
	parts := strings.Split(query, "&")
	for i, part := range parts {
		name, _, found := strings.Cut(part, "=")
		if !found {
			parts[i] = hiddenText
			continue
		}
		parts[i] = hidePatterns(name) + "=" + hiddenText
	}
	return base + "?" + strings.Join(parts, "&")
}
