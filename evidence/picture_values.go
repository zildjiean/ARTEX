package evidence

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// HiddenValues are the texts under the hide boxes: whole phrases, and the single
// words of them. What does not fit well into one of these is hidden too, and Unsure
// tells the person to look: a box that cuts a word or lies on no known text, and a
// long run of a script without spaces, where nothing says which part is the name.
type HiddenValues struct {
	Phrases, Words []string
	Unsure         bool
}

// maxNameLength is the number of letters above which such a run is hardly one name.
const maxNameLength = 20

// Forms of address that are written right beside a name. A text may leave them out.
var (
	titlesBefore = []string{"นางสาว", "เด็กหญิง", "เด็กชาย", "น.ส.", "ด.ช.", "ด.ญ.", "คุณ", "นาย", "นาง", "ดร."}
	titlesAfter  = []string{"さん", "さま", "くん", "ちゃん", "先生", "様", "氏", "君", "女士", "小姐", "님", "씨"}
)

// ValuesUnder returns what the page showed under the hide boxes.
func ValuesUnder(words []db.PictureWord, edits []db.PictureEdit) HiddenValues {
	out := HiddenValues{Unsure: db.PictureTextCut(words) && slices.ContainsFunc(edits, func(e db.PictureEdit) bool { return e.Kind == db.EditHide })}
	touched := make([]bool, len(edits))
	covered := func(w db.PictureWord) (yes bool) {
		cut := false
		for i, e := range edits {
			if e.Kind != db.EditHide || w.W <= 0 || w.H <= 0 {
				continue
			}
			x := min(w.X+w.W, e.X+e.W) - max(w.X, e.X)
			y := min(w.Y+w.H, e.Y+e.H) - max(w.Y, e.Y)
			if x <= 0 || y <= 0 {
				continue
			}
			across, down := float64(x)/float64(w.W), float64(y)/float64(w.H)
			switch {
			case w.Field != "":
				// Its text fills only a part of a field.
				if x >= min(8, w.W) && down >= .4 {
					yes, touched[i] = true, true
					cut = cut || w.Field == "password" // its value is not known
				}
			case across*down >= .4:
				yes, touched[i] = true, true
				cut = cut || across < .75 && strings.ContainsFunc(w.Text, db.UnspacedScript)
			case across >= .2 && down >= .4 || x*y*2 >= e.W*e.H:
				touched[i], cut = true, true
			}
		}
		out.Unsure = out.Unsure || cut || yes && utf8.RuneCountInString(w.Text) >= db.MaxPictureWordLength
		return yes
	}
	add := func(list *[]string, s string) {
		if !slices.Contains(*list, s) {
			*list = append(*list, s)
		}
	}
	for _, w := range words {
		if w.Field != "" && covered(w) && w.Text != "" {
			out.addPhrase(w.Text, add)
		}
	}
	for _, b := range textBlocks(words) {
		phrase, run := "", ""
		var runs []string
		endRun := func() {
			if run != "" {
				runs = append(runs, run)
			}
			run = ""
		}
		end := func() {
			endRun()
			if phrase != "" {
				out.addPhrase(phrase, add)
				for _, r := range runs {
					out.addWord(r, len(runs) == 1, add)
				}
			}
			phrase, runs = "", nil
		}
		for _, w := range b.words {
			if !covered(w) {
				end()
				continue
			}
			if w.Space {
				endRun()
				if phrase != "" {
					phrase += " "
				}
			}
			phrase += w.Text
			run += w.Text
		}
		end()
	}
	for i, e := range edits {
		out.Unsure = out.Unsure || e.Kind == db.EditHide && !touched[i]
	}
	longFirst := func(a, b string) int { return len(b) - len(a) }
	slices.SortStableFunc(out.Phrases, longFirst)
	slices.SortStableFunc(out.Words, longFirst)
	return out
}

type addValue func(list *[]string, s string)

func partOfWord(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) }

// addPhrase takes everything that has a letter or a digit, however short.
func (v *HiddenValues) addPhrase(s string, add addValue) {
	if s = strings.TrimSpace(s); strings.ContainsFunc(s, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) {
		add(&v.Phrases, s)
		if !strings.ContainsFunc(s, unicode.IsSpace) {
			return
		}
		for _, t := range titlesBefore { // "คุณ สมชาย ใจดี"
			if rest, ok := strings.CutPrefix(s, t+" "); ok {
				add(&v.Phrases, rest)
			}
		}
	}
}

// addWord takes a run of the page without a space in it. alone says that nothing else
// is in the phrase.
func (v *HiddenValues) addWord(s string, alone bool, add addValue) {
	s = strings.TrimLeftFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	s = strings.TrimRightFunc(s, func(r rune) bool { return !partOfWord(r) })
	if s == "" {
		return
	}
	if !strings.ContainsFunc(s, db.UnspacedScript) {
		if alone || spacedWord(s) {
			add(&v.Words, s)
		}
		return
	}
	if slices.Contains(titlesBefore, s) || slices.Contains(titlesAfter, s) || slices.Contains(titlesBefore, s+".") {
		if alone {
			add(&v.Words, s)
		}
		return
	}
	parts := []string{s}
	if fields := strings.FieldsFunc(s, func(r rune) bool { return !partOfWord(r) }); len(fields) > 1 {
		for _, f := range fields { // "สมชาย,สมหญิง"
			if strings.ContainsFunc(f, db.UnspacedScript) {
				parts = append(parts, f)
			}
		}
	}
	for _, part := range parts {
		if alone && part == s || unspacedWord(part) {
			add(&v.Words, part)
		}
		n := 0
		for _, r := range part {
			if db.UnspacedScript(r) && !unicode.IsMark(r) {
				n++
			}
		}
		v.Unsure = v.Unsure || n > maxNameLength
		for _, t := range titlesBefore {
			if rest, ok := strings.CutPrefix(part, t); ok && unspacedWord(rest) {
				add(&v.Words, rest)
				break
			}
		}
		for _, t := range titlesAfter {
			if rest, ok := strings.CutSuffix(part, t); ok && unspacedWord(rest) {
				add(&v.Words, rest)
				break
			}
		}
	}
	// A name in Latin letters or a number between the others.
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return !partOfWord(r) || db.UnspacedScript(r) || unicode.IsMark(r) }) {
		if spacedWord(f) {
			add(&v.Words, f)
		}
	}
}

// spacedWord leaves out the short words of a sentence: "of", "a".
func spacedWord(s string) bool {
	n := db.TextLength(s)
	return n >= 3 || n == 2 && strings.ContainsFunc(s, func(r rune) bool { return unicode.IsUpper(r) || unicode.IsDigit(r) })
}

// unspacedWord leaves out single letters, but a single Chinese character is a name.
// A word cannot begin with a vowel that belongs to the letter before it.
func unspacedWord(s string) bool {
	first := []rune(s + " ")[0]
	if unicode.IsMark(first) || strings.ContainsRune("ะาำๅๆະາຳ", first) {
		return false
	}
	n := db.TextLength(s)
	return n >= 2 || n == 1 && unicode.Is(unicode.Han, first)
}

// List has each phrase and word once, the longest first. It is never nil.
func (v HiddenValues) List() []string {
	out := []string{}
	for _, s := range slices.Concat(v.Phrases, v.Words) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out
}

func hiddenForms(values []string) []db.HiddenForm {
	var out []db.HiddenForm
	for _, s := range values {
		out = append(out, db.HiddenForms(s)...)
	}
	return out
}

// Hide replaces the hidden values, and everything that looks like personal data
// or a secret, in a text that goes with the copy.
func (v HiddenValues) Hide(s string) string {
	text := db.FoldText(s)
	var places [][2]int
	for _, form := range hiddenForms(v.List()) {
		places = append(places, text.Find(form)...)
	}
	slices.SortFunc(places, func(a, b [2]int) int { return a[0] - b[0] })
	var out strings.Builder
	last := 0
	for i := 0; i < len(places); {
		from, to := places[i][0], places[i][1]
		for i++; i < len(places) && places[i][0] <= to; i++ {
			to = max(to, places[i][1])
		}
		out.WriteString(s[last:from] + hiddenText)
		last = to
	}
	return hidePatterns(out.String() + s[last:])
}

// ShownIn returns a test whether a text still shows a hidden value, by the rule that
// Hide has. The small words of a longer phrase, as in "the order of", do not count:
// nearly every text has them.
func (v HiddenValues) ShownIn() func(string) bool {
	values := slices.Clone(v.Phrases)
	for _, w := range v.Words {
		if db.TextLength(w) > 3 || strings.ContainsFunc(w, func(r rune) bool { return !unicode.IsLower(r) }) {
			values = append(values, w)
		}
	}
	forms := hiddenForms(values)
	return func(s string) bool {
		text := db.FoldText(s)
		return slices.ContainsFunc(forms, func(form db.HiddenForm) bool { return len(text.Find(form)) > 0 })
	}
}

// LeftIn reports whether a text of the copy still has a hidden value inside a longer
// word. It stays there, because "Ann" is not hidden in "Annual": a person must look.
func (v HiddenValues) LeftIn(s string) bool {
	text := db.FoldText(s)
	return slices.ContainsFunc(v.List(), func(value string) bool {
		return db.TextLength(value) >= 3 && slices.ContainsFunc(db.HiddenForms(value), func(form db.HiddenForm) bool { return len(text.FindInside(form)) > 0 })
	})
}

// CutFrom reports whether hiding a very short value of a script without spaces took
// something out of a text, perhaps out of another word.
func (v HiddenValues) CutFrom(recorded string) bool {
	text := db.FoldText(recorded)
	return slices.ContainsFunc(v.List(), func(value string) bool {
		return db.TextLength(value) <= 3 && strings.ContainsFunc(value, db.UnspacedScript) &&
			slices.ContainsFunc(db.HiddenForms(value), func(form db.HiddenForm) bool { return len(text.Find(form)) > 0 })
	})
}
