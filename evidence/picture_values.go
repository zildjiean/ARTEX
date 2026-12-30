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
//
// Joined: a box covers several words of the page that are written together. They are
// hidden together only, because one of them may be an ordinary word. PartsLeft says
// where one of them still stands.
type HiddenValues struct {
	Phrases, Words []string
	Unsure         bool
	Joined         bool
	gap            bool
	runs           []wordRun
	forms          map[string][]db.HiddenForm // of the values, made once
}

// wordRun are the words of the page under a box between two spaces.
type wordRun struct {
	parts []wordPart
	// ending: these are the letters of one Korean word, and it may end in a particle.
	ending bool
}

type wordPart struct {
	db.PictureWord
	boxes []int // that cover it, each by itself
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
	out := HiddenValues{forms: map[string][]db.HiddenForm{}, Unsure: db.PictureTextCut(words) && slices.ContainsFunc(edits, func(e db.PictureEdit) bool { return e.Kind == db.EditHide })}
	touched, covers := make([]bool, len(edits)), make([]int, len(edits))
	covered := func(w db.PictureWord) (yes bool, boxes []int) {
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
			covers[i] += x * y
			across, down := float64(x)/float64(w.W), float64(y)/float64(w.H)
			switch {
			case w.Field != "":
				// Its text fills only a part of a field.
				if x >= min(8, w.W) && down >= .4 {
					yes, touched[i] = true, true
					// A password has no value here, a list shows another text than its
					// value, and an empty field can show a hint.
					cut = cut || w.Field != "field" || w.Text == ""
				}
			case across*down >= .4:
				yes, touched[i] = true, true
				boxes = append(boxes, i)
				cut = cut || across < .75 && strings.ContainsFunc(w.Text, db.UnspacedScript)
			case across >= .2 && down >= .4 || x*y*2 >= e.W*e.H:
				touched[i], cut = true, true
			}
		}
		out.Unsure = out.Unsure || cut || yes && utf8.RuneCountInString(w.Text) >= db.MaxPictureWordLength
		out.gap = out.gap || yes && koreanLetters(w.Text) >= 3
		return yes, boxes
	}
	type value struct {
		list *[]string
		s    string
	}
	known := map[value]bool{}
	add := func(list *[]string, s string) {
		if !known[value{list, s}] {
			known[value{list, s}] = true
			*list = append(*list, s)
		}
	}
	var pieces []string
	for _, w := range words {
		if w.Field == "" {
			continue
		}
		if yes, _ := covered(w); yes && w.Text != "" {
			out.addPhrase(w.Text, add)
			// The page does not say where a word in a field stands or ends.
			pieces = append(pieces, wordPieces(w.Text)...)
			out.gap = out.gap || strings.ContainsFunc(w.Text, db.UnspacedScript)
		}
	}
	for _, b := range textBlocks(words) {
		phrase := ""
		var run []wordPart
		var runs [][]wordPart
		endRun := func() {
			if len(run) > 0 {
				runs = append(runs, run)
			}
			run = nil
		}
		end := func() {
			endRun()
			if phrase != "" {
				out.addPhrase(phrase, add)
				for _, r := range runs {
					out.addWord(textOf(r), len(runs) == 1, add)
					out.addPicked(r, add)
					out.runs = append(out.runs, wordRun{parts: r})
				}
			}
			phrase, runs = "", nil
		}
		for _, w := range b.words {
			yes, boxes := covered(w)
			if !yes {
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
			if p := wordPieces(w.Text); len(p) > 1 {
				pieces = append(pieces, p...)
			}
			run = append(run, wordPart{w, boxes})
		}
		end()
	}
	for i, e := range edits {
		out.Unsure = out.Unsure || e.Kind == db.EditHide && !touched[i]
		// Without any value the portal could not see that there is a box.
		out.gap = out.gap || e.Kind == db.EditHide && (covers[i]*2 < e.W*e.H || len(out.Phrases) == 0)
	}
	alone := func(s string) bool {
		return formOfAddress(s) || known[value{&out.Words, s}] || known[value{&out.Phrases, s}]
	}
	out.runs = slices.DeleteFunc(out.runs, func(r wordRun) bool {
		n, left := 0, false
		for _, p := range r.parts {
			if s := strings.TrimFunc(p.Text, func(r rune) bool { return !partOfWord(r) }); s != "" {
				n++
				left = left || !alone(s)
			}
		}
		out.Joined = out.Joined || left && n > 1
		return !left
	})
	// Customer:Jane and Jane's are one word of the page. ARTEX knows that it has parts,
	// but not where they stand.
	for _, s := range pieces {
		if alone(s) {
			continue
		}
		out.gap = true
		if len(s) > 2 || strings.ContainsFunc(s, unicode.IsLetter) {
			out.runs = append(out.runs, wordRun{parts: []wordPart{{PictureWord: db.PictureWord{Text: s}}}})
		}
	}
	for _, w := range out.Words {
		out.addKorean(w)
	}
	longFirst := func(a, b string) int { return len(b) - len(a) }
	slices.SortStableFunc(out.Phrases, longFirst)
	slices.SortStableFunc(out.Words, longFirst)
	return out
}

// GapKnown reports whether ARTEX knows of something under the boxes that a masked
// report will not hide everywhere by itself. False is no promise: a name with an ending
// or in another spelling is a gap that nobody knows of.
func (v HiddenValues) GapKnown() bool { return v.Unsure || v.Joined || v.gap || len(v.runs) > 0 }

// wordPieces are the parts of a word between its signs.
func wordPieces(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return !partOfWord(r) })
}

func koreanLetters(s string) (n int) {
	for _, r := range s {
		if unicode.Is(unicode.Hangul, r) {
			n++
		}
	}
	return n
}

func textOf(parts []wordPart) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.Text)
	}
	return b.String()
}

// addPicked takes the words that a box covers by itself inside a longer run: with a
// second box over the name alone a person says which of the words is the secret.
func (v *HiddenValues) addPicked(run []wordPart, add addValue) {
	if len(run) < 2 {
		return
	}
	var boxes []int
	for _, p := range run {
		boxes = append(boxes, p.boxes...)
	}
	slices.Sort(boxes)
	for _, box := range slices.Compact(boxes) {
		for i := 0; i < len(run); i++ {
			j := i
			for j < len(run) && slices.Contains(run[j].boxes, box) {
				j++
			}
			if j > i && j-i < len(run) {
				v.addWord(textOf(run[i:j]), true, add)
			}
			i = max(i, j)
		}
	}
}

// addKorean: the browser does not part a name from the particle after it, as in 김철수는.
func (v *HiddenValues) addKorean(word string) {
	letters := []rune(word)
	if len(letters) < 3 || len(letters) > maxNameLength || slices.ContainsFunc(letters, func(r rune) bool { return !unicode.Is(unicode.Hangul, r) }) {
		return
	}
	run := wordRun{ending: true}
	for _, r := range letters {
		run.parts = append(run.parts, wordPart{PictureWord: db.PictureWord{Text: string(r)}})
	}
	v.runs = append(v.runs, run)
}

func formOfAddress(s string) bool {
	return slices.Contains(titlesBefore, s) || slices.Contains(titlesAfter, s) || slices.Contains(titlesBefore, s+".")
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
	if formOfAddress(s) {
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
	out, known := []string{}, map[string]bool{}
	for _, s := range slices.Concat(v.Phrases, v.Words) {
		if !known[s] {
			known[s] = true
			out = append(out, s)
		}
	}
	slices.SortStableFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out
}

func (v HiddenValues) formsOf(s string) []db.HiddenForm {
	f, ok := v.forms[s]
	if !ok {
		if f = db.HiddenForms(s); v.forms != nil {
			v.forms[s] = f
		}
	}
	return f
}

func (v HiddenValues) hiddenForms(values []string) []db.HiddenForm {
	var out []db.HiddenForm
	for _, s := range values {
		out = append(out, v.formsOf(s)...)
	}
	return out
}

// Hide replaces the hidden values, and everything that looks like personal data
// or a secret, in a text that goes with the copy.
func (v HiddenValues) Hide(s string) string { return hidePatterns(v.Replacer()(s)) }

// Replacer replaces the hidden values only, as a masked report does with the texts of
// the finding.
func (v HiddenValues) Replacer() func(string) string {
	forms := v.hiddenForms(v.List())
	return func(s string) string { return replaceForms(s, forms) }
}

func replaceForms(s string, forms []db.HiddenForm) string {
	text := db.FoldText(s)
	var places [][2]int
	for _, form := range forms {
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
	return out.String() + s[last:]
}

// notable leaves the small words of a longer phrase out.
func (v HiddenValues) notable() []string {
	values := slices.Clone(v.Phrases)
	for _, w := range v.Words {
		if !smallWord(w) {
			values = append(values, w)
		}
	}
	return values
}

func smallWord(s string) bool {
	return db.TextLength(s) <= 3 && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsLower(r) })
}

// ShownIn returns a test whether a text still shows a hidden value, by the rule that
// Hide has. The small words of a longer phrase, as in "the order of", do not count:
// nearly every text has them.
func (v HiddenValues) ShownIn() func(string) bool {
	forms := v.hiddenForms(v.notable())
	return func(s string) bool {
		text := db.FoldText(s)
		return slices.ContainsFunc(forms, text.HasForm)
	}
}

// LeftIn reports whether a text of the copy still has a hidden value inside a longer
// word. It stays there, because "Ann" is not hidden in "Annual": a person must look.
func (v HiddenValues) LeftIn(s string) bool { return v.leftIn(v.List())(s) }

func (v HiddenValues) leftIn(values []string) func(string) bool {
	forms := v.hiddenForms(slices.DeleteFunc(slices.Clone(values), func(s string) bool {
		return db.TextLength(s) < 2 || utf8.RuneCountInString(s) < 3 // with the vowels of Hindi, which are marks
	}))
	return func(s string) bool {
		text := db.FoldText(s)
		return slices.ContainsFunc(forms, text.HasInside)
	}
}

// LeftWord is a word under a hide box that is not hidden by itself, with its place on
// the picture. W is 0 when a box over that place would not hide the word alone.
type LeftWord struct {
	Text string `json:"text"`
	X    int    `json:"x"`
	Y    int    `json:"y"`
	W    int    `json:"w"`
	H    int    `json:"h"`
}

// commonHan are words of one character that nearly every text has.
const commonHan = "的了是在和與与有不為为"

func oneLetter(s string) bool { return db.TextLength(s) == 1 && !strings.Contains(commonHan, s) }

// partsLeft returns a function that finds the words of the runs in a text in which the
// hidden values are replaced already. Single letters that stand together there are one
// word: the browser cuts a name that it does not know.
func (v HiddenValues) partsLeft() func(string) []LeftWord {
	return func(s string) (out []LeftWord) {
		text, known := db.FoldText(s), map[string]bool{}
		has := func(s string) bool { return slices.ContainsFunc(v.formsOf(s), text.HasForm) }
		for _, run := range v.runs {
			for i := 0; i < len(run.parts) && (i == 0 || !run.ending); i++ {
				if !strings.ContainsFunc(run.parts[i].Text, partOfWord) {
					continue
				}
				end, word := i, ""
				for s := ""; end < len(run.parts) && (end == i || run.ending || oneLetter(run.parts[end-1].Text) && oneLetter(run.parts[end].Text)) && has(s+run.parts[end].Text); end++ {
					s += run.parts[end].Text
					word = s
				}
				word = strings.TrimFunc(word, func(r rune) bool { return !partOfWord(r) })
				switch {
				case word == "" || formOfAddress(word) || smallWord(word) && !strings.ContainsFunc(word, db.UnspacedScript):
					continue
				case run.ending && len(run.parts)-end > 3: // too long for a particle
					continue
				case strings.ContainsFunc(word, db.UnspacedScript):
					if !unspacedWord(word) || strings.Contains(commonHan, word) {
						continue
					}
				case !spacedWord(word):
					continue
				}
				box := rect(run.parts[i].PictureWord)
				oneLine := !run.ending
				for _, p := range run.parts[i:end] {
					oneLine = oneLine && p.W > 0 && abs(p.Y-run.parts[i].Y) < max(4, p.H/2)
					box = union(box, rect(p.PictureWord))
				}
				w := LeftWord{Text: word}
				if oneLine {
					w.X, w.Y, w.W, w.H = box.X, box.Y, box.W, box.H
				}
				if !known[w.Text] {
					known[w.Text] = true
					out = append(out, w)
				}
				i = end - 1
			}
		}
		return out
	}
}

// TextReview is what a person has to look at in one text of the finding or the copy.
type TextReview struct {
	Shown bool       // it has a hidden value, which a masked report replaces
	Left  bool       // a hidden value stays inside a longer word
	Parts []LeftWord // words under a box that stay
}

// Reviewer returns the test for the texts of a finding.
func (v HiddenValues) Reviewer() func(string) TextReview {
	replace, shown, left, parts := v.Replacer(), v.ShownIn(), v.leftIn(v.notable()), v.partsLeft()
	return func(s string) TextReview {
		masked := replace(s)
		return TextReview{Shown: shown(s), Left: left(masked), Parts: parts(masked)}
	}
}

// ManyWords is the number of hidden words from which on a report loses its sense.
const ManyWords = 8

// WordsIn counts the single hidden words that stand in one of the texts, and so go
// out of a masked report.
func (v HiddenValues) WordsIn(texts []string) (n int) {
	folded := make([]db.FoldedText, len(texts))
	for i, s := range texts {
		folded[i] = db.FoldText(s)
	}
	for _, w := range v.Words {
		if slices.ContainsFunc(folded, func(t db.FoldedText) bool { return slices.ContainsFunc(v.formsOf(w), t.HasForm) }) {
			n++
		}
	}
	return n
}

// CutFrom reports whether hiding a very short value of a script without spaces took
// something out of a text, perhaps out of another word.
func (v HiddenValues) CutFrom(recorded string) bool {
	text := db.FoldText(recorded)
	return slices.ContainsFunc(v.List(), func(value string) bool {
		return db.TextLength(value) <= 3 && strings.ContainsFunc(value, db.UnspacedScript) &&
			slices.ContainsFunc(v.formsOf(value), text.HasForm)
	})
}
