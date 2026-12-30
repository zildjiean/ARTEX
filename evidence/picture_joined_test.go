package evidence

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// together lays the words out without a space between them, as a browser gives a
// sentence of a script that has none. A "|" stands between two words.
func together(text string) []db.PictureWord {
	var out []db.PictureWord
	x := 10
	for _, w := range strings.Split(text, "|") {
		n := len([]rune(w)) * 10
		out = append(out, db.PictureWord{Text: w, X: x, Y: 50, W: n, H: 20, Group: 1})
		x += n
	}
	return out
}

func boxOver(words ...db.PictureWord) db.PictureEdit {
	box := rect(words[0])
	for _, w := range words[1:] {
		box = union(box, rect(w))
	}
	return db.PictureEdit{Kind: db.EditHide, X: box.X, Y: box.Y, W: box.W, H: box.H}
}

func leftTexts(words []LeftWord) string {
	var out []string
	for _, w := range words {
		out = append(out, w.Text)
	}
	return strings.Join(out, ",")
}

// A box over a name and the words beside it: ARTEX cannot say which of them is the
// name, so it hides them together, and has to say where the name still stands. All
// names are invented.
func TestABoxOverANameAndOtherWords(t *testing.T) {
	for page, tc := range map[string]struct{ title, left string }{
		"ลูกค้า|สมชาย":                   {"บัญชีสมชาย", "สมชาย"},
		"สวัสดี|สมชาย":                   {"บัญชีสมชาย", "สมชาย"},
		"ยินดี|ต้อนรับ|สมชาย":            {"บัญชีสมชาย", "สมชาย"},
		"คำสั่งซื้อ|ของ|สมชาย|ใน|วันนี้": {"บัญชีสมชาย", "สมชาย"},
		"ลูกค้า|สม|ชาย":                  {"บัญชีสมชาย", "สม,ชาย"}, // cut by the browser
		"客户|王|芳|的|订单":                    {"王芳的账户", "王芳"},
		"สั่ง|ของ|สมชาย":                 {"คำสั่งซื้อของสมชาย", "สั่ง,ของ,สมชาย"},
		"ลูกค้า|สม|ชาย|วันนี้":           {"ชายคนหนึ่ง", "ชาย"},
		"客户|王芳|的|订单":                     {"王芳的账户", "王芳"},
		"注文者|は|田中":                       {"田中様のアカウント", "田中"},
		"注文者|は|タロー|です":                   {"ﾀﾛｰのアカウント", "タロー"},
		"ລູກຄ້າ|ສົມ":                     {"ບັນຊີສົມ", "ສົມ"},
		"អតិថិជន|សុខា":                   {"គណនីសុខា", "សុខា"},
		"ဖောက်သည်|အောင်":                 {"အကောင့်အောင်", "အောင်"},
		"Customer|Jane": {"Account of Jane", "Jane"}, // two elements side by side
		"รายการ|คำสั่งซื้อ|ทั้งหมด|สมชาย": {"บัญชีสมชาย", "สมชาย"},
	} {
		words := together(page)
		v := ValuesUnder(words, hideAll)
		if !v.Joined {
			t.Errorf("%s: nothing says that the words are hidden only together", page)
		}
		found := v.Reviewer()(tc.title)
		if got := leftTexts(found.Parts); got != tc.left {
			t.Errorf("%s in %q: %q is left, want %q", page, tc.title, got, tc.left)
		}
		// Words that stand together are hidden, so none of them is left.
		if got := v.Reviewer()("(" + strings.ReplaceAll(page, "|", "") + ")"); len(got.Parts) > 0 || !got.Shown {
			t.Errorf("%s: %+v", page, got)
		}
		if tc.left == "" {
			continue
		}
		// The box that the window draws over a word hides it by itself, and the words
		// that got none stay.
		edits := slices.Clone(hideAll)
		for _, w := range found.Parts {
			edits = append(edits, db.PictureEdit{Kind: db.EditHide, X: w.X, Y: w.Y, W: w.W, H: w.H})
		}
		v = ValuesUnder(words, edits)
		if got := v.Hide(tc.title); !strings.Contains(got, hiddenText) || len(v.Reviewer()(tc.title).Parts) > 0 {
			t.Errorf("%s: with a second box %q", page, got)
		}
		first := words[0].Text + "."
		if strings.HasPrefix(tc.left, words[0].Text) {
			continue
		}
		if got := v.Hide(first); got != first {
			t.Errorf("%s: with a second box the word beside is %q", page, got)
		}
	}
}

func TestWhenAllWordsAreHiddenOneByOne(t *testing.T) {
	for _, page := range []string{"สมชาย", "คุณ|สมชาย", "田中|さん", "สมชาย|,|สมหญิง", "Jane|:"} {
		words := together(page)
		if v := ValuesUnder(words, []db.PictureEdit{boxOver(words...)}); v.Joined || v.GapKnown() {
			t.Errorf("%s: %+v", page, v)
		}
	}
	// Two boxes, each over one word.
	words := together("ลูกค้า|สมชาย")
	v := ValuesUnder(words, []db.PictureEdit{boxOver(words[0]), boxOver(words[1])})
	if v.Joined || v.Hide("บัญชีสมชาย") != "บัญชี***" {
		t.Errorf("%+v", v)
	}
	// A box over the number says nothing about the name beside it.
	words = together("โทร|สมชาย|0812345678")
	if v = ValuesUnder(words, append(slices.Clone(hideAll), boxOver(words[2]))); !v.Joined || leftTexts(v.Reviewer()("บัญชีสมชาย").Parts) != "สมชาย" {
		t.Errorf("%+v", v)
	}
}

// What the browser cannot part has no box, but it has a warning.
func TestNamesThatThePageDoesNotPart(t *testing.T) {
	v := ValuesUnder([]db.PictureWord{{Field: "field", Text: "Jane Sample", X: 10, Y: 50, W: 400, H: 20}}, hideAll)
	if got := v.Reviewer()("Order of Jane").Parts; len(got) != 1 || got[0] != (LeftWord{Text: "Jane"}) || !v.GapKnown() {
		t.Errorf("%+v", got)
	}
	if v = ValuesUnder([]db.PictureWord{{Field: "field", Text: "Jane", X: 10, Y: 50, W: 400, H: 20}}, []db.PictureEdit{{Kind: db.EditHide, X: 5, Y: 45, W: 410, H: 30}}); v.GapKnown() {
		t.Errorf("%+v", v)
	}
	v = ValuesUnder(line(1, 50, "", "김철수는"), hideAll)
	if got := v.Reviewer()("김철수의 주문").Parts; len(got) != 1 || got[0] != (LeftWord{Text: "김철수"}) {
		t.Errorf("%+v", got)
	}
	if got := v.Reviewer()("주문 김철수는").Parts; len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

// The same text, written another way.
func TestHiddenNamesInMoreSpellings(t *testing.T) {
	const js, thai = `\u0e2a\u0e21\u0e0a\u0e32\u0e22`, "สมชาย"
	for word, texts := range map[string][]string{
		thai: {
			js,
			strings.ReplaceAll(js, `\`, `\\`), strings.ReplaceAll(js, `\`, `\\\\`), // JSON in JSON, and in JSON again
			`{"a":"{\"b\":\"` + strings.ReplaceAll(js, `\`, `\\`) + `\"}"}`,
			"%u0E2A%u0E21%u0E0A%u0E32%u0E22", "%u0e2a%u0e21%u0e0a%u0e32%u0e22", "%25u0E2A%25u0E21%25u0E0A%25u0E32%25u0E22",
			`\u{e2a}\u{e21}\u{0e0a}\u{000e32}\u{E22}`,
			`\xe0\xb8\xaa\xe0\xb8\xa1\xe0\xb8\x8a\xe0\xb8\xb2\xe0\xb8\xa2`,
			"%CA%C1%AA%D2%C2", "%ca%c1%aa%d2%c2", "%25CA%25C1%25AA%25D2%25C2", "q=%A2%CD%A7%CA%C1%AA%D2%C2&x=1",
			"&#3626&#3617&#3594&#3634&#3618", "&#xe2a&#xe21&#xe0a&#xe32&#xe22", "&#3626;&#3617&#3594;&#3634&#3618;",
		},
		"แดง":  {"คุณเเดงมา", "%E0%B9%80%E0%B9%80%E0%B8%94%E0%B8%87"},
		"เเดง": {"คุณแดงมา"},
		"ແກ້ວ": {"ເເກ້ວ"},
		"José": {`Jos\xe9`, "Jos%C3%A9", "Jos&#233"},
		"Jane": {`\x4aane`, "%u004Aane"},
	} {
		v := ValuesUnder(line(1, 50, "", word), hideAll)
		shown := v.ShownIn()
		for _, in := range texts {
			if got := v.Hide(in); !strings.Contains(got, hiddenText) || shown(got) || !shown(in) {
				t.Errorf("%q in %q: got %q, warned %v", word, in, got, shown(in))
			}
		}
	}
	// What is no escape stays, and so does the text around a name.
	v := ValuesUnder(line(1, 50, "", thai), hideAll)
	for in, want := range map[string]string{
		`C:\users\xavier\\new 100% &# &#; &#x \u{} \u{110000} %u12 %zz &copy=1`: `C:\users\xavier\\new 100% &# &#; &#x \u{} \u{110000} %u12 %zz &copy=1`,
		`"\\n` + strings.ReplaceAll(js, `\`, `\\`) + `\\n"`:                     `"\\n***\\n"`,
		"%B8%AA%E0%B8%AA%E0%B8%A1%E0%B8%8A%E0%B8%B2%E0%B8%A2%E0%B8":             "%B8%AA***%E0%B8", // cut on both sides
		"%FF%FE%CA":                     "%FF%FE%CA",
		"a%E9b":                         "a%E9b",
		"%E0%B8%AA%E0":                  "%E0%B8%AA%E0",
		strings.Repeat("%FF", 3) + thai: strings.Repeat("%FF", 3) + "***",
	} {
		if got := v.Hide(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// A masked report leaves a name with a prefix or an ending where it is.
func TestNamesInsideLongerWords(t *testing.T) {
	for word, in := range map[string]string{
		"علي": "الطلب لعلي", "דנה": "הזמנה לדנה", "सीता": "सीताजी का आदेश", "Анна": "заказ Анны и Аннабель", "ann": "sent to ann1990", "Jane": "the Janes",
	} {
		v := ValuesUnder(line(1, 50, "", word), hideAll)
		if got := v.Reviewer()(in); !got.Left || got.Shown {
			t.Errorf("%q in %q: %+v", word, in, got)
		}
		if got := v.Reviewer()("200"); got.Left || got.Shown {
			t.Errorf("%q: %+v", word, got)
		}
	}
	if got := ValuesUnder(line(1, 50, "", "the order of Jane"), hideAll).Reviewer()("other customers"); got.Left {
		t.Error("a small word counts")
	}
}

func TestBoxOverManyOrdinaryWords(t *testing.T) {
	report := []string{"The customer opens the order page and reads the total of another customer.", "User 200 sees Jane"}
	for page, want := range map[string]bool{"Jane": false, "Jane Sample": false, "The customer reads the total of another order page as user Jane": true} {
		if n := ValuesUnder(line(1, 50, "", page), hideAll).WordsIn(report); (n >= ManyWords) != want {
			t.Errorf("%q: %d", page, n)
		}
	}
}

// What ARTEX can know that a masked report will miss. Each of these said that nothing is
// missing. parts are the words that the window names.
func TestKnownGaps(t *testing.T) {
	field := func(kind, text string) []db.PictureWord {
		return []db.PictureWord{{Field: kind, Text: text, X: 10, Y: 50, W: 200, H: 20}}
	}
	for name, tc := range map[string]struct {
		words       []db.PictureWord
		text, parts string
	}{
		"Korean, a particle":    {line(1, 50, "", "김철수는"), "김철수 주문", "김철수"},
		"Korean, a title":       {line(1, 50, "", "김철수님의"), "김철수 주문", "김철수"},
		"Korean, a word before": {line(1, 50, "", "고객김철수"), "김철수 주문", ""},
		"an ending":             {line(1, 50, "", "Jane's"), "Account of Jane", "Jane"},
		"an address":            {line(1, 50, "", "jane.sample@example.com"), "Account of Jane", "jane"},
		"a link":                {line(1, 50, "", "/reset?user=quixmark"), "for quixmark", "quixmark"},
		"a number with signs":   {line(1, 50, "", "081-234-5678"), "tel=0812345678", ""},
		"a label and a name":    {line(1, 50, "", "Customer:Jane"), "Account of Jane", "Jane"},
		"two names, comma":      {line(1, 50, "", "Sample,Jane"), "Account of Jane", "Jane"},
		"two names, slash":      {line(1, 50, "", "Sample/Jane"), "Account of Jane", "Jane"},
		"a label and a number":  {line(1, 50, "", "Order#4711"), "order 4711", "Order,4711"},
		"a short word":          {line(1, 50, "", "li wei"), "order of li", ""},
		"Thai in a field":       {field("field", "ลูกค้าสมชาย"), "บัญชีสมชาย", ""},
		"Chinese in a field":    {field("field", "客户王芳"), "王芳的账户", ""},
		"a list":                {field("select", "17"), "Jane", ""},
		"an empty field":        {field("field", ""), "Jane", ""},
		"a password":            {field("password", ""), "Jane", ""},
		"beside an image":       {line(1, 50, "", "Customer:"), "Jane", ""},
		"only a sign":           {line(1, 50, "", "***"), "Jane", ""},
	} {
		box := boxOver(tc.words...)
		if name == "beside an image" {
			box.W *= 3
		}
		v := ValuesUnder(tc.words, []db.PictureEdit{box})
		if !v.GapKnown() {
			t.Errorf("%s: no known gap", name)
		}
		if got := leftTexts(v.Reviewer()(tc.text).Parts); got != tc.parts {
			t.Errorf("%s: the window names %q, want %q", name, got, tc.parts)
		}
	}
	// No rule sees these, so the window always asks a person to read the texts.
	for page, text := range map[string]string{"Ивана": "Иван", "لعلي": "علي", "Müller": "Mueller"} {
		words := line(1, 50, "", page)
		if v := ValuesUnder(words, []db.PictureEdit{boxOver(words...)}); v.GapKnown() || v.Hide(text) != text {
			t.Errorf("%s is known now: say so in docs/FINDING-PICTURES.md", page)
		}
	}
}

// The largest page and a long report must not hold up a check: the page comes from the
// tested site. All that one answer of the server does.
func BenchmarkReviewOfALargePage(b *testing.B) {
	for name, word := range map[string]string{"Thai": "คำ%dที่ยาว", "Latin": "word%dlong", "signs": "user%d@example.com"} {
		var words []db.PictureWord
		for i := range db.MaxPictureWords {
			words = append(words, db.PictureWord{Text: fmt.Sprintf(word, i), X: 10 + i%80*10, Y: 10, W: 10, H: 10, Group: 1 + i/100, Space: name != "Thai"})
		}
		var texts []string
		for i := range 30 {
			var s strings.Builder
			for n := 0; s.Len() < 7000; n++ {
				fmt.Fprintf(&s, "The customer opens คำสั่งซื้อของลูกค้า "+word+" ", (i*200+n)%db.MaxPictureWords)
			}
			texts = append(texts, s.String())
		}
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				v := ValuesUnder(words, hideAll)
				review := v.Reviewer()
				for _, s := range texts {
					review(s)
				}
				v.WordsIn(texts)
			}
		})
	}
}
