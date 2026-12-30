package evidence

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// hideAll is a hide box over everything that line puts on the page.
var hideAll = []db.PictureEdit{{Kind: db.EditHide, X: 0, Y: 0, W: 900, H: 100}}

// A short name in a script that writes without spaces has letters beside it in nearly
// every text. All names are invented.
func TestShortHiddenNamesInEveryScript(t *testing.T) {
	for name, tc := range map[string]struct{ word, before, after string }{
		"Thai":                      {"สมชาย", "คำสั่งซื้อของ", "วันนี้"},
		"Thai, two letters":         {"นก", "คำสั่งซื้อของ", "วันนี้"},
		"Thai, marks at the end":    {"ณัฐ์", "คุณ", "วันนี้"},
		"Thai, tone before the am":  {"น้ำ", "คุณ", "วันนี้"},
		"Lao":                       {"ສົມ", "ຄຳສັ່ງຊື້ຂອງ", "ມື້ນີ້"},
		"Khmer":                     {"សុខា", "របស់", "ថ្ងៃនេះ"},
		"Burmese":                   {"အောင်", "ဦး", "၏"},
		"Chinese":                   {"王芳", "订单属于", "的"},
		"Chinese, one character":    {"李", "订单属于", "的"},
		"Japanese, kanji":           {"田中", "注文は", "さん"},
		"Japanese, katakana":        {"タロー", "注文は", "さん"},
		"Korean":                    {"김철수", "주문자", "는"},
		"Latin between Thai":        {"Bo", "ของ", "วันนี้"},
		"numbers between Thai":      {"42", "เลขที่", "วันนี้"},
		"Latin, two letters, alone": {"Bo", "order of ", " today"},
	} {
		v := ValuesUnder(line(1, 50, "", tc.word), hideAll)
		shown := v.ShownIn()
		full := tc.before + tc.word + tc.after
		for in, want := range map[string]string{
			full: tc.before + hiddenText + tc.after,
			"https://shop.example.com/q/" + url.PathEscape(full): "https://shop.example.com/q/" + url.PathEscape(tc.before) + hiddenText + url.PathEscape(tc.after),
			strings.ToLower(url.QueryEscape(full)):               strings.ToLower(url.QueryEscape(tc.before)) + hiddenText + strings.ToLower(url.QueryEscape(tc.after)),
		} {
			if got := v.Hide(in); got != want {
				t.Errorf("%s: %q: got %q, want %q", name, in, got, want)
			}
			if !shown(in) {
				t.Errorf("%s: no warning for %q", name, in)
			}
		}
	}
}

// The same word can be written in more than one way.
func TestHiddenNamesInOtherSpellings(t *testing.T) {
	for word, texts := range map[string][]string{
		"น้ำใส":  {"คุณนํ้าใสมา", "คุณน้\u200bำ\u200bใสมา", "คุณน\u0e4d\u0e49าใสมา"},
		"สมชาย":  {"ของสม\u200bชายวันนี้", `{"q":"\u0e2a\u0e21\u0e0a\u0e32\u0e22"}`, "&#3626;&#3617;&#3594;&#3634;&#3618;", "%25E0%25B8%25AA%25E0%25B8%25A1%25E0%25B8%258A%25E0%25B8%25B2%25E0%25B8%25A2"},
		"José":   {"order of Jose\u0301", "order of JOSÉ"},
		"タロー":    {"注文はﾀﾛｰさん"},
		"คุณนภา": {"ส่งให้นภาแล้ว"}, // a form of address before the name
		"田中さん":   {"注文は田中です"},
	} {
		v := ValuesUnder(line(1, 50, "", word), hideAll)
		shown := v.ShownIn()
		for _, in := range texts {
			if got := v.Hide(in); !strings.Contains(got, hiddenText) || shown(got) {
				t.Errorf("%q in %q: got %q", word, in, got)
			}
			if !shown(in) {
				t.Errorf("%q in %q: no warning", word, in)
			}
		}
	}
	// A mark that belongs to the last letter goes too.
	if got := ValuesUnder(line(1, 50, "", "สมชา"), hideAll).Hide("ของสมชา่วันนี้"); got != "ของ***วันนี้" {
		t.Errorf("%q", got)
	}
}

// Where words have spaces a short one counts only as a word.
func TestShortHiddenWordsWithSpaces(t *testing.T) {
	v := ValuesUnder(line(1, 50, "", "Ann"), hideAll)
	for in, want := range map[string]string{"Annual order": "Annual order", "Ann's order": "***'s order", "Joanna": "Joanna", "/u/ann/1": "/u/***/1", "ÉAnn": "ÉAnn"} {
		if got := v.Hide(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	v = ValuesUnder(line(1, 50, "", "the order of Bo Sample"), hideAll)
	if got := v.Hide("a list of Bo, offer"); got != "a list of ***, offer" {
		t.Errorf("%q %+v", got, v)
	}
}

// The way of the picture window: saved, in the view, and after the original.
func TestShortThaiNameInAMaskedReport(t *testing.T) {
	s, finding := reviewFixture(t)
	ctx := t.Context()
	data, _ := noisyPicture(t, 60, 40, 31)
	p, err := s.SavePictureWithPage(ctx, db.FindingPicture{FindingID: &finding, Source: db.PictureByServer}, data, []db.PictureWord{{Text: "สมชาย", X: 2, Y: 2, W: 20, H: 8, Group: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE findings SET summary='เห็นคำสั่งซื้อของสมชายได้' WHERE id=$1`, finding); err != nil {
		t.Fatal(err)
	}
	edits := []db.PictureEdit{{Kind: db.EditHide, X: 0, Y: 0, W: 30, H: 12}}
	const title = "คำสั่งซื้อของสมชาย"
	if err := s.ReviewPicture(ctx, finding, p.ID, reviewerA, db.PictureReview{State: db.PictureChecked, Edits: edits, Title: title, URL: "https://shop.example.com/" + url.PathEscape(title), Role: "บัญชีสมชาย"}); err != nil {
		t.Fatal(err)
	}
	look := func(when string) {
		t.Helper()
		var texts, hidden string
		if err := s.DB.QueryRow(`SELECT concat_ws(' ',title,url,role),hidden::text FROM xfinit_report_pictures_masked WHERE id=$1`, p.ID).Scan(&texts, &hidden); err != nil {
			t.Fatal(err)
		}
		if u, err := url.PathUnescape(texts); err != nil || strings.Contains(u, "สมชาย") || strings.Count(texts, hiddenText) != 3 {
			t.Errorf("%s: %q %v", when, texts, err)
		}
		if hidden != "{สมชาย}" {
			t.Errorf("%s: hidden is %s, but the summary has the name", when, hidden)
		}
	}
	look("checked")
	for range 2 {
		if err := s.Collect(ctx, time.Now().Add(91*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	look("original gone")
	if _, err := s.DB.Exec(`UPDATE findings SET summary='x' WHERE id=$1`, finding); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.PruneHidden(ctx); err != nil {
		t.Fatal(err)
	}
	var left []byte
	if err := s.DB.QueryRow(`SELECT to_jsonb(hidden) FROM xfinit_finding_picture_checks WHERE picture_id=$1`, p.ID).Scan(&left); err != nil || string(left) != "[]" {
		t.Fatal(string(left), err)
	}
}

// With the original everything goes that was recorded with it.
func TestTextsGoWithTheOriginal(t *testing.T) {
	s, finding := reviewFixture(t)
	ctx := t.Context()
	secrets := []string{"Jane", "Sample", "abc123", "tester-a", "Rotterdam"}
	add := func(seed uint32, words []db.PictureWord) int64 {
		t.Helper()
		data, _ := noisyPicture(t, 60, 40, seed)
		in := db.FindingPicture{FindingID: &finding, Source: db.PictureByServer, URL: "https://jane:pw@shop.example.com/orders/2?token=abc123&page=2#Jane", Title: "Order of Jane Sample", Role: "tester-a@example.com"}
		p, err := s.SavePictureWithPage(ctx, in, data, words)
		if err != nil {
			t.Fatal(err)
		}
		return p.ID
	}
	words := []db.PictureWord{{Text: "Jane", X: 2, Y: 2, W: 10, H: 8, Group: 1}, {Text: "Sample", Space: true, X: 14, Y: 2, W: 16, H: 8, Group: 1}, {Text: "Rotterdam", X: 2, Y: 15, W: 20, H: 8, Group: 2}}
	id, unchecked := add(41, words), add(42, words)
	// A person left the page number in the address of the copy.
	if err := s.ReviewPicture(ctx, finding, id, reviewerA, db.PictureReview{State: db.PictureChecked, Edits: []db.PictureEdit{{Kind: db.EditHide, X: 0, Y: 0, W: 60, H: 30}},
		URL: "https://shop.example.com/orders/2?token=***&page=2", Title: "Order of Jane Sample", Role: "tester-a@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Collect(ctx, time.Now().Add(91*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	row := func(id int64) (out string) {
		t.Helper()
		if err := s.DB.QueryRow(`SELECT to_jsonb(p)::text||(to_jsonb(c)-'hidden')::text FROM xfinit_finding_pictures p JOIN xfinit_finding_picture_checks c ON c.picture_id=p.id WHERE p.id=$1`, id).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	got := row(id)
	for _, secret := range secrets {
		if strings.Contains(strings.ToLower(got), strings.ToLower(secret)) {
			t.Errorf("the picture still has %q: %.900s", secret, got)
		}
	}
	p, err := s.DB.GetFindingPicture(ctx, finding, id)
	if err != nil || p.OriginalDeletedAt == nil || p.URL != "https://shop.example.com/orders/2?token=***&page=***" || p.Title != "Order of ***" || p.Role != "***" {
		t.Errorf("%+v %v", p, err)
	}
	if c, _, err := s.DB.GetPictureCheck(ctx, id); err != nil || c.URL != "https://shop.example.com/orders/2?token=***&page=2" {
		t.Errorf("the checked address changed: %+v %v", c, err)
	}
	if got := row(unchecked); !slices.ContainsFunc(secrets, func(x string) bool { return strings.Contains(got, x) }) {
		t.Error("an unchecked picture lost its texts")
	}
}

// Where the person has to look, because the texts cannot be known or read well.
func TestUnsureBoxesAndTexts(t *testing.T) {
	at := func(x, w int) []db.PictureEdit {
		return []db.PictureEdit{{Kind: db.EditHide, X: x, Y: 45, W: w, H: 30}}
	}
	thai := line(1, 50, "", "คำสั่งซื้อของสมชาย")
	for name, tc := range map[string]struct {
		words []db.PictureWord
		edits []db.PictureEdit
		want  bool
	}{
		"all of a word":               {line(1, 50, "", "Jane Sample"), at(5, 200), false},
		"nothing below":               {line(1, 50, "", "Jane Sample"), at(500, 50), true},
		"nothing known":               {nil, at(5, 200), true},
		"a part of a Thai sentence":   {thai, at(140, 50), true},
		"most of a Thai sentence":     {thai, at(80, 200), true},
		"a third of a word":           {line(1, 50, "", "Sample"), at(5, 25), true},
		"the edge of the word beside": {line(1, 50, "", "Jane Sample"), at(5, 54), false},
		"a short Thai name":           {line(1, 50, "", "สมชาย"), at(5, 200), false},
		"a whole Thai sentence":       {line(1, 50, "", "รายการคำสั่งซื้อทั้งหมดของสมชายใจดีในเดือนนี้"), at(5, 900), true},
		"a password":                  {[]db.PictureWord{{Field: "password", X: 10, Y: 50, W: 200, H: 20}}, at(5, 250), true},
		"a wide field":                {[]db.PictureWord{{Field: "field", Text: "Jane", X: 10, Y: 50, W: 400, H: 20}}, at(5, 60), false},
		"a word that was cut":         {line(1, 50, "", strings.Repeat("a1", db.MaxPictureWordLength/2)), at(0, 90000), true},
	} {
		if got := ValuesUnder(tc.words, tc.edits); got.Unsure != tc.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
	v := ValuesUnder([]db.PictureWord{{Field: "field", Text: "Jane", X: 10, Y: 50, W: 400, H: 20}}, at(5, 60))
	if got := v.Hide("of Jane"); got != "of ***" {
		t.Error(got)
	}
	if v = ValuesUnder(line(1, 50, "", "Ann"), at(5, 60)); !v.LeftIn(v.Hide("Annual order of Ann")) || v.LeftIn(v.Hide("order of Ann")) {
		t.Error("a value inside a longer word")
	}
	if v = ValuesUnder(line(1, 50, "", "นก"), at(5, 60)); !v.CutFrom("นกหวีด") || v.CutFrom("order") {
		t.Error("a value cut out of a longer word")
	}
}

// Each of these had no warning.
func TestWarningsForHiddenValuesInOtherTexts(t *testing.T) {
	for page, texts := range map[string][]string{
		"Name: Jane Sample":        {"the order of Jane Sample", "asked for Jane", "Jane\u00a0Sample", "Jane\n  Sample"},
		"jane.sample@example.com,": {"sent to jane.sample@example.com"},
		"(Rotterdam)":              {"lives in Rotterdam"},
		"สมชาย ใจดี":               {"คำสั่งซื้อของสมชายวันนี้", "คุณใจดี", "สมชายใจดี"},
		"sample of jane":           {"asked for jane"},
	} {
		shown := ValuesUnder(line(1, 50, "", page), hideAll).ShownIn()
		for _, in := range texts {
			if !shown(in) {
				t.Errorf("%q in %q: no warning", page, in)
			}
		}
		if shown("200, the list of another customer") {
			t.Errorf("%q: a warning for a small word", page)
		}
	}
}

func TestNoCheckWhileTheTaskGoesIntoAnArchive(t *testing.T) {
	s, finding := reviewFixture(t)
	ctx := t.Context()
	data, _ := noisyPicture(t, 60, 40, 51)
	p, err := s.SavePicture(ctx, db.FindingPicture{FindingID: &finding, Source: db.PictureByServer}, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DB.SetPaused(*p.TaskID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.QueueTaskArchive(*p.TaskID); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{db.PictureChecked, db.PictureOpen, db.PictureUnusable} {
		if err := s.ReviewPicture(ctx, finding, p.ID, reviewerA, db.PictureReview{State: state, Edits: []db.PictureEdit{}}); !errors.Is(err, db.ErrTaskArchiveState) {
			t.Errorf("%s: %v", state, err)
		}
	}
}
