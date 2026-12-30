package evidence

import (
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// line lays the words of a text out on one line, ten pixels a letter.
func line(group, y int, label, text string) []db.PictureWord {
	var out []db.PictureWord
	x := 10
	for i, w := range strings.Fields(text) {
		n := len([]rune(w)) * 10
		out = append(out, db.PictureWord{Text: w, X: x, Y: y, W: n, H: 20, Group: group, Space: i > 0, Label: label})
		x += n + 10
	}
	return out
}

func TestSuggestions(t *testing.T) {
	for text, want := range map[string]string{
		"Signed in as tester-a@example.com": "email",
		"Call 02-555-0199 now":              "phone",
		"+66 81 555 0199":                   "phone",
		"1-2345-67890-12-3":                 "id_number",
		"4111 1111 1111 1111":               "card",
		"**** 4242":                         "card",
		"key sk-test0123456789abcdef":       "token",
		"eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0NTY3.c2lnbmF0dXJl": "token",
		"0123456789abcdef0123456789abcdef":                   "token",
		"Name: Jane Sample":                                  "personal",
		"Password: open sesame":                              "secret",
		"Order 1002":                                         "",
		"12 Dec 2026":                                        "",
		"2026-12-29 10:43:27":                                "",
		"1,900.00 THB":                                       "",
		"a-long-name-of-an-article-from-2026-12":             "",
		"Version 10.20.30.40":                                "",
		"4111 1111 1111 1112":                                "",
		"Products":                                           "",
		"https://shop.example.com/a/very/long/path/of/readable/words/1": "",
	} {
		got := SuggestPictureBoxes(line(1, 50, "", text), 900, 600)
		kind := ""
		if len(got) > 0 {
			kind = got[0].Kind
		}
		if kind != want || len(got) > 1 {
			t.Errorf("%q: got %+v, want %q", text, got, want)
		}
	}
	for label, want := range map[string]string{"Name": "personal", "Address": "personal", "Customer name:": "personal", "ที่อยู่": "personal", "API key": "secret", "Item": "", "Total": "", ":": ""} {
		got := SuggestPictureBoxes(line(1, 50, label, "Jane Sample"), 900, 600)
		if (len(got) == 1 && got[0].Kind == want) != (want != "") || len(got) > 1 {
			t.Errorf("label %q: %+v", label, got)
		}
	}
	fields := []db.PictureWord{{Field: "password", X: 10, Y: 10, W: 100, H: 20}, {Field: "field", X: 10, Y: 40, W: 100, H: 20}, {Field: "field", Text: "Jane", X: 10, Y: 70, W: 100, H: 20}}
	if got := SuggestPictureBoxes(fields, 900, 600); len(got) != 2 || got[0].Kind != "secret" || got[1].Kind != "field" {
		t.Fatalf("%+v", got)
	}
	// Never outside the picture, and bounded.
	var many []db.PictureWord
	for i := range 500 {
		many = append(many, line(i+1, i*3, "", "tester-a@example.com")...)
	}
	got := SuggestPictureBoxes(many, 100, 600)
	if len(got) == 0 || len(got) > maxPictureSuggestions {
		t.Fatal(len(got))
	}
	for _, s := range got {
		if s.X < 0 || s.Y < 0 || s.X+s.W > 100 || s.Y+s.H > 600 || s.W < 1 || s.H < 1 {
			t.Fatalf("%+v", s)
		}
	}
}

func TestHiddenValuesInTexts(t *testing.T) {
	words := slices.Concat(line(1, 50, "", "Order of Jane Sample"), line(2, 100, "", "Total 10"), []db.PictureWord{{Field: "field", Text: "blue whale", X: 10, Y: 200, W: 100, H: 20}})
	edits := []db.PictureEdit{{Kind: db.EditHide, X: 100, Y: 45, W: 200, H: 30}, {Kind: db.EditHide, X: 0, Y: 195, W: 200, H: 30}, {Kind: db.EditFrame, X: 0, Y: 95, W: 300, H: 30}}
	v := ValuesUnder(words, edits)
	if !slices.Equal(v.Phrases, []string{"Jane Sample", "blue whale"}) || !slices.Equal(v.Words, []string{"Sample", "Jane"}) {
		t.Fatalf("%+v", v)
	}
	for in, want := range map[string]string{
		"Order of JANE SAMPLE":                                    "Order of ***",
		"https://shop.example.com/u/Jane%20Sample/edit":           "https://shop.example.com/u/***/edit",
		"https://shop.example.com/u/jane-sample":                  "https://shop.example.com/u/***",
		"Jane's order, Janet, total 10":                           "***'s order, Janet, total 10",
		"mail tester-a@example.com":                               "mail ***",
		"search blue+whale":                                       "search ***",
		"https://shop.example.com/r/" + strings.Repeat("a1b2", 8): "https://shop.example.com/r/***",
	} {
		if got := v.Hide(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]bool{
		"200, the order of Jane Sample": true, "https://shop.example.com/users/jane-sample": true, "https://shop.example.com/users/Jane%20Sample/edit": true, "/search?q=blue+whale": true,
		"https://shop.example.com/users/jane-samples": true, "Jane": true, "200, the order of another customer": false, "Janet": false,
	} {
		if got := v.ShownIn()(in); got != want {
			t.Errorf("%q: shown is %v", in, got)
		}
	}
	for in, want := range map[string]string{
		"https://jane:pw@shop.example.com/orders/1002?token=abc&page=2&flag#jane": "https://shop.example.com/orders/1002?token=***&page=***&***",
		"https://shop.example.com/orders/1002":                                    "https://shop.example.com/orders/1002",
		"https://shop.example.com/reset/tester-a%40example.com":                   "https://shop.example.com/reset/***",
		"": "",
	} {
		if got := SafeAddress(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
