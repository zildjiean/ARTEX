package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type gapPicture struct {
	t    *testing.T
	s    *Server
	f    *db.RecordedFinding
	id   int64
	path string
	req  func(method, path, body string) (int, []byte)
}

// pictureOf saves a picture with the words under one box, and a finding with the summary.
func pictureOf(t *testing.T, summary string, words []db.PictureWord) gapPicture {
	t.Helper()
	s, f, req := trafficEvidenceServer(t)
	p, err := s.evidenceStore().SavePictureWithPage(t.Context(), db.FindingPicture{FindingID: &f.FindingID, Source: db.PictureByServer}, smallPNG(t, 60), words)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET summary=$2 WHERE id=$1`, f.FindingID, summary); err != nil {
		t.Fatal(err)
	}
	return gapPicture{t, s, f, p.ID, fmt.Sprintf("/api/exploration/findings/%d/pictures/%d", f.FindingID, p.ID), func(method, path, body string) (int, []byte) {
		w := req(method, path, body)
		return w.Code, w.Body.Bytes()
	}}
}

const boxOverAll = `{"kind":"hide","x":2,"y":2,"w":26,"h":6}`

func (g gapPicture) check() (out checkAnswer) {
	g.t.Helper()
	code, raw := g.req("PUT", g.path+"/check", `{"version":0,"state":"checked","edits":[`+boxOverAll+`],"title":"Orders"}`)
	if err := json.Unmarshal(raw, &out); err != nil || code != 200 {
		g.t.Fatal(code, string(raw), err)
	}
	return out
}

func (g gapPicture) view() (out string) {
	g.t.Helper()
	if err := g.s.m.pg.QueryRow(`SELECT concat_ws('|',hidden,COALESCE(hidden_gap_known::text,'none')) FROM xfinit_report_pictures_masked WHERE id=$1`, g.id).Scan(&out); err != nil {
		g.t.Fatal(err)
	}
	return out
}

func (g gapPicture) texts(edits string) (out []maskedText) {
	g.t.Helper()
	code, raw := g.req("POST", g.path+"/texts", `{"edits":[`+edits+`],"title":"Order of Jane","url":"","role":""}`)
	var body struct{ Texts []maskedText }
	if err := json.Unmarshal(raw, &body); err != nil || code != 200 {
		g.t.Fatal(code, string(raw), err)
	}
	return body.Texts
}

func textOfKind(texts []maskedText, kind string) string {
	for _, t := range texts {
		if t.Kind == kind {
			return t.Text
		}
	}
	return ""
}

// QA M1 and M2: the portal is told of a gap that ARTEX can know of.
func TestThePortalHearsOfAKnownGap(t *testing.T) {
	for page, summary := range map[string]string{"김철수는": "김철수 주문", "Jane's": "Account of Jane", "jane.sample@example.com": "Account of Jane", "Customer:Jane": "Account of Jane"} {
		t.Run(page, func(t *testing.T) {
			g := pictureOf(t, summary, []db.PictureWord{{Text: page, X: 2, Y: 2, W: 26, H: 6, Group: 1}})
			if c := g.check().Check; len(c.WordsLeft) != 1 || c.WordsLeft[0].W != 0 {
				t.Errorf("the window names %+v", c.WordsLeft)
			}
			if got := g.view(); !strings.HasSuffix(got, "|true") {
				t.Error(got)
			}
		})
	}
}

// The texts to read before the check are masked with the boxes on the screen, and
// nothing is saved.
func TestTheTextsToReadBeforeTheCheck(t *testing.T) {
	g := pictureOf(t, "Account of Jane, and Janes", []db.PictureWord{{Text: "Jane", X: 2, Y: 2, W: 26, H: 6, Group: 1}})
	if err := g.s.m.pg.SaveOperatorFindingSteps(t.Context(), g.f.FindingID, 0, []db.FindingStep{{Action: "Open"}, {Action: "Read", Seen: "the order of Jane"}}); err != nil {
		t.Fatal(err)
	}
	texts := g.texts(boxOverAll)
	if textOfKind(texts, "title") != "Order of ***" || textOfKind(texts, "summary") != "Account of ***, and Janes" {
		t.Errorf("%+v", texts)
	}
	last := texts[len(texts)-1]
	if last != (maskedText{"steps", 2, "the order of ***"}) {
		t.Errorf("%+v", last)
	}
	if got := textOfKind(g.texts(""), "summary"); got != "Account of Jane, and Janes" {
		t.Error(got)
	}
	if code, _ := g.req("POST", g.path+"/texts", `{"edits":[{"kind":"hide","x":2,"y":2,"w":2600,"h":6}]}`); code != 400 {
		t.Error("a box outside the picture:", code)
	}
	var n int
	if err := g.s.m.pg.QueryRow(`SELECT version FROM xfinit_finding_picture_checks WHERE picture_id=$1`, g.id).Scan(&n); err != nil || n != 0 {
		t.Error("something was saved", n, err)
	}
	// Without the original the stored values count, whatever the request says.
	g.check()
	if got := g.view(); got != "{Jane}|false" {
		t.Error(got)
	}
	if err := g.s.evidenceStore().Collect(t.Context(), time.Now().Add(91*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if texts = g.texts(""); textOfKind(texts, "title") != "Orders" || textOfKind(texts, "summary") != "Account of ***, and Janes" {
		t.Errorf("%+v", texts)
	}
	if got := g.view(); got != "{Jane}|false" {
		t.Error(got)
	}
}

// A hidden word that stood in no text goes with the original. A person can write it
// there later, so the portal must not think that nothing is missing.
func TestAForgottenWordIsAKnownGap(t *testing.T) {
	g := pictureOf(t, "One order", []db.PictureWord{{Text: "Quixmark", X: 2, Y: 2, W: 26, H: 6, Group: 1}})
	g.check()
	if got := g.view(); got != "{Quixmark}|false" {
		t.Fatal(got)
	}
	if err := g.s.evidenceStore().Collect(t.Context(), time.Now().Add(91*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := g.view(); got != "{}|true" {
		t.Error(got)
	}
}

// Of very many readable words the window lists some, and says how many more there are.
func TestManyReadableWordsAreCounted(t *testing.T) {
	var words []db.PictureWord
	var summary []string
	for i := range 60 {
		name := fmt.Sprintf("Name%02dx", i)
		words = append(words, db.PictureWord{Text: name, X: 2 + i%26, Y: 2, W: 1, H: 6, Group: 1})
		summary = append(summary, name)
	}
	g := pictureOf(t, strings.Join(summary, " and "), words)
	if c := g.check().Check; len(c.WordsLeft) != maxWordsLeft || c.WordsLeftMore != 10 {
		t.Errorf("%d words and %d more", len(c.WordsLeft), c.WordsLeftMore)
	}
	if got := g.view(); !strings.HasSuffix(got, "|true") {
		t.Error(got)
	}
}
