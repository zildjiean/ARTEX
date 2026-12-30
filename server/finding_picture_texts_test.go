package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

type gapPicture struct {
	t    *testing.T
	s    *Server
	f    *db.RecordedFinding
	id   int64
	path string
	req  func(method, path, body string) *httptest.ResponseRecorder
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
	return gapPicture{t, s, f, p.ID, fmt.Sprintf("/api/exploration/findings/%d/pictures/%d", f.FindingID, p.ID), req}
}

// checkPicture saves a check as the window does: it loads the texts for the boxes and
// fields of the body, and sends back the digest of what a person has read.
func checkPicture(t *testing.T, req func(method, path, body string) *httptest.ResponseRecorder, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := req("POST", path+"/texts", body)
	var list struct{ Digest string }
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != 200 || len(list.Digest) != 64 {
		t.Fatal(w.Code, w.Body, err)
	}
	return req("PUT", path+"/check", strings.TrimSuffix(body, "}")+`,"texts_digest":"`+list.Digest+`"}`)
}

const boxOverAll = `{"kind":"hide","x":2,"y":2,"w":26,"h":6}`

func (g gapPicture) check() (out checkAnswer) {
	g.t.Helper()
	w := checkPicture(g.t, g.req, g.path, `{"version":0,"state":"checked","edits":[`+boxOverAll+`],"title":"Orders"}`)
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
		g.t.Fatal(w.Code, w.Body, err)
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
	w := g.req("POST", g.path+"/texts", `{"edits":[`+edits+`],"title":"Order of Jane","url":"","role":""}`)
	var body struct{ Texts []maskedText }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 {
		g.t.Fatal(w.Code, w.Body, err)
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
	if w := g.req("POST", g.path+"/texts", `{"edits":[{"kind":"hide","x":2,"y":2,"w":2600,"h":6}]}`); w.Code != 400 {
		t.Error("a box outside the picture:", w.Code)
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

// digestOf loads the list for the boxes and the title.
func (g gapPicture) digestOf(edits, title string) string {
	g.t.Helper()
	w := g.req("POST", g.path+"/texts", fmt.Sprintf(`{"edits":[%s],"title":%q}`, edits, title))
	var body struct{ Digest string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 {
		g.t.Fatal(w.Code, w.Body, err)
	}
	return body.Digest
}

// save sends a check and returns "200", or the status with the code of the refusal.
func (g gapPicture) save(version int, state, edits, title, digest string) string {
	g.t.Helper()
	w := g.req("PUT", g.path+"/check", fmt.Sprintf(`{"version":%d,"state":%q,"edits":[%s],"title":%q,"texts_digest":%q}`, version, state, edits, title, digest))
	var body struct{ Code string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		g.t.Fatal(w.Code, w.Body, err)
	}
	return strings.TrimSpace(fmt.Sprint(w.Code, " ", body.Code))
}

// QA S1: the server takes "checked" only for the texts as they are now, with the boxes
// and fields that are saved.
func TestTheServerNeedsTheTextsThatWereRead(t *testing.T) {
	g := pictureOf(t, "Account of Jane", []db.PictureWord{{Text: "Jane", X: 2, Y: 2, W: 26, H: 6, Group: 1}})
	want := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
	const small, frame = `{"kind":"hide","x":2,"y":2,"w":25,"h":6}`, `{"kind":"frame","x":2,"y":2,"w":25,"h":6}`
	digest := g.digestOf(boxOverAll, "Orders")
	want("no digest", g.save(0, "checked", boxOverAll, "Orders", ""), "409 texts_not_confirmed")
	want("any digest", g.save(0, "checked", boxOverAll, "Orders", strings.Repeat("0", 64)), "409 texts_changed")
	want("another title", g.save(0, "checked", boxOverAll, "Order", digest), "409 texts_changed")
	want("another box with the same list", g.save(0, "checked", small, "Orders", digest), "409 texts_changed")
	changes := map[string]func() error{
		"summary": func() error {
			_, err := g.s.m.pg.Exec(`UPDATE findings SET summary='Account of Janes' WHERE id=$1`, g.f.FindingID)
			return err
		},
		"step": func() error {
			return g.s.m.pg.SaveOperatorFindingSteps(t.Context(), g.f.FindingID, 0, []db.FindingStep{{Action: "Read the order of Janes"}})
		},
	}
	for name, change := range changes {
		digest = g.digestOf(boxOverAll, "Orders")
		if err := change(); err != nil {
			t.Fatal(err)
		}
		want(name, g.save(0, "checked", boxOverAll, "Orders", digest), "409 texts_changed")
	}
	var rows int
	if err := g.s.m.pg.QueryRow(`SELECT count(*) FROM xfinit_finding_picture_checks WHERE picture_id=$1 AND version>0`, g.id).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("a refused check was saved", rows, err)
	}
	// Only "checked" promises something. A frame changes no text.
	want("a draft", g.save(0, "open", boxOverAll, "Orders", ""), "200")
	want("not usable", g.save(1, "unusable", boxOverAll, "Orders", ""), "200")
	want("read", g.save(2, "checked", boxOverAll+","+frame, "Orders", g.digestOf(boxOverAll, "Orders")), "200")
	want("someone was faster", g.save(2, "checked", boxOverAll, "Orders", ""), "409")
	want("no hide box, not read", g.save(3, "checked", frame, "Orders", ""), "409 texts_not_confirmed")
	want("no hide box", g.save(3, "checked", frame, "Orders", g.digestOf(frame, "Orders")), "200")
	want("read again", g.save(4, "checked", boxOverAll, "Orders", g.digestOf(boxOverAll, "Orders")), "200")
	// The same without the original.
	if err := g.s.evidenceStore().Collect(t.Context(), time.Now().Add(91*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	want("only the copy, not read", g.save(5, "checked", boxOverAll, "Orders", ""), "409 texts_not_confirmed")
	want("only the copy", g.save(5, "checked", boxOverAll, "Orders", g.digestOf(boxOverAll, "Orders")), "200")
}

// QA D1: a list that somebody else has read confirms nothing.
func TestTheTextsThatSomebodyElseRead(t *testing.T) {
	g := pictureOf(t, "Account of Jane", []db.PictureWord{{Text: "Jane", X: 2, Y: 2, W: 26, H: 6, Group: 1}})
	u, err := g.s.m.pg.CreateUser(db.NewUser{Username: fmt.Sprintf("reader-%d", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = g.s.m.pg.Exec(`DELETE FROM users WHERE id=$1`, u.ID) })
	token, err := g.s.issueSession(httptest.NewRequest("POST", "/api/auth/login", nil), u, 0)
	if err != nil {
		t.Fatal(err)
	}
	second := g
	second.req = func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		g.s.Handler().ServeHTTP(w, r)
		return w
	}
	first := g.digestOf(boxOverAll, "Orders")
	if got := second.save(0, "checked", boxOverAll, "Orders", first); got != "409 texts_changed" {
		t.Error("the list of the first person:", got)
	}
	if got := second.save(0, "checked", boxOverAll, "Orders", second.digestOf(boxOverAll, "Orders")); got != "200" {
		t.Error("the own list:", got)
	}
	if got := g.save(1, "checked", boxOverAll, "Orders", first); got != "200" {
		t.Error("the first person with the own list:", got)
	}
}

// A text can change after the digest was compared and before the check is stored.
func TestATextThatChangesDuringTheSave(t *testing.T) {
	g := pictureOf(t, "Account of Jane", []db.PictureWord{{Text: "Jane", X: 2, Y: 2, W: 26, H: 6, Group: 1}})
	edits := []db.PictureEdit{{Kind: db.EditHide, X: 2, Y: 2, W: 26, H: 6}}
	review := db.PictureReview{State: db.PictureChecked, Edits: edits, Title: "Orders"}
	var err error
	if review.ReadTexts, err = g.s.confirmedTexts(t.Context(), artexUser(t, g.s).ID, g.f.FindingID, g.id, review, g.digestOf(boxOverAll, "Orders")); err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.m.pg.Exec(`UPDATE findings SET summary='Account of Janes' WHERE id=$1`, g.f.FindingID); err != nil {
		t.Fatal(err)
	}
	if err := g.s.evidenceStore().ReviewPicture(t.Context(), g.f.FindingID, g.id, db.PictureReviewer{ID: 1, Name: "operator"}, review); !errors.Is(err, db.ErrPictureTextsChanged) {
		t.Fatal(err)
	}
}

// QA S2: another picture has the title that is stored for this one. A masked report
// prints it, so it is in the list, and its hidden word is named.
func TestTheTextsOfAnotherPictureAreInTheList(t *testing.T) {
	g := pictureOf(t, "One order", []db.PictureWord{{Text: "Jane", X: 2, Y: 2, W: 26, H: 6, Group: 1}, {Text: "Sample", X: 30, Y: 2, W: 26, H: 6, Group: 2}})
	other, err := g.s.evidenceStore().SavePicture(t.Context(), db.FindingPicture{FindingID: &g.f.FindingID, Source: db.PictureByServer}, smallPNG(t, 61))
	if err != nil {
		t.Fatal(err)
	}
	const title = "Order of Jane"
	if w := checkPicture(t, g.req, fmt.Sprintf("/api/exploration/findings/%d/pictures/%d", g.f.FindingID, other.ID), `{"version":0,"state":"checked","edits":[],"title":"`+title+`"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	// A box over the other name, so that the title stays as it is.
	if w := checkPicture(t, g.req, g.path, `{"version":0,"state":"checked","edits":[{"kind":"hide","x":30,"y":2,"w":26,"h":6}],"title":"`+title+`"}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	body := `{"version":1,"state":"checked","edits":[` + boxOverAll + `],"title":"Orders"}`
	w := g.req("POST", g.path+"/texts", body)
	var list struct{ Texts []maskedText }
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if got := textOfKind(list.Texts, "picture"); got != "Order of ***" || textOfKind(list.Texts, "title") != "Orders" {
		t.Errorf("the title of the other picture is %q in %+v", got, list.Texts)
	}
	// The same in the answer to the check, with the title that both still have.
	w = checkPicture(t, g.req, g.path, strings.Replace(body, "Orders", "Order of ***", 1))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if _, err := g.s.m.pg.Exec(`UPDATE xfinit_finding_picture_checks SET title=$2 WHERE picture_id=$1`, g.id, title); err != nil {
		t.Fatal(err)
	}
	var check struct {
		Texts []string `json:"texts_showing"`
	}
	if err := json.Unmarshal(g.req("GET", g.path+"/check", "").Body.Bytes(), &check); err != nil || !slices.Contains(check.Texts, "picture") {
		t.Error("the window does not name the text of the other picture", check.Texts, err)
	}
}

// QA S3: a step that names a request that is not there is stored, and says so.
func TestAStepWhoseRequestIsGone(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	if err := s.m.traffic.RecordExternal(traffic.ExternalExchange{Method: "GET", URL: "https://shop.example.com/orders/7"}); err != nil {
		t.Fatal(err)
	}
	var there string
	if err := s.m.traffic.DB().QueryRow(`SELECT id FROM exchanges WHERE url='https://shop.example.com/orders/7'`).Scan(&there); err != nil {
		t.Fatal(err)
	}
	w := req("PUT", fmt.Sprintf("/api/exploration/findings/%d/steps", f.FindingID), fmt.Sprintf(`{"version":0,"steps":[{"action":"a","traffic_id":%q},{"action":"b","traffic_id":"gone"},{"action":"c"}]}`, there))
	var out struct {
		Steps []struct {
			TrafficID string `json:"traffic_id"`
			Warnings  []string
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || len(out.Steps) != 3 {
		t.Fatal(w.Code, w.Body, err)
	}
	for i, step := range out.Steps {
		if got := slices.Contains(step.Warnings, pictureRequestGone); got != (i == 1) {
			t.Errorf("step %d: %v", i+1, step.Warnings)
		}
	}
	var numbers int
	if err := s.m.pg.QueryRow(`SELECT count(request_no) FROM xfinit_report_steps WHERE finding_id=$1`, f.FindingID).Scan(&numbers); err != nil || numbers != 0 {
		t.Error("the view gives a request number", numbers, err)
	}
	// What an agent reads.
	raw := json.RawMessage(`[{"action":"a","traffic_id":"` + there + `"},{"action":"b","traffic_id":"gone"}]`)
	if _, err := s.m.pg.Exec(`DELETE FROM xfinit_finding_steps WHERE finding_id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	if got := agent.SaveFindingSteps(t.Context(), s.m.pg, f.FindingID, raw, s.requestExists); !strings.HasPrefix(got, "2 saved (step 2: no such recorded request") {
		t.Error(got)
	}
	// A bound request is evidence, also when the live traffic has lost it.
	seedServerEvidenceFlow(t, s, findingTaskID(t, s, f.FindingID), "bound", nil)
	if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), `{"traffic_refs":[{"traffic_id":"bound"}]}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if _, err := s.m.traffic.DB().Exec(`DELETE FROM exchanges WHERE id='bound'`); err != nil {
		t.Fatal(err)
	}
	if there, err := s.requestExists(t.Context(), "bound"); err != nil || there {
		t.Fatal("the live request is still there", err)
	}
	raw = json.RawMessage(`[{"action":"a","traffic_id":"bound"},{"action":"b","traffic_id":"gone"}]`)
	if got := agent.SaveFindingSteps(t.Context(), s.m.pg, f.FindingID, raw, s.requestExists); !strings.HasPrefix(got, "2 saved (step 2: no such recorded request") {
		t.Error(got)
	}
}
