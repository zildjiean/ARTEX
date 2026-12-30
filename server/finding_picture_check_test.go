package server

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

type checkAnswer struct {
	Error   string          `json:"error"`
	Check   pictureCheckDTO `json:"check"`
	Steps   findingStepsDTO `json:"steps"`
	Current struct {
		Version   int64  `json:"version"`
		State     string `json:"state"`
		UpdatedBy string `json:"updated_by"`
	} `json:"current"`
}

func TestPictureCheckAPI(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	ctx := t.Context()
	words := []db.PictureWord{
		{Text: "Jane", X: 2, Y: 1, W: 10, H: 5, Group: 1, Label: "Name"}, {Text: "Sample", X: 13, Y: 1, W: 10, H: 5, Group: 1, Space: true, Label: "Name"},
		{Text: "Order", X: 30, Y: 1, W: 10, H: 5, Group: 2},
	}
	p, err := s.evidenceStore().SavePictureWithPage(ctx, db.FindingPicture{FindingID: &f.FindingID, Source: db.PictureByServer,
		URL: "https://shop.example.com/orders/2?token=abc", Title: "Order of Jane Sample", Role: "tester-a@example.com"}, smallPNG(t, 60), words)
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/exploration/findings/%d", f.FindingID)
	path := fmt.Sprintf("%s/pictures/%d", base, p.ID)
	if w := req("PUT", base+"/steps", `{"version":0,"steps":[{"action":"Open"},{"action":"Read","seen":"the order of Jane Sample"}]}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence='200, Jane Sample',report='The order of jane sample.' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	linkAsset(t, s.m.pg, f.FindingID, "https://shop.example.com/users/jane-sample")
	var c pictureCheckDTO
	w := req("GET", path+"/check", "")
	if err := json.Unmarshal(w.Body.Bytes(), &c); err != nil || w.Code != 200 {
		t.Fatal(w.Code, w.Body, err)
	}
	if c.Version != 0 || c.State != db.PictureOpen || !c.PageKnown || len(c.Suggestions) != 1 || c.Suggestions[0].Kind != "personal" ||
		c.URL != "https://shop.example.com/orders/2?token=***" || c.Role != "***" || c.Title != "Order of Jane Sample" {
		t.Fatalf("%+v", c)
	}
	if strings.Contains(w.Body.String(), `"t":`) {
		t.Fatal("the words of the page left the server")
	}
	if w := req("GET", path+"/copy", ""); w.Code != 404 {
		t.Fatal(w.Code)
	}
	put := func(body string, code int) (out checkAnswer) {
		t.Helper()
		var w *httptest.ResponseRecorder
		if code == 200 {
			w = checkPicture(t, req, path, body)
		} else {
			w = req("PUT", path+"/check", body)
		}
		if w.Code != code {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, bad := range []string{`{}`, `{"version":0,"state":"checked"}`, `{"version":0,"edits":[],"state":"x"`} {
		put(bad, 400)
	}
	const hide = `[{"kind":"hide","x":1,"y":0,"w":24,"h":7}]`
	put(`{"version":0,"state":"checked","edits":[{"kind":"hide","x":50,"y":0,"w":24,"h":7}]}`, 422)
	got := put(`{"version":0,"state":"checked","edits":`+hide+`,"url":"https://shop.example.com/orders/2?q=Jane+Sample","title":"Order of Jane Sample","role":"tester A","checked_by":"someone else"}`, 200)
	if got.Check.State != db.PictureChecked || got.Check.UpdatedBy != artexUsername || got.Check.Title != "Order of ***" || got.Check.URL != "https://shop.example.com/orders/2?q=***" ||
		got.Check.OriginalUntil == nil || len(got.Check.StepsShowing) != 1 || got.Check.StepsShowing[0] != 2 || strings.Join(got.Check.TextsShowing, ",") != "evidence,report,asset" {
		t.Fatalf("%+v", got.Check)
	}
	card := got.Steps.Pictures[0]
	if card.State != db.PictureChecked || card.ReviewedBy != artexUsername || card.CopySHA256 == "" || card.CheckedAt == nil {
		t.Fatalf("%+v", card)
	}
	w = req("GET", path+"/copy", "")
	if w.Code != 200 || w.Header().Get("Cache-Control") != "private, no-store" || w.Header().Get("Content-Type") != card.CopyMime || w.Body.Len() == 0 {
		t.Fatal(w.Code, w.Header())
	}
	// Two people: the later one has the old version.
	if late := put(`{"version":0,"state":"open","edits":[]}`, 409); late.Current.UpdatedBy != artexUsername || late.Current.State != db.PictureChecked || late.Current.Version != 1 || late.Error == "" {
		t.Fatalf("%+v", late)
	}
	if again := put(`{"version":1,"state":"open","edits":[],"title":"x"}`, 200); again.Check.CheckedAt != nil || again.Steps.Pictures[0].CopySHA256 != "" {
		t.Fatalf("%+v", again)
	}
	// Without a session nothing answers, and another finding does not either.
	for _, call := range [][2]string{{"GET", "/check"}, {"PUT", "/check"}, {"GET", "/copy"}, {"POST", "/texts"}} {
		anon := httptest.NewRecorder()
		s.Handler().ServeHTTP(anon, httptest.NewRequest(call[0], path+call[1], strings.NewReader(`{"version":2,"state":"checked","edits":[]}`)))
		if anon.Code != 401 {
			t.Fatal(call, anon.Code)
		}
	}
	direct := httptest.NewRecorder()
	r := httptest.NewRequest("PUT", path+"/check", strings.NewReader(`{"version":2,"state":"checked","edits":[]}`))
	r.SetPathValue("id", strconv.FormatInt(f.FindingID, 10))
	r.SetPathValue("picture_id", strconv.FormatInt(p.ID, 10))
	if s.putPictureCheck(direct, r); direct.Code != http.StatusForbidden {
		t.Fatal("a call without a person was accepted", direct.Code)
	}
	if w := req("PUT", fmt.Sprintf("%s/pictures/%d/check", base, p.ID+1000), `{"version":0,"state":"checked","edits":[]}`); w.Code != 404 {
		t.Fatal(w.Code)
	}
}

// Opening an original that changed on the disk ends the check.
func TestChangedOriginalIsNoLongerChecked(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	store := s.evidenceStore()
	p, err := store.SavePicture(t.Context(), db.FindingPicture{FindingID: &f.FindingID, Source: db.PictureByServer}, smallPNG(t, 60))
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/exploration/findings/%d/pictures/%d", f.FindingID, p.ID)
	if w := checkPicture(t, req, path, `{"version":0,"state":"checked","edits":[]}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if err := os.WriteFile(filepath.Join(store.Dir, "pictures", p.SHA256+".png"), smallPNG(t, 61), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := req("GET", path, ""); w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	got, err := s.findingStepsDTO(t.Context(), f.FindingID)
	if err != nil || got.Pictures[0].State != db.PictureOpen || got.Pictures[0].CheckedAt != nil {
		t.Fatalf("%+v %v", got.Pictures, err)
	}
}

// The way to a checked picture is one request of a signed-in person. This reads the
// source: a tool or another handler that calls it fails here.
func TestOnlyTheWindowChecksAPicture(t *testing.T) {
	callers := map[string][]string{}
	for _, dir := range []string{".", "../agent", "../evidence", "../db", "../cmd/artex"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatal(dir, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range parsed.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok {
						switch sel.Sel.Name {
						case "SavePictureCheck", "ReviewPicture", "putPictureCheck", "GetPictureCheck", "ReportPictures":
							callers[sel.Sel.Name] = append(callers[sel.Sel.Name], fn.Name.Name)
						}
					}
					return true
				})
			}
		}
	}
	for name, want := range map[string]string{
		"SavePictureCheck": "ReviewPicture", "ReviewPicture": "putPictureCheck", "putPictureCheck": "registerPictureCheck",
		"GetPictureCheck": "pictureCheckDTO textsToRead ReviewPicture", // the words of the page
		"ReportPictures":  "",                                          // open to nothing yet
	} {
		if got := strings.Join(callers[name], " "); got != want {
			t.Errorf("%s is called by %q, want %q", name, got, want)
		}
	}
}

func TestPageWordsAreBounded(t *testing.T) {
	if got := parsePageWords("no json", 1, 100, 100); got != nil {
		t.Fatal(got)
	}
	got := parsePageWords(`{"words":[{"t":"a","x":-5,"y":10,"w":20,"h":10},{"t":"off","x":500,"y":1,"w":5,"h":5},{"t":"`+strings.Repeat("ก", 900)+`","x":1e300,"y":0,"w":-1e300,"h":4},{"t":"b","x":40,"y":40,"w":1e300,"h":1e300}]}`, 2, 100, 100)
	if len(got) != 2 || got[0] != (db.PictureWord{Text: "a", X: 0, Y: 20, W: 30, H: 20}) || got[1] != (db.PictureWord{Text: "b", X: 80, Y: 80, W: 20, H: 20}) {
		t.Fatalf("%+v", got)
	}
	many := `{"words":[` + strings.Repeat(`{"t":"x","w":5,"h":5},`, db.MaxPictureWords+50) + `{"t":"x","w":5,"h":5}]}`
	if got := parsePageWords(many, 1, 100, 100); len(got) != db.MaxPictureWords {
		t.Fatal(len(got))
	}
	// A long token is kept whole, and all texts together are bounded.
	long := strings.Repeat("a1", 700)
	if got := parsePageWords(`{"words":[{"t":"`+long+`","w":5,"h":5}]}`, 1, 100, 100); len(got) != 1 || got[0].Text != long || db.PictureTextCut(got) {
		t.Fatal("a token was cut")
	}
	many = `{"words":[` + strings.Repeat(`{"t":"`+strings.Repeat("x", db.MaxPictureWordLength)+`","w":5,"h":5},`, 60) + `{"t":"x","w":5,"h":5}]}`
	if got := parsePageWords(many, 1, 100, 100); len(got) != db.MaxPictureText/db.MaxPictureWordLength || !db.PictureTextCut(got) {
		t.Fatal(len(got))
	}
}

func archiveAndRestoreTask(t *testing.T, s *Server, taskID int64) {
	t.Helper()
	s.ctx = context.Background()
	if err := s.m.SetTaskPaused(strconv.FormatInt(taskID, 10), true); err != nil {
		t.Fatal(err)
	}
	job, err := s.m.pg.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
}

func linkAsset(t *testing.T, pg *db.DB, finding int64, url string) {
	t.Helper()
	if _, err := pg.Exec(`WITH a AS (INSERT INTO assets(type,url,method,task_ids) SELECT 'endpoint',$2,'GET',ARRAY[task_id] FROM findings WHERE id=$1 RETURNING id)
UPDATE findings SET asset_ids=jsonb_build_array(a.id) FROM a WHERE findings.id=$1`, finding, url); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM assets WHERE url=$1`, url) })
}

// A checked picture survives an archive, and the clean-up after it.
func TestCheckedPictureArchiveAndRestore(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	store, pg := s.evidenceStore(), s.m.pg
	p, err := store.SavePictureWithPage(t.Context(), db.FindingPicture{FindingID: &f.FindingID, Source: db.PictureByServer}, smallPNG(t, 60), []db.PictureWord{{Text: "Jane", X: 1, Y: 1, W: 10, H: 5}})
	if err != nil {
		t.Fatal(err)
	}
	if w := checkPicture(t, req, fmt.Sprintf("/api/exploration/findings/%d/pictures/%d", f.FindingID, p.ID), `{"version":0,"state":"checked","edits":[{"kind":"hide","x":1,"y":1,"w":10,"h":5}],"title":"Order"}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	before, err := pg.ReportPictures(t.Context(), f.FindingID, true)
	if err != nil || len(before) != 1 {
		t.Fatal(before, err)
	}
	// The steps as the report portal reads them.
	if err := pg.SaveOperatorFindingSteps(t.Context(), f.FindingID, 0, []db.FindingStep{{Action: "Open the order of Jane", PictureID: strconv.FormatInt(p.ID, 10)}, {Action: "Sign out"}}); err != nil {
		t.Fatal(err)
	}
	checkSteps := func() {
		t.Helper()
		var got string
		if err := pg.QueryRow(`SELECT string_agg(concat_ws('|',position,action,picture_id),',' ORDER BY position) FROM xfinit_report_steps WHERE finding_id=$1`, f.FindingID).Scan(&got); err != nil || got != fmt.Sprintf("1|Open the order of Jane|%d,2|Sign out", p.ID) {
			t.Fatal(got, err)
		}
		if err := pg.QueryRow(`SELECT hidden::text FROM xfinit_report_pictures_masked WHERE finding_id=$1`, f.FindingID).Scan(&got); err != nil || got != "{Jane}" {
			t.Fatal(got, err)
		}
	}
	checkSteps()
	archiveAndRestoreTask(t, s, findingTaskID(t, s, f.FindingID))
	checkSteps()
	after, err := pg.ReportPictures(t.Context(), f.FindingID, true)
	if err != nil || len(after) != 1 || after[0].SHA256 != before[0].SHA256 || string(after[0].Data) != string(before[0].Data) || !after[0].CheckedAt.Equal(before[0].CheckedAt) {
		t.Fatalf("%+v %v", after, err)
	}
	if err := store.Collect(t.Context(), time.Now().Add(91*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if after, err = pg.ReportPictures(t.Context(), f.FindingID, true); err != nil || len(after) != 1 || after[0].Real {
		t.Fatalf("%+v %v", after, err)
	}
	checkSteps()
	// Now only the copy is left, and that survives too. A restore keeps no hidden
	// word that does not stand in the steps.
	if _, err := pg.Exec(`UPDATE xfinit_finding_picture_checks SET hidden='{Rotterdam,Jane}' WHERE picture_id=$1`, p.ID); err != nil {
		t.Fatal(err)
	}
	archiveAndRestoreTask(t, s, findingTaskID(t, s, f.FindingID))
	if again, err := pg.ReportPictures(t.Context(), f.FindingID, false); err != nil || len(again) != 1 || again[0].SHA256 != after[0].SHA256 {
		t.Fatalf("%+v %v", again, err)
	}
	checkSteps()
	// A word that only an affected asset has. The asset goes into the archive too.
	linkAsset(t, pg, f.FindingID, "https://shop.example.com/cities/utrecht")
	if _, err := pg.Exec(`UPDATE xfinit_finding_picture_checks SET hidden='{Rotterdam,Utrecht}' WHERE picture_id=$1`, p.ID); err != nil {
		t.Fatal(err)
	}
	archiveAndRestoreTask(t, s, findingTaskID(t, s, f.FindingID))
	var hidden string
	if err := pg.QueryRow(`SELECT hidden::text FROM xfinit_report_pictures_masked WHERE finding_id=$1`, f.FindingID).Scan(&hidden); err != nil || hidden != "{Utrecht}" {
		t.Fatal(hidden, err)
	}
}

// QA N1: a box over a name and the word beside it. Nothing said that the name alone
// still stood in the title, the steps and the texts.
func TestABoxOverTwoWordsWarns(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	pg := s.m.pg
	words := []db.PictureWord{{Text: "ลูกค้า", X: 2, Y: 2, W: 12, H: 5, Group: 1}, {Text: "สมชาย", X: 14, Y: 2, W: 12, H: 5, Group: 1}}
	p, err := s.evidenceStore().SavePictureWithPage(t.Context(), db.FindingPicture{FindingID: &f.FindingID, Source: db.PictureByServer, Title: "บัญชีสมชาย"}, smallPNG(t, 60), words)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SaveOperatorFindingSteps(t.Context(), f.FindingID, 0, []db.FindingStep{{Action: "Open"}, {Action: "Read", Seen: "คำสั่งซื้อของสมชาย"}, {Action: "ดูลูกค้า"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE findings SET summary='เห็นของสมชายได้',report='ลูกค้าสมชาย' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/exploration/findings/%d/pictures/%d", f.FindingID, p.ID)
	put := func(version int, boxes string) (out checkAnswer) {
		t.Helper()
		w := checkPicture(t, req, path, fmt.Sprintf(`{"version":%d,"state":"checked","edits":[%s],"title":"บัญชีสมชาย"}`, version, boxes))
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatal(w.Code, w.Body, err)
		}
		return out
	}
	portal := func() (out string) {
		t.Helper()
		if err := pg.QueryRow(`SELECT concat_ws('|',title,hidden,COALESCE(hidden_gap_known::text,'none')) FROM xfinit_report_pictures_masked WHERE id=$1`, p.ID).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const both = `{"kind":"hide","x":1,"y":1,"w":26,"h":7}`
	c := put(0, both).Check
	if got := fmt.Sprintf("%+v", c.WordsLeft); !c.WordsJoined || got != "[{LeftWord:{Text:ลูกค้า X:2 Y:2 W:12 H:5} Fields:[] Steps:[3] Texts:[]} {LeftWord:{Text:สมชาย X:14 Y:2 W:12 H:5} Fields:[title] Steps:[2] Texts:[summary]}]" &&
		got != "[{LeftWord:{Text:สมชาย X:14 Y:2 W:12 H:5} Fields:[title] Steps:[2] Texts:[summary]} {LeftWord:{Text:ลูกค้า X:2 Y:2 W:12 H:5} Fields:[] Steps:[3] Texts:[]}]" {
		t.Fatalf("joined %v, left %s", c.WordsJoined, got)
	}
	if got := portal(); got != "บัญชีสมชาย|{ลูกค้าสมชาย}|true" {
		t.Fatal(got)
	}
	// The box that the window draws over the word.
	c = put(1, both+`,{"kind":"hide","x":14,"y":2,"w":12,"h":5}`).Check
	if len(c.WordsLeft) != 1 || c.WordsLeft[0].Text != "ลูกค้า" || !c.WordsJoined {
		t.Fatalf("%+v", c)
	}
	const picked = "บัญชี***|{ลูกค้าสมชาย,สมชาย}|true"
	if got := portal(); got != picked {
		t.Fatal(got)
	}
	archiveAndRestoreTask(t, s, findingTaskID(t, s, f.FindingID))
	if got := portal(); got != picked {
		t.Fatalf("after a restore: %s", got)
	}
	if err := s.evidenceStore().Collect(t.Context(), time.Now().Add(91*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := portal(); got != picked {
		t.Fatalf("without the original: %s", got)
	}
}

// A box over the name alone leaves no known gap.
func TestABoxOverTheNameAlone(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	words := []db.PictureWord{{Text: "ลูกค้า", X: 2, Y: 2, W: 12, H: 5, Group: 1}, {Text: "Jane", X: 14, Y: 2, W: 12, H: 5, Group: 1}}
	p, err := s.evidenceStore().SavePictureWithPage(t.Context(), db.FindingPicture{FindingID: &f.FindingID, Source: db.PictureByServer}, smallPNG(t, 60), words)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SaveOperatorFindingSteps(t.Context(), f.FindingID, 0, []db.FindingStep{{Action: "Open jane1990"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE findings SET summary='the Janes' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	var got checkAnswer
	w := checkPicture(t, req, fmt.Sprintf("/api/exploration/findings/%d/pictures/%d", f.FindingID, p.ID), `{"version":0,"state":"checked","edits":[{"kind":"hide","x":14,"y":2,"w":12,"h":5}]}`)
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 {
		t.Fatal(w.Code, w.Body, err)
	}
	c := got.Check
	if c.WordsJoined || c.BoxesUnsure || len(c.WordsLeft)+len(c.StepsShowing)+len(c.TextsShowing)+c.WordsMany != 0 || fmt.Sprint(c.StepsLeft, c.TextsLeft) != "[1] [summary]" {
		t.Fatalf("%+v", c)
	}
	var gap bool
	if err := s.m.pg.QueryRow(`SELECT hidden_gap_known FROM xfinit_report_pictures_masked WHERE id=$1`, p.ID).Scan(&gap); err != nil || gap {
		t.Fatal(gap, err)
	}
}
