package server

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// QA N1: a box over a name and the word beside it leaves the name in the title, the
// steps and the texts. The answer has to say so, and the portal has to know. This reads
// the answers without the types, so it also runs on an older version.
func TestABoxOverTwoWordsIsNeverSilent(t *testing.T) {
	for name, pair := range map[string][2]string{"Thai": {"ลูกค้า", "สมชาย"}, "Chinese": {"客户", "王芳"}, "Japanese": {"注文者", "田中"}, "Latin": {"Customer", "Jane"}} {
		t.Run(name, func(t *testing.T) {
			s, f, req := trafficEvidenceServer(t)
			words := []db.PictureWord{{Text: pair[0], X: 2, Y: 2, W: 12, H: 5, Group: 1}, {Text: pair[1], X: 14, Y: 2, W: 12, H: 5, Group: 1}}
			p, err := s.evidenceStore().SavePictureWithPage(t.Context(), db.FindingPicture{FindingID: &f.FindingID, Source: db.PictureByServer}, smallPNG(t, 60), words)
			if err != nil {
				t.Fatal(err)
			}
			title := "1 " + pair[1]
			w := checkPicture(t, req, fmt.Sprintf("/api/exploration/findings/%d/pictures/%d", f.FindingID, p.ID),
				fmt.Sprintf(`{"version":0,"state":"checked","edits":[{"kind":"hide","x":1,"y":1,"w":26,"h":7}],"title":%q}`, title))
			var out struct {
				Check map[string]any `json:"check"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
				t.Fatal(w.Code, w.Body, err)
			}
			var row map[string]any
			var raw []byte
			if err := s.m.pg.QueryRow(`SELECT to_jsonb(v)-'data' FROM xfinit_report_pictures_masked v WHERE id=$1`, p.ID).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &row); err != nil {
				t.Fatal(err)
			}
			if row["title"] != title {
				t.Fatalf("the title is %v: then this test needs another one", row["title"])
			}
			left, _ := out.Check["words_left"].([]any)
			if out.Check["words_joined"] != true || len(left) != 1 {
				t.Errorf("the name is in the title and the window says nothing: joined %v, left %v, unsure %v", out.Check["words_joined"], left, out.Check["boxes_unsure"])
			}
			if row["hidden_gap_known"] != true {
				t.Errorf("the portal is not told: hidden %v, unsure %v", row["hidden"], row["hidden_gap_known"])
			}
		})
	}
}
