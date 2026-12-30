package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// An archive from before the original was due has the original in it. A restore after
// that date brings back only what the clean-up would have left.
func TestRestoreOfADuePictureHasNoOriginal(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	store, pg := s.evidenceStore(), s.m.pg
	p, err := store.SavePictureWithPage(t.Context(), db.FindingPicture{FindingID: &f.FindingID, Source: db.PictureByServer, URL: "https://shop.example.com/orders/2?token=abc123", Title: "คำสั่งซื้อของสมชาย", Role: "tester-a@example.com"},
		smallPNG(t, 60), []db.PictureWord{{Text: "สมชาย", X: 1, Y: 1, W: 10, H: 5, Group: 1}, {Text: "Rotterdam", X: 20, Y: 1, W: 20, H: 5, Group: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if w := checkPicture(t, req, fmt.Sprintf("/api/exploration/findings/%d/pictures/%d", f.FindingID, p.ID), `{"version":0,"state":"checked","edits":[{"kind":"hide","x":1,"y":1,"w":45,"h":6}],"title":"คำสั่งซื้อของสมชาย","url":"https://shop.example.com/orders/2?token=***"}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if _, err := pg.Exec(`UPDATE findings SET summary='เห็นคำสั่งซื้อของสมชาย' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	// The date passes while the task is in the archive.
	if _, err := pg.Exec(`UPDATE xfinit_finding_pictures SET original_until=now() WHERE id=$1`, p.ID); err != nil {
		t.Fatal(err)
	}
	task := findingTaskID(t, s, f.FindingID)
	archiveAndRestoreTask(t, s, task)

	got, err := pg.GetFindingPicture(t.Context(), f.FindingID, p.ID)
	if err != nil || got.OriginalDeletedAt == nil || got.URL != "https://shop.example.com/orders/2?token=***" || got.Title != "คำสั่งซื้อของ***" || got.Role != "" {
		t.Fatalf("%+v %v", got, err)
	}
	var row, hidden string
	if err := pg.QueryRow(`SELECT to_jsonb(p)::text||(to_jsonb(c)-'hidden')::text,c.hidden::text FROM xfinit_finding_pictures p JOIN xfinit_finding_picture_checks c ON c.picture_id=p.id WHERE p.id=$1`, p.ID).Scan(&row, &hidden); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"สมชาย", "abc123", "tester-a", "Rotterdam"} {
		if strings.Contains(row, secret) {
			t.Errorf("the restore brought %q back: %.600s", secret, row)
		}
	}
	if hidden != "{สมชาย}" {
		t.Errorf("hidden is %s", hidden)
	}
	files, _ := filepath.Glob(filepath.Join(s.m.dir, "evidence", "pictures", p.SHA256+".*"))
	for _, file := range files {
		if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() {
			// The file of before the archive goes with the next clean-up; a restore must not write it.
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}
	}
	list, err := pg.ReportPictures(t.Context(), f.FindingID, true)
	if err != nil || len(list) != 1 || list[0].Real {
		t.Fatalf("%d %v", len(list), err)
	}
	// What the finding page gets.
	w := req("GET", "/api/exploration/findings/"+strconv.FormatInt(f.FindingID, 10)+"/steps", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "abc123") || strings.Contains(w.Body.String(), "สมชาย") {
		t.Fatal(w.Code, w.Body)
	}
	// Once more, now without the file: the original is not missed.
	archiveAndRestoreTask(t, s, task)
	if files, _ := filepath.Glob(filepath.Join(s.m.dir, "evidence", "pictures", p.SHA256+".*")); len(files) != 0 {
		t.Fatal(files)
	}
}
