package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func addPicture(t *testing.T, d *DB, p FindingPicture) (out *FindingPicture, err error) {
	t.Helper()
	if p.SHA256 == "" {
		p.SHA256 = strings.Repeat("a", 64)
	}
	if p.Size == 0 {
		p.Size = 100
	}
	p.Mime, p.Width, p.Height = "image/png", 10, 10
	if p.Source == "" {
		p.Source = PictureByServer
	}
	err = d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error {
		out, err = InsertPictureTx(t.Context(), tx, p)
		return err
	})
	return out, err
}

func TestFindingPictureLimitsAndTexts(t *testing.T) {
	d := openTargetDB(t)
	task, f := stepsFixture(t, d, "pictures limits")
	other, otherFinding := stepsFixture(t, d, "pictures other task")
	p, err := addPicture(t, d, FindingPicture{TaskID: &task.ID, URL: "https://shop.example.com/" + strings.Repeat("u", 3000), Title: "a\u202eb\x00\n" + strings.Repeat("t", 500), Role: strings.Repeat("r", 100)})
	if err != nil {
		t.Fatal(err)
	}
	if len([]rune(p.URL)) != 2000 || len([]rune(p.Title)) != 200 || len([]rune(p.Role)) != 60 || strings.ContainsAny(p.Title, "\u202e\x00\n") {
		t.Fatalf("texts not bounded: %+v", p)
	}
	if p.CheckedAt != nil || p.OriginalUntil != nil || p.FindingID != nil || p.Warnings == nil {
		t.Fatalf("a new picture must be unchecked: %+v", p)
	}
	if _, err := addPicture(t, d, FindingPicture{}); err == nil {
		t.Fatal("a picture without task and finding was accepted")
	}
	if _, err := addPicture(t, d, FindingPicture{TaskID: &other.ID, FindingID: &f.FindingID}); err == nil {
		t.Fatal("a picture for the finding of another task was accepted")
	}
	if _, err := addPicture(t, d, FindingPicture{TaskID: &task.ID, Size: MaxPictureBytes + 1}); !errors.Is(err, ErrPictureLimit) {
		t.Fatal(err)
	}
	for range MaxFindingPictures {
		if p, err = addPicture(t, d, FindingPicture{FindingID: &f.FindingID}); err != nil {
			t.Fatal(err)
		}
	}
	if p.TaskID == nil || *p.TaskID != task.ID {
		t.Fatalf("the picture must get the task of its finding: %+v", p)
	}
	if _, err := addPicture(t, d, FindingPicture{FindingID: &f.FindingID}); !errors.Is(err, ErrPictureLimit) {
		t.Fatal(err)
	}
	if _, err := d.GetFindingPicture(t.Context(), otherFinding.FindingID, p.ID); !errors.Is(err, ErrPictureNotFound) {
		t.Fatalf("read through another finding: %v", err)
	}
	if _, err := d.Exec(`UPDATE xfinit_finding_pictures SET size=$2 WHERE id=$1`, p.ID, MaxTaskPictureBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := addPicture(t, d, FindingPicture{TaskID: &task.ID}); !errors.Is(err, ErrPictureLimit) {
		t.Fatalf("bytes per task: %v", err)
	}
}

func TestStepsAttachPictures(t *testing.T) {
	d := openTargetDB(t)
	ctx := t.Context()
	task, f := stepsFixture(t, d, "pictures in steps")
	other, _ := stepsFixture(t, d, "pictures in steps, other task")
	pic := func(taskID int64) string {
		t.Helper()
		p, err := addPicture(t, d, FindingPicture{TaskID: &taskID})
		if err != nil {
			t.Fatal(err)
		}
		return strconv.FormatInt(p.ID, 10)
	}
	mine, foreign := pic(task.ID), pic(other.ID)
	if err := d.SaveOperatorFindingSteps(ctx, f.FindingID, 0, []FindingStep{
		{Action: "a", PictureID: "#" + mine}, {Action: "b", PictureID: foreign}, {Action: "c", PictureID: "made up"}, {Action: "d", NoPicture: "the traffic shows it"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetFindingSteps(ctx, f.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if s := got.Steps; s[0].PictureID != mine || s[1].PictureID != "" || s[2].PictureID != "" || s[3].NoPicture == "" {
		t.Fatalf("steps: %+v", s)
	}
	pictures, err := d.ListFindingPictures(ctx, f.FindingID)
	if err != nil || len(pictures) != 1 || strconv.FormatInt(pictures[0].ID, 10) != mine {
		t.Fatalf("pictures: %+v %v", pictures, err)
	}

	// The report writer sends the steps again and may leave the picture out.
	_, g := stepsFixture(t, d, "pictures rewritten")
	var owner int64
	if err := d.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, g.FindingID).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	kept, dropped := pic(owner), pic(owner)
	old := []FindingStep{{Action: "open", URL: "https://shop.example.com/1", PictureID: kept}, {Action: "read", URL: "https://shop.example.com/2", PictureID: dropped}}
	if err := d.writeFindingSteps(ctx, g.FindingID, stepsByAgent, old, func(*FindingSteps) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := d.writeFindingSteps(ctx, g.FindingID, stepsByAgent, []FindingStep{{Action: "Open it", URL: "https://shop.example.com/1"}}, func(*FindingSteps) error { return nil }); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetFindingSteps(ctx, g.FindingID)
	if err != nil || len(got.Steps) != 1 || got.Steps[0].PictureID != kept {
		t.Fatalf("the picture was lost: %+v %v", got, err)
	}
	if pictures, err = d.ListFindingPictures(ctx, g.FindingID); err != nil || len(pictures) != 2 {
		t.Fatalf("a picture no step names stays with the finding: %+v %v", pictures, err)
	}
}

func TestFindingPicturesArchiveRoundTrip(t *testing.T) {
	d := openTargetDB(t)
	_, foreign := stepsFixture(t, d, "pictures archive other")
	for _, tc := range []struct {
		name   string
		change func(*TaskArchiveSnapshot)
		want   int
		fails  bool
	}{
		{"kept", func(*TaskArchiveSnapshot) {}, 1, false},
		{"archive from before the table", func(s *TaskArchiveSnapshot) {
			delete(s.Tables, findingPicturesArchiveTable)
			delete(s.Tables, pictureChecksArchiveTable)
		}, 0, false},
		{"damaged copy", func(s *TaskArchiveSnapshot) {
			s.Tables[pictureChecksArchiveTable] = []byte(strings.Replace(string(s.Tables[pictureChecksArchiveTable]), `"copy_data":"Y29weQ=="`, `"copy_data":"b3RoZXI="`, 1))
		}, 1, false},
		{"finding of another task", func(s *TaskArchiveSnapshot) {
			s.Tables[findingPicturesArchiveTable] = json.RawMessage(fmt.Sprintf(`[{"id":1,"finding_id":%d,"source":"server","sha256":"%s","mime":"image/png","size":1,"width":1,"height":1,"captured_at":"2026-01-01T00:00:00Z"}]`, foreign.FindingID, strings.Repeat("b", 64)))
		}, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, f := stepsFixture(t, d, "pictures archive")
			p, err := addPicture(t, d, FindingPicture{FindingID: &f.FindingID, URL: "https://shop.example.com/1", Warnings: []string{"http_error"}, TrafficID: "t-1", HTTPStatus: 500})
			if err != nil {
				t.Fatal(err)
			}
			checked := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			if _, err := d.Exec(`UPDATE xfinit_finding_pictures SET checked_at=$2,original_until=$3 WHERE id=$1`, p.ID, checked, checked.AddDate(0, 0, 90)); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Exec(`INSERT INTO xfinit_finding_picture_checks(picture_id,version,state,updated_by,updated_by_id,original_sha256,copy_data,copy_sha256,copy_mime)
VALUES($1,1,'checked','operator',1,$2,'copy',encode(sha256('copy'),'hex'),'image/png')`, p.ID, p.SHA256); err != nil {
				t.Fatal(err)
			}
			if _, err := addPicture(t, d, FindingPicture{TaskID: &task.ID}); err != nil {
				t.Fatal(err)
			}
			id, snapshot, records := archiveTargetTask(t, d, task.ID)
			if snapshot.DataCounts[findingPicturesArchiveTable] != 2 {
				t.Fatalf("counts: %v", snapshot.DataCounts)
			}
			archived, err := ArchivePictures(snapshot)
			if err != nil || len(archived) != 2 || archived[0].ID != p.ID {
				t.Fatalf("archived: %+v %v", archived, err)
			}
			tc.change(snapshot)
			if _, err := d.QueueTaskArchiveRestore(id); err != nil {
				t.Fatal(err)
			}
			if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
				t.Fatal(err)
			}
			_, err = d.RestoreTaskArchiveWithLLMRecords(id, snapshot, 0, records)
			if tc.fails != (err != nil) {
				t.Fatalf("restore: %v", err)
			}
			if tc.fails {
				return
			}
			got, err := d.ListFindingPictures(t.Context(), f.FindingID)
			if err != nil || len(got) != tc.want {
				t.Fatalf("got %+v %v", got, err)
			}
			if tc.name == "damaged copy" {
				if got[0].CheckedAt != nil || got[0].OriginalUntil != nil {
					t.Fatalf("a picture with a damaged copy came back as checked: %+v", got[0])
				}
				return
			}
			if tc.want == 1 && (got[0].ID != p.ID || got[0].HTTPStatus != 500 || got[0].Warnings[0] != "http_error" || got[0].TrafficID != "t-1" ||
				got[0].CheckedAt == nil || !got[0].CheckedAt.Equal(checked) || !got[0].CapturedAt.Equal(p.CapturedAt)) {
				t.Fatalf("got %+v", got[0])
			}
			// The archive worker removes the job; then new pictures must not run into
			// restored ids.
			if _, err := d.Exec(`DELETE FROM task_archives WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
			if _, err := addPicture(t, d, FindingPicture{TaskID: &task.ID}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
