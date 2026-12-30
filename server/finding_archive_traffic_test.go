package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// looseExchange records a request of a host that belongs to no asset of any task.
func looseExchange(t *testing.T, s *Server, id, host string) {
	t.Helper()
	seedServerEvidenceFlow(t, s, 0, id, []byte("body of "+id))
	if _, err := s.m.traffic.DB().Exec(`UPDATE exchanges SET host=?,url='http://'||?||'/' WHERE id=?`, host, host, id); err != nil {
		t.Fatal(err)
	}
}

// archiveLoseRestore archives the task, deletes all traffic as the retention may do it
// meanwhile, and restores the task. It returns the ids that are back.
func archiveLoseRestore(t *testing.T, s *Server, taskID int64) []string {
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
	for _, q := range []string{`DELETE FROM exchange_bodies`, `DELETE FROM exchanges`} {
		if _, err := s.m.traffic.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := s.m.traffic.DB().QueryRow(`SELECT json_group_array(e.id) FROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE length(b.resp_body)>0`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var ids []string
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		t.Fatal(err)
	}
	slices.Sort(ids)
	return ids
}

// A step or a picture can name a request of a host that is no asset of its task.
func TestArchiveKeepsTheRequestsThatStepsAndPicturesName(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	for _, id := range []string{"0a-step", "0b-upper", "0c-nobody", "0d-picture", "0e-loose"} {
		looseExchange(t, s, id, "elsewhere.example.com")
	}
	if err := s.m.pg.SaveOperatorFindingSteps(t.Context(), f.FindingID, 0, []db.FindingStep{{Action: "open", TrafficID: "0a-step"}, {Action: "read", TrafficID: "0B-UPPER"}, {Action: "look", TrafficID: "unknown"}}); err != nil {
		t.Fatal(err)
	}
	task := findingTaskID(t, s, f.FindingID)
	for _, p := range []db.FindingPicture{{FindingID: &f.FindingID, TrafficID: "0d-picture"}, {TaskID: &task, TrafficID: "0e-loose"}} {
		p.Source = db.PictureByServer
		if _, err := s.evidenceStore().SavePicture(t.Context(), p, smallPNG(t, 30)); err != nil {
			t.Fatal(err)
		}
	}
	got := archiveLoseRestore(t, s, task)
	for _, id := range []string{"0a-step", "0b-upper", "0d-picture", "0e-loose"} {
		if !slices.Contains(got, id) {
			t.Errorf("%s is gone, left are %v", id, got)
		}
	}
	if slices.Contains(got, "0c-nobody") {
		t.Error("the archive took a request that nothing names")
	}
}

// One original that is gone must not keep its whole task from being archived.
func TestArchiveGoesOnWithoutAMissingPicture(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := t.Context()
	store := s.evidenceStore()
	var pics []*db.FindingPicture
	for i := range 2 {
		p, err := store.SavePicture(ctx, db.FindingPicture{FindingID: &f.FindingID, Source: db.PictureByOperator}, smallPNG(t, 40+i))
		if err != nil {
			t.Fatal(err)
		}
		pics = append(pics, p)
	}
	file := func(p *db.FindingPicture) string { return filepath.Join(store.Dir, "pictures", p.SHA256+".png") }
	if err := os.Remove(file(pics[0])); err != nil {
		t.Fatal(err)
	}
	task := findingTaskID(t, s, f.FindingID)
	s.ctx = context.Background()
	if err := s.m.SetTaskPaused(strconv.FormatInt(task, 10), true); err != nil {
		t.Fatal(err)
	}
	job, err := s.m.pg.QueueTaskArchive(task)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	var state, warnings string
	if err := s.m.pg.QueryRow(`SELECT state,warnings::text FROM task_archives WHERE id=$1`, job.ID).Scan(&state, &warnings); err != nil {
		t.Fatal(err)
	}
	if state != db.ArchiveReady || !strings.Contains(warnings, fmt.Sprintf("pictures: %d", pics[0].ID)) {
		t.Fatalf("state %s, warnings %s", state, warnings)
	}
	if err := os.Remove(file(pics[1])); err != nil { // as the clean-up does after a day
		t.Fatal(err)
	}
	if _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	back, err := s.m.pg.ListFindingPictures(ctx, f.FindingID)
	if err != nil || len(back) != 2 {
		t.Fatalf("%d pictures are back, %v", len(back), err)
	}
	if r, err := store.OpenPicture(pics[1]); err != nil {
		t.Error("the picture with its file is not back:", err)
	} else {
		r.Close()
	}
	if _, err := store.OpenPicture(pics[0]); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the missing original:", err)
	}
	// A changed original is no missing one, and neither is a store that is away.
	if err := os.WriteFile(file(pics[1]), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CopyPictures(back, t.TempDir()); err == nil {
		t.Error("a changed original was left out without an error")
	}
	if err := os.RemoveAll(filepath.Join(store.Dir, "pictures")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CopyPictures(back, t.TempDir()); err == nil {
		t.Error("the whole folder is gone, and the archive would go on")
	}
}

// An archive takes the hosts that only its task has out of the store. A request there that
// a step or a picture of another task names must stay.
func TestArchiveLeavesWhatOtherTasksName(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	task := findingTaskID(t, s, f.FindingID)
	other, err := s.m.CreateTask("another task", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherID, _ := strconv.ParseInt(other.ID, 10, 64)
	defer s.m.pg.DeleteTask(otherID)
	x, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: otherID, ExplorationID: other.ExpID, Summary: "other", Severity: "low"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.m.pg.DeleteFinding(x.FindingID)
	for host, id := range map[string]string{"named.example.com": "1a-named", "free.example.com": "1b-free", "shown.example.com": "1c-shown"} {
		looseExchange(t, s, id, host)
		if _, err := s.m.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://" + host + "/", TaskID: task}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.m.pg.SaveOperatorFindingSteps(t.Context(), x.FindingID, 0, []db.FindingStep{{Action: "open", TrafficID: "1a-named"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.evidenceStore().SavePicture(t.Context(), db.FindingPicture{FindingID: &x.FindingID, Source: db.PictureByServer, TrafficID: "1c-shown"}, smallPNG(t, 30)); err != nil {
		t.Fatal(err)
	}
	s.ctx = context.Background()
	if err := s.m.SetTaskPaused(strconv.FormatInt(task, 10), true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.QueueTaskArchive(task); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	left, err := s.m.traffic.HostsOf(t.Context(), []string{"1a-named", "1b-free", "1c-shown"})
	if err != nil || left["named.example.com"] != 1 || left["shown.example.com"] != 1 || left["free.example.com"] != 0 {
		t.Fatalf("%v %v", left, err)
	}
}
