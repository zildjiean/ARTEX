package server

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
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

// A step can name a request of a host that is no asset of its task.
func TestArchiveKeepsTheRequestsThatStepsName(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	for _, id := range []string{"0a-step", "0b-upper", "0c-nobody"} {
		looseExchange(t, s, id, "elsewhere.example.com")
	}
	if err := s.m.pg.SaveOperatorFindingSteps(t.Context(), f.FindingID, 0, []db.FindingStep{{Action: "open", TrafficID: "0a-step"}, {Action: "read", TrafficID: "0B-UPPER"}, {Action: "look", TrafficID: "unknown"}}); err != nil {
		t.Fatal(err)
	}
	got := archiveLoseRestore(t, s, findingTaskID(t, s, f.FindingID))
	for _, id := range []string{"0a-step", "0b-upper"} {
		if !slices.Contains(got, id) {
			t.Errorf("%s is gone, left are %v", id, got)
		}
	}
	if slices.Contains(got, "0c-nobody") {
		t.Error("the archive took a request that nothing names")
	}
}

// An archive takes the hosts that only its task has out of the store. A request there that
// a step of another task names must stay.
func TestArchiveLeavesWhatStepsOfOtherTasksName(t *testing.T) {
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
	for host, id := range map[string]string{"named.example.com": "1a-named", "free.example.com": "1b-free"} {
		looseExchange(t, s, id, host)
		if _, err := s.m.pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "http://" + host + "/", TaskID: task}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.m.pg.SaveOperatorFindingSteps(t.Context(), x.FindingID, 0, []db.FindingStep{{Action: "open", TrafficID: "1a-named"}}); err != nil {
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
	left, err := s.m.traffic.HostsOf(t.Context(), []string{"1a-named", "1b-free"})
	if err != nil || left["named.example.com"] != 1 || left["free.example.com"] != 0 {
		t.Fatalf("%v %v", left, err)
	}
}
