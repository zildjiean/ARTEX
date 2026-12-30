package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// requestOfAStep is a finding with bound traffic, and another request of its host. All but
// the bound one are due.
func (f *agingFixture) requestOfAStep() (finding int64, request string) {
	task := f.task("old", 60)
	f.subdomain("old.example.com", task)
	f.capture("old.example.com", 6, 60)
	ids := f.exchanges("old.example.com")
	finding = f.finding(task, `[]`)
	f.bind(finding, ids[1])
	f.on()
	return finding, ids[0]
}

// A step that is stored just before the deletion keeps its request.
func TestAStepBeforeTheDeletionKeepsItsRequest(t *testing.T) {
	f := newAgingFixture(t)
	finding, request := f.requestOfAStep()
	saved := false
	f.after("delete", 1, func() {
		saved = true
		if err := f.pg.SaveOperatorFindingSteps(context.Background(), finding, 0, []db.FindingStep{{Action: "Open", TrafficID: request}}); err != nil {
			t.Error(err)
		}
	})
	last := f.run()
	if left := f.exchanges("old.example.com"); !saved || last.Error || !slices.Contains(left, request) {
		t.Fatalf("saved %v, %+v, left %v", saved, last, left)
	}
}

// A step can name the only copy of a request. While a clean-up is in the middle of
// deleting it, the step waits, like a binding: it was stored, and the request that it
// had just named was gone.
func TestStepsWaitForARunningCleanUp(t *testing.T) {
	f := newAgingFixture(t)
	finding, request := f.requestOfAStep()
	// Deleting the request takes a while.
	for _, q := range []string{
		`CREATE VIEW slow AS WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<4000000) SELECT count(*) AS x FROM n`,
		`CREATE TRIGGER slow_delete BEFORE DELETE ON exchanges WHEN OLD.id='` + request + `' BEGIN SELECT x FROM slow; END`,
	} {
		if _, err := f.tr.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	there := func() bool {
		ok, err := f.tr.ExchangeExists(context.Background(), request)
		if err != nil {
			t.Error(err)
		}
		return ok
	}
	deleting := make(chan struct{})
	f.after("delete", 1, func() { close(deleting) })
	done := make(chan agingLastRun, 1)
	go func() { done <- f.run() }()
	<-deleting
	for locks, n := 0, 0; locks == 0; n++ {
		if err := f.pg.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&locks); err != nil || n > 2000 {
			t.Fatal("the clean-up did not come to the deletion", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // it has looked at the steps
	if !there() {
		t.Fatal("the deletion was over too early for this test")
	}
	if err := f.pg.SaveOperatorFindingSteps(context.Background(), finding, 0, []db.FindingStep{{Action: "Open", TrafficID: request}}); err != nil {
		t.Fatal(err)
	}
	kept := there()
	if last := <-done; last.Deleted != 5 || last.Error {
		t.Errorf("%+v", last)
	}
	if kept && !there() {
		t.Error("the step was stored in the middle of the deletion of its request")
	}
}

// The request of a picture can go before the picture comes. The picture is kept, and
// the finding says that the request is gone.
func TestAPictureWhoseRequestIsGone(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	if err := s.m.traffic.RecordExternal(traffic.ExternalExchange{Method: "GET", URL: "https://shop.example.com/orders/1"}); err != nil {
		t.Fatal(err)
	}
	var there string
	if err := s.m.traffic.DB().QueryRow(`SELECT id FROM exchanges WHERE url='https://shop.example.com/orders/1'`).Scan(&there); err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	for _, id := range []string{there, "gone", ""} {
		if _, err := s.evidenceStore().SavePicture(t.Context(), db.FindingPicture{FindingID: &f.FindingID, Source: db.PictureByServer, TrafficID: id}, smallPNG(t, 60)); err != nil {
			t.Fatal(err)
		}
	}
	w := req("GET", fmt.Sprintf("/api/exploration/findings/%d/steps", f.FindingID), "")
	var out findingStepsDTO
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Pictures) != 3 {
		t.Fatal(w.Code, w.Body, err)
	}
	for _, p := range out.Pictures {
		if got := slices.Contains(p.Warnings, pictureRequestGone); got != (p.TrafficID == "gone") {
			t.Errorf("request %q: %v", p.TrafficID, p.Warnings)
		}
	}
}
