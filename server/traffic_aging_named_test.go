package server

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A step or a picture names a request at any moment of a running clean-up: what was there
// when it was stored stays. It is stored either before the batch is checked for the last
// time, and then the request is kept, or after the batch is gone.
func TestTrafficAgingKeepsWhatIsNamedMeanwhile(t *testing.T) {
	ctx := context.Background()
	picture := func(f *agingFixture, finding, task *int64, id string) error {
		return f.pg.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
			_, err := db.InsertPictureTx(ctx, tx, db.FindingPicture{FindingID: finding, TaskID: task, Source: db.PictureByServer,
				SHA256: strings.Repeat("a", 64), Mime: "image/png", Size: 1, Width: 1, Height: 1, URL: "https://old.example.com/1", TrafficID: id})
			return err
		})
	}
	for name, save := range map[string]func(f *agingFixture, finding, task int64, id string) error{
		"step of a person": func(f *agingFixture, finding, _ int64, id string) error {
			return f.pg.SaveOperatorFindingSteps(ctx, finding, 0, []db.FindingStep{{Action: "Open", TrafficID: id}})
		},
		"step of an agent": func(f *agingFixture, finding, _ int64, id string) error {
			_, err := f.pg.SaveAgentFindingSteps(ctx, finding, []db.FindingStep{{Action: "Open", TrafficID: id}})
			return err
		},
		"picture of a finding": func(f *agingFixture, finding, _ int64, id string) error { return picture(f, &finding, nil, id) },
		"picture of a task":    func(f *agingFixture, _, task int64, id string) error { return picture(f, nil, &task, id) },
	} {
		for _, at := range []string{"planned", "checking", "checked", "waiting for the recorder"} {
			t.Run(name+", "+at, func(t *testing.T) {
				t.Parallel()
				f := busyFixture(t, 160)
				task := f.id(`SELECT id FROM tasks WHERE name='old'`)
				finding := f.finding(task, `[]`)
				f.bind(finding, f.exchanges("old.example.com")[0]) // without evidence nothing of the host may go
				f.s.aging.reuse = 1 << 20                          // the plan counts for long beside running work
				there := func(id string) (n int) {
					if err := f.tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE id=?`, id).Scan(&n); err != nil {
						t.Error(err)
					}
					return n
				}
				var id string
				stored := -1 // was the request there when the save came back?
				done := make(chan error, 1)
				begin := func() {
					if err := f.tr.DB().QueryRow(`SELECT id FROM exchanges WHERE host='old.example.com' ORDER BY ts,rowid LIMIT 1 OFFSET 1`).Scan(&id); err != nil {
						t.Error(err)
					}
				}
				store := func() {
					err := save(f, finding, task, id)
					stored = there(id)
					done <- err
				}
				step, n := at, 0
				if at == "waiting for the recorder" {
					step = "checked"
				}
				f.s.aging.stepHook = func(s string) {
					if s != step {
						return
					}
					if n++; id != "" || n < 2 && at != "planned" {
						return
					}
					begin()
					switch at {
					case "checked": // the lock of the evidence is held: it has to wait
						go store()
					case "waiting for the recorder":
						go store()
						time.Sleep(2 * agingFreshCheck)
					default:
						store()
					}
				}
				last := f.run()
				if id == "" {
					t.Fatalf("never came to %q, %+v", at, last)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				kept := there(id)
				if last.Error || last.Deleted == 0 || kept != stored || at != "checked" && kept != 1 {
					t.Fatalf("there when stored %d, at the end %d, %+v", stored, kept, last)
				}
				// The next runs keep it too.
				f.s.aging.stepHook = nil
				f.run()
				if there(id) != kept {
					t.Fatal("a later run deleted it")
				}
			})
		}
	}
}
