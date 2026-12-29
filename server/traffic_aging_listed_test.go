package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

// later lets the given time pass for the list, by both measures.
func (f *agingFixture) later(d time.Duration) {
	f.t.Helper()
	f.running(d)
	f.exec(`UPDATE traffic_aging_listed SET listed_at=listed_at-make_interval(secs=>$1)`, d.Seconds())
}

// running lets ARTEX have run for longer.
func (f *agingFixture) running(d time.Duration) {
	f.t.Helper()
	a := f.s.aging
	a.awakeMu.Lock()
	a.awakeAt = a.awakeAt.Add(-d)
	a.awakeMu.Unlock()
	if _, err := a.awake(); err != nil {
		f.t.Fatal(err)
	}
}

func (f *agingFixture) listed() (hosts []string) {
	f.t.Helper()
	all, err := f.pg.TrafficAgingListed(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	for _, h := range all {
		hosts = append(hosts, h.Host)
	}
	return hosts
}

// What becomes deletable is listed by one run and deleted by a later one, and nothing makes
// the time between them shorter.
func TestTrafficAgingListsFirst(t *testing.T) {
	const almost = agingWait - time.Minute
	for name, c := range map[string]struct {
		between func(f *agingFixture, task int64)
		deleted bool
		listed  bool // after the second run
	}{
		"20 hours":      {func(f *agingFixture, _ int64) { f.later(agingWait) }, true, false},
		"a minute less": {func(f *agingFixture, _ int64) { f.later(almost) }, false, true},
		"only the clock": {func(f *agingFixture, _ int64) {
			f.exec(`UPDATE traffic_aging_listed SET listed_at=now()-interval '9 days'`)
		}, false, true},
		"only the uptime": {func(f *agingFixture, _ int64) { f.running(9 * agingWait) }, false, true},
		"restart": {func(f *agingFixture, _ int64) {
			f.later(almost)
			f.restart()
		}, false, true},
		"restart, then the rest": {func(f *agingFixture, _ int64) {
			f.later(almost)
			f.restart()
			f.later(time.Minute)
		}, true, false},
		"the running time is lost": {func(f *agingFixture, _ int64) {
			f.later(agingWait)
			f.exec(`DELETE FROM settings WHERE key=$1`, settingAgingAwake)
		}, false, true},
		"listed in the future": {func(f *agingFixture, _ int64) {
			f.later(agingWait)
			f.exec(`UPDATE traffic_aging_listed SET listed_at=now()+interval '1 day'`)
		}, false, true},
		"off and on": {func(f *agingFixture, _ int64) {
			f.later(agingWait)
			f.put(`"enabled":false`, 200)
			f.on()
		}, false, true},
		"other days": {func(f *agingFixture, _ int64) {
			f.later(agingWait)
			f.call(f.s.previewTrafficAging, "POST", `{"delete_days":40}`, 202)
			f.idle()
			var r agingReport
			if ok, err := f.s.aging.load(settingAgingReport, &r); err != nil || !ok {
				f.t.Fatal(ok, err)
			}
			f.put(fmt.Sprintf(`"enabled":true,"delete_days":40,"report_id":%q`, r.ID), 200)
		}, false, true},
		"another window": {func(f *agingFixture, _ int64) {
			f.later(agingWait)
			f.put(fmt.Sprintf(`"enabled":true,"to":"05:00","report_id":%q`, f.preview().ID), 200)
		}, true, false},
		"clock jump": {func(f *agingFixture, _ int64) {
			f.later(agingWait)
			if err := f.s.aging.save(settingAgingClock, agingClock{Seen: time.Now().Add(-48 * time.Hour).Unix()}); err != nil {
				f.t.Fatal(err)
			}
			f.run()
			f.preview()
		}, false, true},
		"archive restored": {func(f *agingFixture, task int64) {
			f.later(agingWait)
			if err := f.pg.RestartTrafficAging(task); err != nil {
				f.t.Fatal(err)
			}
			f.exec(`UPDATE traffic_aging_restarts SET restarted_at=now()-interval '40 days'`)
		}, false, true},
		"used again": {func(f *agingFixture, task int64) {
			f.later(agingWait)
			f.exec(`UPDATE tasks SET completed_at=completed_at+interval '1 minute' WHERE id=$1`, task)
		}, false, true},
		"held in between": {func(f *agingFixture, _ int64) {
			f.later(agingWait)
			id := f.task("next", -1)
			f.run()
			f.exec(`UPDATE tasks SET deleted_at=now()-interval '50 days', name='', description='', goal='' WHERE id=$1`, id)
		}, false, true},
		"held now": {func(f *agingFixture, _ int64) {
			f.later(agingWait)
			f.task("next", -1)
		}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newAgingFixture(t)
			f.s.aging.wait = agingWait
			task := f.task("old", 60)
			f.subdomain("old.example.com", task)
			f.capture("old.example.com", 3, 60)
			f.on()
			if last := f.run(); last.Deleted != 0 || last.Listed != 1 || !last.Complete || !slices.Equal(f.listed(), []string{"old.example.com"}) {
				t.Fatalf("first run: %+v, listed %v", last, f.listed())
			}
			c.between(f, task)
			last := f.run()
			if last.Deleted != map[bool]int64{true: 3}[c.deleted] || last.Error || len(f.listed()) != map[bool]int{true: 1}[c.listed] {
				t.Fatalf("second run: %+v, listed %v", last, f.listed())
			}
		})
	}
}

// restart is what a new process knows.
func (f *agingFixture) restart() {
	a := newTrafficAging(f.pg, f.s.aging.store)
	a.grace = 0
	f.s.aging = a
}

// The evidence that stays on a host does not list it every night.
func TestTrafficAgingListsNoEvidence(t *testing.T) {
	f := newAgingFixture(t)
	task := f.task("old", 60)
	f.subdomain("old.example.com", task)
	f.capture("old.example.com", 3, 60)
	f.bind(f.finding(task, `[]`), f.exchanges("old.example.com")[0])
	f.on()
	if last := f.run(); last.Deleted != 2 || last.Listed != 1 {
		t.Fatalf("%+v", last)
	}
	if last := f.run(); last.Listed != 0 || len(f.listed()) != 0 {
		t.Fatalf("%+v, listed %v", last, f.listed())
	}
}

// The dry run says what waits only for a person, the page and the table what is listed.
func TestTrafficAgingBlocked(t *testing.T) {
	f := newAgingFixture(t)
	f.s.aging.wait = agingWait
	old := f.task("old", 60)
	f.subdomain("old.example.com", old)
	f.subdomain("held.example.org", old)
	f.subdomain("recent.example.com", f.task("recent", 10))
	blocker := f.task("blocker", -1)
	f.capture("old.example.com", 3, 60)
	f.capture("held.example.org", 4, 60)
	f.capture("recent.example.com", 5, 10)
	f.bind(f.finding(old, `[]`), f.exchanges("old.example.com")[0])
	f.exec(`INSERT INTO conversations(agent_key,title,updated_at) VALUES('x','held.example.org',now())`)
	rep := f.preview()
	if rep.BlockedHosts != 1 || rep.BlockedRequests != 2 || rep.Hosts[agingDelete] != 0 || !slices.Equal(rep.Unscoped, []int64{blocker}) {
		t.Fatalf("%+v", rep)
	}
	f.on()
	f.exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','example.net','manual')`, blocker)
	if last := f.run(); last.Deleted != 0 || last.Listed != 1 {
		t.Fatalf("%+v", last)
	}
	got := f.call(f.s.getTrafficAging, "GET", "", 200)
	if l := got["listed"].(map[string]any); l["hosts"] != 1.0 || l["requests"] != 2.0 || l["wait_hours"] != 20.0 {
		t.Fatal(l)
	}
	for _, r := range f.preview().Rows {
		if (r.Listed != 0) != (r.Host == "old.example.com") || r.Blocked {
			t.Errorf("%+v", r)
		}
	}
}

func TestTrafficAgingSettings(t *testing.T) {
	f := newAgingFixture(t)
	f.on()
	is := func(want bool) agingConfig {
		t.Helper()
		c, err := f.s.aging.config()
		if err != nil || c.Enabled != want {
			t.Fatal(c, err)
		}
		return c
	}
	stale := is(true)
	page := func(c agingConfig, enabled bool, more string) string {
		return fmt.Sprintf(`{"version":%d,"enabled":%v,"report_id":%q%s}`, c.Version, enabled, f.preview().ID, more)
	}
	// Off always works, and changes nothing else.
	for _, body := range []string{`{"enabled":false}`, `{"enabled":false,"delete_days":0,"to":"","pack_days":3}`} {
		f.on()
		before := is(true)
		f.call(f.s.putTrafficAging, "PUT", body, 200)
		if c := is(false); c.DeleteDays != before.DeleteDays || c.PackDays != before.PackDays || c.To != before.To || c.Version <= before.Version {
			t.Fatalf("%+v, was %+v", c, before)
		}
	}
	f.call(f.s.putTrafficAging, "PUT", `{"enabled":false}`, 200) // again
	// A page from before it was switched on saves its form, which says off: it never showed the
	// switch on, so it must not switch it off.
	old := is(false)
	f.on()
	now := is(true)
	f.call(f.s.putTrafficAging, "PUT", page(old, false, `,"to":"05:00"`), 409)
	if c := is(true); c != now {
		t.Fatalf("%+v, was %+v", c, now)
	}
	f.call(f.s.putTrafficAging, "PUT", page(now, false, ``), 200)
	is(false)
	// A page from before that cannot switch it on again, nor change anything.
	f.call(f.s.putTrafficAging, "PUT", page(stale, true, `,"to":"05:00"`), 409)
	f.call(f.s.putTrafficAging, "PUT", page(stale, false, `,"to":"05:00"`), 409)
	f.call(f.s.putTrafficAging, "PUT", fmt.Sprintf(`{"enabled":true,"report_id":%q}`, f.preview().ID), 409)
	if c := is(false); c.To != stale.To {
		t.Fatal(c)
	}
	f.call(f.s.putTrafficAging, "PUT", page(is(false), true, `,"to":"05:00"`), 200)
	if c := is(true); c.To != "05:00" {
		t.Fatal(c)
	}
}

// The page asks often during a run; it gets the report only once.
func TestTrafficAgingReportOnce(t *testing.T) {
	f := newAgingFixture(t)
	id := f.preview().ID
	for have, want := range map[string]bool{"": false, "x": false, id: true} {
		w := httptest.NewRecorder()
		f.s.getTrafficAging(w, httptest.NewRequest("GET", "/api/traffic/aging?have="+have, nil))
		var s map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		if s["same_report"] != want || (s["report"] == nil) != want {
			t.Errorf("%q: %v", have, s)
		}
	}
}

// The page says how long the work takes, in nights of the window that is set, and whether
// the disk has room for it.
func TestTrafficAgingSaysHowLong(t *testing.T) {
	for _, c := range []struct {
		from, to        string
		seconds, nights int64
	}{{"02:00", "06:00", 0, 0}, {"02:00", "06:00", 1, 1}, {"02:00", "06:00", 4 * 3600, 1}, {"02:00", "06:00", 4*3600 + 1, 2}, {"23:00", "01:00", 5 * 3600, 3}} {
		if n := (agingConfig{From: c.from, To: c.to}).nights(c.seconds); n != c.nights {
			t.Errorf("%+v: %d nights", c, n)
		}
	}
	f := newAgingFixture(t)
	f.subdomain("old.example.com", f.task("old", 60))
	f.capture("old.example.com", 5, 60)
	f.capture("stranger.example.org", 5, 60)
	rep := f.preview()
	if rep.Work.Seconds <= 0 || rep.Nights != 1 || rep.Work.Measured || rep.TempBytes <= 0 || rep.Reserve != agingMinFree || rep.NoRoom != (rep.File.DiskFree-rep.TempBytes < agingMinFree) {
		t.Fatalf("%+v", rep)
	}
	f.on()
	last := f.run()
	if !last.Complete || last.Nights != 0 || last.Progress.Seconds != 0 {
		t.Fatalf("%+v", last)
	}
	if rep = f.preview(); rep.TempBytes != 0 && rep.Work.Seconds > 0 && rep.Nights == 0 {
		t.Fatalf("%+v", rep)
	}
}

// PostgreSQL compiles none of the queries of a plan, that takes longer than running them.
func TestTrafficAgingFactsWithoutJIT(t *testing.T) {
	f := newAgingFixture(t)
	tx, err := f.pg.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // reads only
	var jit string
	if _, err := tx.Exec(`SET LOCAL jit = on`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.TrafficAgingMark(context.Background(), tx, false); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(`SHOW jit`).Scan(&jit); err != nil || jit != "off" {
		t.Fatalf("jit is %s, %v", jit, err)
	}
}
