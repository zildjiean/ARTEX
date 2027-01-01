package server

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Aging of captured traffic: some days after a task is done its traffic is compressed
// and leaves the full-text index, later it is deleted. The rules are in
// traffic_aging_plan.go, the work on the store in traffic/aging.go. This file has the
// settings, the dry run, the daily run and the API. It is off until a person switches
// it on, which needs a dry run with the same numbers of days.

const (
	settingAging       = "traffic_aging"
	settingAgingReport = "traffic_aging_report"
	settingAgingRun    = "traffic_aging_last_run"
	// settingAgingChecked says for which days and rules a person has seen a dry run.
	settingAgingChecked = "traffic_aging_checked"
	settingAgingClock   = "traffic_aging_clock"
	settingAgingAwake   = "traffic_aging_awake"

	// agingRules is the version of the rules for deletion. A dry run of other rules does not
	// count: raise it with every change after which more or other traffic may be deleted.
	agingRules = 8

	// agingMinFree ends a run on a filesystem with less free space.
	agingMinFree = 5 << 30
	// agingReplan is the oldest plan a run works with.
	agingReplan = 5 * time.Minute
	// agingReportAge is how old a dry run may be when aging is switched on.
	agingReportAge = 24 * time.Hour
	// agingWait is how long a host stays listed before a run deletes it. It only counts while
	// ARTEX runs, so that neither a changed clock nor a restart can shorten it. Less than a
	// day, so that the run of the next night is late enough also after a restart.
	agingWait = 20 * time.Hour
	// agingRetry is the pause after a run that could not finish.
	agingRetry = 15 * time.Minute
	// agingClockGap: when the clock is this far from where it was last seen, it was changed or
	// ARTEX was off for long. Nothing tells the two apart, so a person has to look.
	agingClockGap  = 24 * time.Hour
	agingClockNote = 10 * time.Minute // how often the time is written down
	// agingPatience: after a longer wait for the lock of the evidence everything is read again,
	// and so it is when the whole check of a batch took longer, as with a slow database.
	agingPatience = 2 * time.Second
	// agingFreshCheck is how long a checked batch may wait for the lock of the recorder. After
	// a longer wait it gives the lock back, and everything is checked again: PostgreSQL is
	// never asked with that lock held, or a slow answer would stop the recorder too.
	agingFreshCheck = 100 * time.Millisecond
	// agingMaxWaits is how often in a row one batch may wait too long for a lock.
	agingMaxWaits = 10
	// agingMaxPlans is how many plans of one run may be made because something changed.
	agingMaxPlans = 100
)

// Reasons the server ends a run early, beside those of the store.
const (
	agingStopOff     = "off"
	agingStopWindow  = "window"
	agingStopArchive = "archive"
	agingStopChanges = "changes" // the plan was out of date again and again
	agingStopBusy    = "busy"    // the locks were taken again and again
)

type agingConfig struct {
	Enabled    bool   `json:"enabled"`
	PackDays   int    `json:"pack_days"`
	DeleteDays int    `json:"delete_days"`
	From       string `json:"from"` // daily window, HH:MM in server time
	To         string `json:"to"`
	// Version goes up with every change. A save needs the present one.
	Version int64 `json:"version"`
	// Since is the version with which it was last switched on, or got other days. A run ends
	// when that is no longer the one it began with.
	Since int64 `json:"since"`
}

func defaultAgingConfig() agingConfig {
	return agingConfig{PackDays: 7, DeleteDays: 30, From: "02:00", To: "06:00"}
}

func (c agingConfig) valid() error {
	if c.PackDays < 1 || c.PackDays > 3650 || c.DeleteDays <= c.PackDays || c.DeleteDays > 3650 {
		return errors.New("the days must be between 1 and 3650, and traffic is deleted later than it is compressed")
	}
	for _, v := range []string{c.From, c.To} {
		if t, err := time.Parse("15:04", v); err != nil || t.Format("15:04") != v {
			return errors.New("the time window needs two times as HH:MM")
		}
	}
	if c.From == c.To {
		return errors.New("the time window is empty")
	}
	return nil
}

// open reports whether now is in the daily window, which may cross midnight.
func (c agingConfig) open(now time.Time) bool {
	t := now.Format("15:04")
	if c.From < c.To {
		return c.From <= t && t < c.To
	}
	return t >= c.From || t < c.To
}

// started is when the window that contains now opened.
func (c agingConfig) started(now time.Time) time.Time {
	f, _ := time.Parse("15:04", c.From) // valid by agingConfig.valid
	s := time.Date(now.Year(), now.Month(), now.Day(), f.Hour(), f.Minute(), 0, 0, now.Location())
	if s.After(now) {
		s = s.AddDate(0, 0, -1)
	}
	return s
}

// nights is how many daily windows some work fills.
func (c agingConfig) nights(seconds int64) int64 {
	f, _ := time.Parse("15:04", c.From) // valid by agingConfig.valid
	t, _ := time.Parse("15:04", c.To)
	window := int64(t.Sub(f).Seconds())
	if window < 0 {
		window += 24 * 3600
	}
	return (seconds + window - 1) / window
}

type agingTaskRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// agingRow is one host of the dry run.
type agingRow struct {
	Host       string           `json:"host"`
	Tasks      []agingTaskRef   `json:"tasks"` // at most agingRowRefs
	TaskCount  int              `json:"task_count"`
	Requests   int64            `json:"requests"`
	Bound      int64            `json:"bound"` // exchanges that stay as evidence of a finding
	BytesNow   int64            `json:"bytes_now"`
	BytesAfter int64            `json:"bytes_after"`
	Action     string           `json:"action"`
	Reason     string           `json:"reason"`
	Findings   []int64          `json:"-"`       // that hold it, see agingReport.MarshalJSON
	Holders    []db.AgingHolder `json:"-"`       // unfinished or recent work that names it
	Next       int64            `json:"next"`    // unix seconds, 0 = none
	Blocked    bool             `json:"blocked"` // only what holds back every deletion keeps it
	Listed     int64            `json:"listed"`  // when a run listed it for deletion, unix seconds, 0 = not yet
}

const agingRowRefs = 5

type agingReport struct {
	ID         string            `json:"id"`
	Rules      int               `json:"rules"`
	At         int64             `json:"at"`
	PackDays   int               `json:"pack_days"`
	DeleteDays int               `json:"delete_days"`
	File       traffic.AgingFile `json:"file"`
	FileAfter  int64             `json:"file_after"`
	// TempBytes is what the disk must have free for the new full-text index while the old one
	// is still there, beside Reserve. NoRoom: it has not.
	TempBytes int64 `json:"temp_bytes"`
	Reserve   int64 `json:"reserve"`
	NoRoom    bool  `json:"no_room"`
	// Work is how long all of it takes, Nights the number of daily windows for that.
	Work     traffic.AgingForecast `json:"work"`
	Nights   int64                 `json:"nights"`
	Hosts    map[string]int64      `json:"hosts"`    // per action
	Requests map[string]int64      `json:"requests"` // per action
	Unplaced []int64               `json:"unplaced"`
	Unscoped []int64               `json:"unscoped"` // unfinished tasks that block every deletion
	Unclear  []db.AgingHolder      `json:"unclear"`  // other work that does
	Waiting  []int64               `json:"waiting"`  // the tasks in Unclear that wait for their target
	// What is due and held only by Unscoped, Unclear and Unplaced.
	BlockedHosts    int64      `json:"blocked_hosts"`
	BlockedRequests int64      `json:"blocked_requests"`
	Rows            []agingRow `json:"rows"`
	// Clock says that the server's clock, PostgreSQL's and the traffic contradict each other.
	Clock bool        `json:"clock"`
	Jump  *agingClock `json:"jump"`
}

// In JSON the rows give the number of their list, counted from 1: with thousands of hosts and
// findings the lists would else make it hundreds of megabytes, and most are the same.
type agingReportJSON struct {
	agingReportFields
	Rows         []agingRowJSON     `json:"rows"`
	FindingLists [][]int64          `json:"finding_lists"`
	HolderLists  [][]db.AgingHolder `json:"holder_lists"`
}

type agingReportFields agingReport

type agingRowJSON struct {
	agingRow
	FindingList int `json:"finding_list"` // 0 = none
	HolderList  int `json:"holder_list"`
}

func (r agingReport) MarshalJSON() ([]byte, error) {
	out := agingReportJSON{agingReportFields: agingReportFields(r)}
	findings, holders := map[*int64]int{}, map[*db.AgingHolder]int{}
	for _, row := range r.Rows {
		out.Rows = append(out.Rows, agingRowJSON{row, numberOf(row.Findings, findings, &out.FindingLists), numberOf(row.Holders, holders, &out.HolderLists)})
	}
	return json.Marshal(out)
}

// numberOf finds a list by where it is in memory, see agingLists.
func numberOf[T any](list []T, known map[*T]int, all *[][]T) int {
	if len(list) == 0 {
		return 0
	}
	n, ok := known[&list[0]]
	if !ok || len((*all)[n-1]) != len(list) {
		*all = append(*all, list)
		n = len(*all)
		known[&list[0]] = n
	}
	return n
}

func (r *agingReport) UnmarshalJSON(raw []byte) error {
	in := agingReportJSON{agingReportFields: agingReportFields(*r)}
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	*r = agingReport(in.agingReportFields)
	r.Rows = nil
	for _, row := range in.Rows {
		if n := row.FindingList; n > 0 && n <= len(in.FindingLists) {
			row.Findings = in.FindingLists[n-1]
		}
		if n := row.HolderList; n > 0 && n <= len(in.HolderLists) {
			row.Holders = in.HolderLists[n-1]
		}
		r.Rows = append(r.Rows, row.agingRow)
	}
	return nil
}

// agingChecked is what a person has seen a dry run of.
type agingChecked struct {
	Rules      int `json:"rules"`
	PackDays   int `json:"pack_days"`
	DeleteDays int `json:"delete_days"`
}

func (c agingConfig) checked() agingChecked {
	return agingChecked{agingRules, c.PackDays, c.DeleteDays}
}

// agingClock is when the clock was last looked at, in unix seconds. From and To are set
// after a jump until the next dry run.
type agingClock struct {
	Seen int64 `json:"seen"`
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

type agingLastRun struct {
	Started  int64  `json:"started"`
	Finished int64  `json:"finished"`
	Error    bool   `json:"error"` // the server log has it
	Complete bool   `json:"complete"`
	Hosts    int    `json:"hosts"`
	Reason   string `json:"reason"`
	// Unchecked: nothing was deleted because nobody has seen a dry run.
	Unchecked bool `json:"unchecked"`
	Listed    int  `json:"listed"` // hosts that this run listed for deletion
	// Held are hosts past the last limit that unfinished tasks keep, HeldBy the first of these
	// tasks. Such a run did all it could, but it is not complete.
	Held        int     `json:"held"`
	HeldBy      []int64 `json:"held_by"`
	HeldByCount int     `json:"held_by_count"`
	// Nights is how many more daily windows the rest takes.
	Nights int64 `json:"nights"`
	traffic.AgingResult
}

// ended says that the run did not stop early, so that the next one is due tomorrow.
func (r agingLastRun) ended() bool { return !r.Error && r.Stopped == "" && r.Finished != 0 }

const agingHeldRefs = 20

type trafficAging struct {
	pg    *db.DB
	store func() *traffic.Traffic
	now   func() time.Time
	// phaseHook is called when a run enters a phase. For tests.
	phaseHook func(string)
	// batchHook is called before each batch. For tests.
	batchHook func()
	// stepHook is called when a plan is made ("planned"), before what it was made of is
	// compared for a deletion ("checking"), and when that holds and nothing is deleted yet
	// ("checked"). For tests.
	stepHook func(string)
	grace    time.Duration
	// reuse is how long a plan counts while running work writes, as a multiple of the time
	// it took. With 1 a run beside a busy task spends about half of its time on plans,
	// however long one takes, instead of making one for every batch.
	reuse  int
	plans  int // of the present run
	listed int
	held   agingPlan     // only Held and HeldBy, of the last plan of the run
	wait   time.Duration // agingWait
	// maxPlans is agingMaxPlans.
	maxPlans int
	// patience is agingPatience.
	patience time.Duration
	// hold is traffic.AgingOptions.Hold.
	hold time.Duration

	awakeMu sync.Mutex
	awakeAt time.Time  // up to when awake has counted
	putMu   sync.Mutex // held while the settings change

	mu      sync.Mutex
	busy    string // "", "preview" or "run"
	manual  bool   // the run does not end with the daily window
	at      traffic.AgingProgress
	failed  string // why the last dry run failed
	waitTil time.Time
	ctx     context.Context
}

func newTrafficAging(pg *db.DB, store func() *traffic.Traffic) *trafficAging {
	return &trafficAging{pg: pg, store: store, now: func() time.Time { return time.Now().Round(0) }, grace: traffic.AgingGrace, reuse: 1, wait: agingWait, patience: agingPatience, maxPlans: agingMaxPlans, awakeAt: time.Now(), ctx: context.Background()}
}

func (a *trafficAging) load(key string, into any) (bool, error) {
	raw, ok, err := a.pg.GetSetting(key)
	if err != nil || !ok || raw == "" {
		return false, err
	}
	return true, json.Unmarshal([]byte(raw), into)
}

func (a *trafficAging) save(key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return a.pg.SetSetting(key, string(raw))
}

// config falls back to "off" for a value it cannot read or that makes no sense.
func (a *trafficAging) config() (agingConfig, error) {
	c := defaultAgingConfig()
	if _, err := a.load(settingAging, &c); err != nil {
		return defaultAgingConfig(), err
	}
	if err := c.valid(); err != nil {
		return defaultAgingConfig(), nil
	}
	return c, nil
}

func (a *trafficAging) begin(what string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.busy != "" {
		return false
	}
	a.busy, a.at = what, traffic.AgingProgress{}
	return true
}

func (a *trafficAging) end() {
	a.mu.Lock()
	a.busy, a.at = "", traffic.AgingProgress{}
	a.mu.Unlock()
}

func (a *trafficAging) setProgress(p traffic.AgingProgress) {
	a.mu.Lock()
	entered := a.at.Step != p.Step
	a.at = p
	a.mu.Unlock()
	if entered && a.phaseHook != nil {
		a.phaseHook(p.Step)
	}
}

// loop starts the daily run. A run that was stopped, by the end of the window or
// anything else, goes on in the next minutes or the next night.
func (a *trafficAging) loop(ctx context.Context) {
	a.mu.Lock()
	a.ctx = ctx
	a.mu.Unlock()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			_, _ = a.awake()
			return
		case <-tick.C:
			a.awakeMu.Lock()
			since := time.Since(a.awakeAt)
			a.awakeMu.Unlock()
			if since > agingClockNote {
				if _, err := a.awake(); err != nil {
					slog.Error("[traffic] could not note the running time for aging", "err", err)
				}
			}
			if err := a.watchClock(); err != nil {
				slog.Error("[traffic] could not note the time for aging", "err", err)
				continue
			}
			if a.due() {
				a.run(ctx, false)
			}
		}
	}
}

func (a *trafficAging) due() bool {
	cfg, err := a.config()
	now := a.now()
	if err != nil || !cfg.Enabled || !cfg.open(now) || a.store() == nil {
		return false
	}
	a.mu.Lock()
	wait := now.Before(a.waitTil)
	a.mu.Unlock()
	if wait {
		return false
	}
	var last agingLastRun
	if _, err := a.load(settingAgingRun, &last); err != nil {
		return false
	}
	return !last.ended() || time.Unix(last.Started, 0).Before(cfg.started(now))
}

// watchClock notes the time now and then. After a jump the last dry run no longer counts:
// with a wrong clock everything looks old.
func (a *trafficAging) watchClock() error {
	var c agingClock
	if _, err := a.load(settingAgingClock, &c); err != nil {
		return err
	}
	now := a.now()
	moved := now.Sub(time.Unix(c.Seen, 0))
	switch {
	case c.Seen == 0 || moved > agingClockNote && moved <= agingClockGap:
	case moved > agingClockGap || moved < -agingClockSlack:
		if err := a.save(settingAgingChecked, agingChecked{}); err != nil {
			return err
		}
		c.From, c.To = c.Seen, now.Unix()
		slog.Warn("[traffic] the clock jumped or ARTEX was off for long: aging deletes nothing before a new dry run", "from", c.From, "to", c.To)
	default:
		return nil
	}
	c.Seen = now.Unix()
	return a.save(settingAgingClock, c)
}

// awake is for how long ARTEX has been running in all, by a clock that nobody can set. A
// crash loses at most agingClockNote of it, which only makes a wait longer.
func (a *trafficAging) awake() (time.Duration, error) {
	a.awakeMu.Lock()
	defer a.awakeMu.Unlock()
	var total time.Duration
	if _, err := a.load(settingAgingAwake, &total); err != nil {
		return 0, err
	}
	now := time.Now()
	total += now.Sub(a.awakeAt)
	if err := a.save(settingAgingAwake, total); err != nil {
		return 0, err
	}
	a.awakeAt = now
	return total, nil
}

// list writes down what the plan would delete and returns the hosts that an earlier run
// listed long enough ago. Nobody is surprised by a deletion then: whatever made a host
// deletable, a finished task or a scope, it can be seen on the page and in the log first.
func (a *trafficAging) list(ctx context.Context, tr *traffic.Traffic, plan agingPlan) (map[string]bool, error) {
	if plan.Unchecked {
		return nil, a.pg.UnlistTrafficAging(ctx)
	}
	awake, err := a.awake()
	if err != nil {
		return nil, err
	}
	bound, err := tr.HostsOf(ctx, slices.Collect(maps.Keys(plan.Bound)))
	if err != nil {
		return nil, err
	}
	var due []db.AgingListed
	for _, h := range plan.Hosts {
		if h.Action == agingDelete && h.Requests > bound[h.Host] {
			due = append(due, db.AgingListed{Host: h.Host, Requests: h.Requests - bound[h.Host], Since: h.Since.UnixMilli()})
		}
	}
	all, added, err := a.pg.ListTrafficAging(ctx, due, awake, a.wait)
	if err != nil {
		return nil, err
	}
	a.listed = len(added)
	slices.Sort(added)
	for part := range slices.Chunk(added, 100) {
		slog.Info("[traffic] listed for deletion by the first run after the wait", "wait", a.wait, "hosts", part)
	}
	ripe := map[string]bool{}
	for _, h := range all {
		if h.Ripe {
			ripe[h.Host] = true
		}
	}
	return ripe, nil
}

func (a *trafficAging) checked(cfg agingConfig) (bool, error) {
	var c agingChecked
	_, err := a.load(settingAgingChecked, &c)
	return err == nil && c == cfg.checked(), err
}

func (a *trafficAging) plan(ctx context.Context, tr *traffic.Traffic, cfg agingConfig) (agingPlan, db.AgingFacts, error) {
	const day = 24 * time.Hour
	if err := a.watchClock(); err != nil {
		return agingPlan{}, db.AgingFacts{}, err
	}
	checked, err := a.checked(cfg)
	if err != nil {
		return agingPlan{}, db.AgingFacts{}, err
	}
	keep := time.Duration(cfg.DeleteDays) * day
	facts, err := a.pg.TrafficAgingFacts(ctx, a.now().Add(-keep))
	if err != nil {
		return agingPlan{}, facts, err
	}
	hosts, err := tr.AgingHosts(ctx)
	if err != nil {
		return agingPlan{}, facts, err
	}
	plan := planTrafficAging(facts, hosts, time.Duration(cfg.PackDays)*day, keep, a.now())
	plan.Unchecked = !checked
	return plan, facts, nil
}

// agingHeldByTask lists the recorded hosts that the archive of a task needs beside the
// given ones: those it holds with a finding, those that an unfinished task names, and other
// spellings of all of them.
func agingHeldByTask(ctx context.Context, pg *db.DB, tr *traffic.Traffic, task int64, known []string) ([]string, error) {
	keep := time.Duration(defaultAgingConfig().DeleteDays) * 24 * time.Hour
	now := time.Now()
	facts, err := pg.TrafficAgingFacts(ctx, now.Add(-keep))
	if err != nil {
		return nil, err
	}
	recorded, err := tr.AgingHosts(ctx)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, h := range known {
		want[normalAgingHost(h)] = true
	}
	open := slices.ContainsFunc(facts.Tasks, func(t db.AgingTask) bool { return t.ID == task && !t.Done })
	var out []string
	for _, h := range planTrafficAging(facts, recorded, 0, keep, now).Hosts {
		if want[normalAgingHost(h.Host)] ||
			slices.ContainsFunc(h.Findings, func(f int64) bool { return facts.FindingTask[f] == task }) ||
			open && slices.Contains(h.Holders, db.AgingHolder{Kind: "task", ID: task}) {
			out = append(out, h.Host)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (a *trafficAging) step(s string) {
	if a.stepHook != nil {
		a.stepHook(s)
	}
}

// run does one run and records it. manual runs ignore the daily window.
func (a *trafficAging) run(ctx context.Context, manual bool) {
	if !a.begin("run") {
		return
	}
	defer a.end()
	tr := a.store()
	if tr == nil {
		return
	}
	started := a.now()
	a.mu.Lock()
	a.manual = manual
	a.mu.Unlock()
	a.plans, a.listed, a.held = 0, 0, agingPlan{}
	res, hosts, unchecked, err := a.work(ctx, tr, manual)
	last := agingLastRun{Started: started.Unix(), Finished: a.now().Unix(), Hosts: hosts, Unchecked: unchecked, Listed: a.listed, AgingResult: res, Error: err != nil, Complete: err == nil && res.Stopped == "" && a.held.Held == 0,
		Held: a.held.Held, HeldBy: a.held.HeldBy[:min(len(a.held.HeldBy), agingHeldRefs)], HeldByCount: len(a.held.HeldBy)}
	if cfg, err := a.config(); err == nil {
		last.Nights = cfg.nights(res.Progress.Seconds)
	}
	if err != nil {
		// The error may carry the text of an SQL error, never a host.
		slog.Error("[traffic] aging run failed", "err", err)
	}
	if !last.ended() {
		a.mu.Lock()
		a.waitTil = a.now().Add(agingRetry)
		a.mu.Unlock()
	}
	slog.Info("[traffic] aging run", "complete", last.Complete, "stopped", res.Stopped, "hosts", hosts, "plans", a.plans, "listed", a.listed, "held_by_tasks", last.Held, "tasks", last.HeldBy, "needs_dry_run", unchecked,
		"compressed", res.Packed, "skipped", res.Skipped, "raw_bytes", res.RawBytes, "packed_bytes", res.PackedBytes,
		"reindexed", res.Reindexed, "step", res.Progress.Step, "step_done", res.Progress.Done, "step_total", res.Progress.Total, "seconds_left", res.Progress.Seconds, "nights_left", last.Nights, "deleted", res.Deleted, "kept_as_evidence", res.KeptBound,
		"file_before", res.FileBefore, "file_after", res.FileAfter, "longest_lock_ms", res.LongestMS,
		"seconds", int(a.now().Sub(started).Seconds()))
	// At a clean stop PostgreSQL may be closed already. The next start then makes a new run.
	if err := a.save(settingAgingRun, last); err != nil && ctx.Err() == nil {
		slog.Error("[traffic] could not record the aging run", "err", err)
	}
}

func (a *trafficAging) work(ctx context.Context, tr *traffic.Traffic, manual bool) (res traffic.AgingResult, hosts int, unchecked bool, err error) {
	cfg, err := a.config()
	if err != nil {
		return res, 0, false, err
	}
	var plan agingPlan
	var goodFor time.Time
	// refresh replaces the plan; until it succeeds nothing is allowed.
	refresh := func() error {
		start := time.Now()
		plan = agingPlan{} // a plan for many hosts is large, so there is never room for two
		next, _, err := a.plan(ctx, tr, cfg)
		if err != nil {
			return err
		}
		plan = next
		a.held = agingPlan{Held: next.Held, HeldBy: next.HeldBy}
		a.plans++
		goodFor = time.Now().Add(time.Duration(a.reuse) * time.Since(start))
		a.step("planned")
		return nil
	}
	if err := refresh(); err != nil {
		return res, 0, false, err
	}
	if plan.Archiving {
		res.Stopped = agingStopArchive
		return res, 0, false, nil
	}
	ripe, err := a.list(ctx, tr, plan)
	if err != nil {
		return res, 0, false, err
	}
	targets := plan.targets(ripe)

	var checked time.Time
	why := ""
	stop := func() string {
		if now := time.Now(); now.Sub(checked) > 2*time.Second {
			checked = now
			now, err := a.config()
			switch {
			case err != nil || !now.Enabled || now.Since != cfg.Since || now.PackDays != cfg.PackDays || now.DeleteDays != cfg.DeleteDays:
				why = agingStopOff
			case !manual && !now.open(a.now()):
				why = agingStopWindow
			}
		}
		return why
	}
	var planErr error
	// changed makes a new plan because people or evidence changed something. Too many of them end the
	// run, which would do little but plan.
	forced := 0
	changed := func() error {
		if forced++; forced > a.maxPlans {
			why = agingStopChanges
			return nil
		}
		return refresh()
	}
	old := func() bool { return a.now().Sub(plan.At).Abs() > agingReplan }
	// allowed is asked before each batch of the compression: a task may have been resumed.
	allowed := func(t traffic.AgingTarget) bool {
		if a.batchHook != nil {
			a.batchHook()
		}
		mark, err := a.pg.TrafficAgingMark(ctx, nil, false)
		if err == nil && old() {
			err = refresh()
		} else if err == nil && mark.Rules != plan.Mark.Rules {
			err = changed()
		}
		planErr = err
		return err == nil && why == "" && plan.allows(t)
	}
	remove := func(t traffic.AgingTarget, _ []string, do func(map[string]bool, func() (bool, error)) error) error {
		if a.batchHook != nil {
			a.batchHook()
		}
		fresh := old()
		if fresh {
			if err := refresh(); err != nil {
				return err
			}
		}
		for tries, waits := 0, 0; tries < 5; {
			began := time.Now()
			if checked = (time.Time{}); stop() != "" {
				return nil
			}
			stale, held, late := false, false, false
			remake := refresh
			a.step("checking")
			// Read before the lock, which running tasks need too, and it reads large tables.
			work, err := a.pg.TrafficAgingMark(ctx, nil, true)
			if err != nil {
				return err
			}
			asked := time.Now()
			// The lock keeps findings, bindings and evidence as they are meanwhile.
			err = a.pg.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
				if late = time.Since(asked) > a.patience; late {
					return nil
				}
				mark, err := a.pg.TrafficAgingMark(ctx, tx, false)
				if err != nil {
					return err
				}
				// What people decide counts at once. Running tasks write all the time: what they
				// change counts with the next plan, which is due as soon as this one was used for
				// as long as it took. One made for this batch is good in any case.
				stale = !fresh && work.Work != plan.Mark.Work && time.Now().After(goodFor)
				if mark.Rules != plan.Mark.Rules {
					stale, remake = true, changed
				}
				if held = !stale && !plan.allows(t); stale || held {
					return nil
				}
				asked := time.Now()
				a.step("checked")
				return do(plan.Bound, func() (bool, error) {
					// The recorder no longer writes, but it may have kept the lock for long.
					newest, imported, err := tr.NewestOfHost(ctx, t.Host)
					if err != nil || newest > t.UpTo || imported != plan.Hosts[t.Host].Imported {
						return false, err // new traffic: the days start again
					}
					late = time.Since(asked) > agingFreshCheck || time.Since(began) > a.patience
					return !late, nil
				})
			})
			if err == nil && held {
				return a.pg.UnlistTrafficAging(ctx, t.Host) // it waits anew
			}
			if err == nil && late {
				// Much may have happened during the wait, and what running tasks wrote counts too.
				fresh, goodFor = false, time.Time{}
				if waits++; waits == agingMaxWaits {
					why = agingStopBusy
					return nil
				}
				continue
			}
			if err != nil || !stale {
				return err
			}
			if err := remake(); err != nil {
				return err
			}
			fresh = true
			tries++
		}
		// Something changes all the time. The hosts stay listed and wait for the next run.
		why = agingStopChanges
		return nil
	}
	res, err = tr.RunAging(ctx, traffic.AgingOptions{
		Targets: targets, Stop: stop, Allowed: allowed, Delete: remove, MinFree: agingMinFree, Grace: a.grace, Hold: a.hold, Progress: a.setProgress,
	})
	if err == nil {
		err = planErr
	}
	if err == nil && res.Stopped == "" {
		res.Stopped = why // also when it was the last target that could not be finished
	}
	if err == nil && res.Stopped == "" && len(ripe) > 0 {
		err = a.pg.UnlistTrafficAging(ctx, slices.Collect(maps.Keys(ripe))...) // done
	}
	return res, len(targets), plan.Unchecked, err
}

// preview is the dry run: the same plan, with sizes, and nothing is changed.
func (a *trafficAging) preview(ctx context.Context, cfg agingConfig) (rep agingReport, err error) {
	tr := a.store()
	if tr == nil {
		return rep, errors.New("there is no traffic store")
	}
	plan, facts, err := a.plan(ctx, tr, cfg)
	if err != nil {
		return rep, err
	}
	targets := plan.targets(nil)
	for i := range targets {
		targets[i].Delete = plan.Hosts[targets[i].Host].Action == agingDelete
	}
	est, err := tr.NewAgingEstimator(ctx, targets)
	if err != nil {
		return rep, err
	}
	work, err := tr.AgingForecast(ctx, targets)
	if err != nil {
		return rep, err
	}
	bound := make([]string, 0, len(plan.Bound))
	for id := range plan.Bound {
		bound = append(bound, id)
	}
	boundOn, err := tr.HostsOf(ctx, bound)
	if err != nil {
		return rep, err
	}
	all, err := a.pg.TrafficAgingListed(ctx)
	if err != nil {
		return rep, err
	}
	listed := map[string]db.AgingListed{}
	for _, h := range all {
		listed[h.Host] = h
	}
	names := map[int64]string{}
	for _, t := range facts.Tasks {
		names[t.ID] = t.Name
	}
	var clock agingClock
	if _, err := a.load(settingAgingClock, &clock); err != nil {
		return rep, err
	}
	rep = agingReport{ID: fmt.Sprintf("%x", a.now().UnixNano()), Rules: agingRules, Clock: plan.Clock, At: a.now().Unix(), PackDays: cfg.PackDays, DeleteDays: cfg.DeleteDays,
		File: est.File, Reserve: agingMinFree, Work: work, Nights: cfg.nights(work.Seconds), Hosts: map[string]int64{}, Requests: map[string]int64{}, Unplaced: plan.Unplaced, Unscoped: plan.Unscoped, Unclear: plan.Unclear, Waiting: plan.Waiting}
	if clock.From != 0 {
		rep.Jump = &clock
	}
	saved := est.File.Free
	for _, h := range plan.Hosts {
		size, err := est.Host(ctx, h.Host, h.Requests)
		if err != nil {
			return rep, err
		}
		row := agingRow{Host: h.Host, TaskCount: len(h.Tasks), Requests: h.Requests, Bound: boundOn[h.Host],
			BytesNow: size.Now, BytesAfter: size.Now, Action: h.Action, Reason: h.Reason, Findings: h.Findings, Holders: h.Holders, Blocked: h.Blocked}
		if l, ok := listed[h.Host]; ok && h.Action == agingDelete && l.Since == h.Since.UnixMilli() {
			row.Listed = l.ListedAt.Unix()
		}
		if h.Blocked {
			rep.BlockedHosts++
			rep.BlockedRequests += h.Requests - min(row.Bound, h.Requests)
		}
		if !h.Next.IsZero() {
			row.Next = h.Next.Unix()
		}
		for _, id := range h.Tasks[:min(len(h.Tasks), agingRowRefs)] {
			row.Tasks = append(row.Tasks, agingTaskRef{id, names[id]})
		}
		switch h.Action {
		case agingCompress:
			row.BytesAfter = min(size.Now, size.Packed)
		case agingDelete:
			row.BytesAfter = int64(float64(size.Packed) * float64(min(row.Bound, h.Requests)) / float64(max(1, h.Requests)))
		}
		saved += row.BytesNow - row.BytesAfter
		rep.Hosts[h.Action]++
		rep.Requests[h.Action] += h.Requests
		rep.Rows = append(rep.Rows, row)
	}
	slices.SortFunc(rep.Rows, func(x, y agingRow) int {
		return cmp.Or(cmp.Compare(y.BytesNow, x.BytesNow), cmp.Compare(x.Host, y.Host))
	})
	rep.FileAfter = max(0, est.File.Bytes+est.File.Pending-saved)
	if len(targets) > 0 {
		rep.TempBytes = max(0, est.IndexNeeds-est.File.Free)
		rep.NoRoom = est.File.DiskFree >= 0 && est.File.DiskFree-rep.TempBytes < agingMinFree
	}
	return rep, nil
}

// ---- API ----

func (s *Server) trafficAging(w http.ResponseWriter) *trafficAging {
	if s.aging == nil || s.aging.store() == nil {
		writeErr(w, 404, "traffic disabled")
		return nil
	}
	return s.aging
}

func (s *Server) getTrafficAging(w http.ResponseWriter, r *http.Request) {
	if s.aging == nil || s.aging.store() == nil {
		writeJSON(w, 200, map[string]any{"available": false})
		return
	}
	s.aging.write(w, 200, r.URL.Query().Get("have"))
}

// getTrafficAgingListed is the list of what later runs will delete.
func (s *Server) getTrafficAgingListed(w http.ResponseWriter, r *http.Request) {
	a := s.trafficAging(w)
	if a == nil {
		return
	}
	all, err := a.pg.TrafficAgingListed(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, append([]db.AgingListed{}, all...))
}

// write answers with the present state. Without the report when it is the one that the page
// has: that can be large, and the page asks every two seconds during a run.
func (a *trafficAging) write(w http.ResponseWriter, code int, have string) {
	cfg, err := a.config()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	checked, err := a.checked(cfg)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	list, err := a.pg.TrafficAgingListed(context.Background())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	listed := map[string]int64{"hosts": int64(len(list)), "requests": 0, "wait_hours": int64(a.wait / time.Hour)}
	for _, h := range list {
		listed["requests"] += h.Requests
	}
	now := a.now()
	zone, _ := now.Zone()
	a.mu.Lock()
	nights := cfg.nights(a.at.Seconds)
	if a.manual {
		nights = 0 // no window ends it
	}
	out := map[string]any{"available": true, "config": cfg, "busy": a.busy, "progress": a.at, "nights": nights, "preview_error": a.failed,
		"server_time": now.Format("15:04"), "zone": zone, "file_bytes": a.store().IndexBytes(), "report": nil, "same_report": false, "last_run": nil, "listed": listed,
		"needs_dry_run": cfg.Enabled && !checked}
	a.mu.Unlock()
	var rep agingReport
	if ok, err := a.load(settingAgingReport, &rep); err == nil && ok && rep.Rules == agingRules {
		if out["same_report"] = have == rep.ID; have != rep.ID {
			out["report"] = rep
		}
	}
	var last agingLastRun
	if ok, err := a.load(settingAgingRun, &last); err == nil && ok {
		out["last_run"] = last
	}
	writeJSON(w, code, out)
}

func decodeSmall(w http.ResponseWriter, r *http.Request, into any) bool {
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(into)
	if err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, "invalid body")
		return false
	}
	return true
}

// putTrafficAging stores the settings. Switching on needs the id of the dry run the
// person has seen, made with the same days. A save needs the version of the settings it
// was made from: an old page may not change what it did not show, which includes the switch.
// To switch off is a request without a version. It changes only the switch and always works,
// whatever else it says and however old its page is.
func (s *Server) putTrafficAging(w http.ResponseWriter, r *http.Request) {
	a := s.trafficAging(w)
	if a == nil {
		return
	}
	var req struct {
		agingConfig
		Version  *int64 `json:"version"`
		ReportID string `json:"report_id"`
	}
	req.agingConfig = defaultAgingConfig()
	if !decodeSmall(w, r, &req) {
		return
	}
	a.putMu.Lock()
	defer a.putMu.Unlock()
	old, err := a.config()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !req.Enabled && (req.Version == nil || old.Enabled && *req.Version == old.Version) {
		next := old
		next.Enabled = false
		next.Version++
		if err := a.save(settingAging, next); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		slog.Info("[traffic] retention was switched off")
		// Switching on does this too, so a failure here shortens no wait.
		if err := a.pg.UnlistTrafficAging(r.Context()); err != nil {
			slog.Error("[traffic] could not clear the list for deletion", "err", err)
		}
		a.write(w, 200, "")
		return
	}
	if req.Version == nil || *req.Version != old.Version {
		writeErr(w, 409, "the settings were changed in the meantime")
		return
	}
	if err := req.valid(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sameDays := old.PackDays == req.PackDays && old.DeleteDays == req.DeleteDays
	if req.Enabled && !(old.Enabled && sameDays) {
		var rep agingReport
		ok, err := a.load(settingAgingReport, &rep)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		age := a.now().Sub(time.Unix(rep.At, 0))
		if !ok || rep.Rules != agingRules || rep.ID == "" || rep.ID != req.ReportID || rep.PackDays != req.PackDays || rep.DeleteDays != req.DeleteDays ||
			age > agingReportAge || age < -agingClockSlack {
			writeErr(w, 409, "switching on needs a dry run of the last 24 hours with the same days")
			return
		}
		if err := a.save(settingAgingChecked, req.checked()); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Enabled && !(old.Enabled && sameDays) {
		if err := a.pg.UnlistTrafficAging(r.Context()); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	req.agingConfig.Version, req.Since = old.Version+1, old.Since
	if !(old.Enabled && sameDays) {
		req.Since = req.agingConfig.Version
	}
	if err := a.save(settingAging, req.agingConfig); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	slog.Info("[traffic] retention settings saved", "enabled", req.Enabled, "compress_days", req.PackDays, "delete_days", req.DeleteDays, "from", req.From, "to", req.To)
	a.mu.Lock()
	a.waitTil = time.Time{}
	a.mu.Unlock()
	a.write(w, 200, "")
}

func (s *Server) previewTrafficAging(w http.ResponseWriter, r *http.Request) {
	a := s.trafficAging(w)
	if a == nil {
		return
	}
	cfg, err := a.config()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !decodeSmall(w, r, &cfg) {
		return
	}
	if err := cfg.valid(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !a.begin("preview") {
		writeErr(w, 409, "a run or a dry run is in progress")
		return
	}
	a.mu.Lock()
	ctx := a.ctx
	a.failed = ""
	a.mu.Unlock()
	go func() {
		defer a.end()
		rep, err := a.preview(ctx, cfg)
		if err == nil {
			err = a.save(settingAgingReport, rep)
		}
		if err == nil {
			err = a.seen(rep, cfg)
		}
		if err != nil {
			slog.Error("[traffic] aging dry run failed", "err", err)
			a.mu.Lock()
			a.failed = err.Error()
			a.mu.Unlock()
			return
		}
		slog.Info("[traffic] aging dry run", "hosts", len(rep.Rows), "compress", rep.Hosts[agingCompress], "delete", rep.Hosts[agingDelete], "keep", rep.Hosts[agingKeep])
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
}

// seen records that a person has asked for a dry run and can look at it.
func (a *trafficAging) seen(rep agingReport, cfg agingConfig) error {
	if rep.Jump != nil {
		if err := a.save(settingAgingClock, agingClock{Seen: rep.Jump.Seen}); err != nil {
			return err
		}
	}
	// One for other days only counts once it was used to switch on.
	if now, err := a.config(); err != nil || now.checked() != cfg.checked() {
		return err
	}
	return a.save(settingAgingChecked, cfg.checked())
}

func (s *Server) runTrafficAging(w http.ResponseWriter, _ *http.Request) {
	a := s.trafficAging(w)
	if a == nil {
		return
	}
	cfg, err := a.config()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	a.mu.Lock()
	busy, ctx := a.busy != "", a.ctx
	a.mu.Unlock()
	if !cfg.Enabled || busy {
		writeErr(w, 409, "traffic aging is off or busy")
		return
	}
	go a.run(ctx, true)
	writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
}

// releaseTrafficAging records that a person lets the traffic of a host be deleted
// although the listed findings have no bound traffic. Only these findings count: one
// that is registered later holds the host again. An empty host is for findings that
// lead to no host.
func (s *Server) releaseTrafficAging(w http.ResponseWriter, r *http.Request) {
	a := s.trafficAging(w)
	if a == nil {
		return
	}
	var req struct {
		Host     string  `json:"host"`
		Findings []int64 `json:"finding_ids"`
	}
	if !decodeSmall(w, r, &req) {
		return
	}
	if len(req.Findings) == 0 {
		writeErr(w, 400, "missing finding_ids")
		return
	}
	if err := a.pg.ReleaseTrafficHost(r.Context(), normalAgingHost(req.Host), req.Findings); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	slog.Info("[traffic] a person allowed the deletion of traffic", "host", req.Host, "findings", req.Findings)
	// The table on the screen follows without a new dry run; a run plans anew anyway.
	var rep agingReport
	if ok, err := a.load(settingAgingReport, &rep); err == nil && ok {
		rep.release(req.Host, req.Findings)
		_ = a.save(settingAgingReport, rep)
	}
	a.write(w, 200, "")
}

func (r *agingReport) release(host string, findings []int64) {
	without := func(ids []int64) []int64 {
		return slices.DeleteFunc(slices.Clone(ids), func(id int64) bool { return slices.Contains(findings, id) })
	}
	if strings.TrimSpace(host) == "" {
		r.Unplaced = without(r.Unplaced)
	}
	for i := range r.Rows {
		row := &r.Rows[i]
		if host != "" && normalAgingHost(row.Host) == normalAgingHost(host) {
			row.Findings = without(row.Findings)
		}
		held := row.Reason == agingFinding && len(row.Findings) == 0 || row.Reason == agingUnplaced
		if row.Action != agingCompress || !held {
			continue
		}
		left := row.Requests - min(row.Bound, row.Requests)
		if len(r.Unplaced) > 0 {
			if row.Reason = agingUnplaced; !row.Blocked {
				row.Blocked = true
				r.BlockedHosts++
				r.BlockedRequests += left
			}
			continue
		}
		if row.Blocked {
			row.Blocked = false
			r.BlockedHosts--
			r.BlockedRequests -= left
		}
		r.Hosts[agingCompress]--
		r.Hosts[agingDelete]++
		r.Requests[agingCompress] -= row.Requests
		r.Requests[agingDelete] += row.Requests
		row.Action, row.Reason = agingDelete, ""
		after := int64(float64(row.BytesAfter) * float64(min(row.Bound, row.Requests)) / float64(max(1, row.Requests)))
		r.FileAfter = max(0, r.FileAfter-(row.BytesAfter-after))
		row.BytesAfter = after
	}
}

// trafficAgingNote is the note above the traffic list, nil when there is nothing to say.
func trafficAgingNote(tr *traffic.Traffic, q traffic.PageQuery) *traffic.AgingNote {
	n, err := tr.PageAgingNote(q)
	if err != nil || n == (traffic.AgingNote{}) {
		return nil
	}
	return &n
}
