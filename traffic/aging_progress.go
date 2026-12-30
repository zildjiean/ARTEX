package traffic

import (
	"context"
	"math"
	"time"
)

// How far a run is and how long the rest takes. A large file needs many nights, so the
// speeds are measured where it runs and kept from one run to the next.

// The steps of a run, in their order. Drop removes the replaced full-text index.
const (
	agingCompress = iota
	agingIndex
	agingDrop
	agingDelete
	agingShrink
	agingSteps
)

var agingStepNames = [agingSteps]string{"compress", "index", "drop", "delete", "shrink"}

// agingGuess is assumed until a speed was measured. Requests per second, bytes for drop
// and shrink. A test machine compressed 330 to 840 exchanges of 7 KB per second and indexed
// 115; these are about half of that, so that a first estimate is rather too long.
var agingGuess = [agingSteps]float64{250, 60, 16 << 20, 80, 16 << 20}

// agingMeasure is how long a step must run before its speed counts.
var agingMeasure = 20 * time.Second

// agingWork is what is left to do: requests, for drop and shrink bytes.
type agingWork [agingSteps]int64

// agingSpeeds are the measured ones, 0 when unknown.
type agingSpeeds [agingSteps]float64

// left is how long the work takes, and whether all speeds that matter were measured.
func (w agingWork) left(v agingSpeeds) (d time.Duration, measured bool) {
	measured = true
	var s float64
	for i, n := range w {
		if n <= 0 {
			continue
		}
		speed := v[i]
		if speed <= 0 {
			speed, measured = agingGuess[i], false
		}
		s += float64(n) / speed
	}
	return time.Duration(math.Ceil(s)) * time.Second, measured
}

func agingSpeedKey(step int) string { return "speed_" + agingStepNames[step] } // per 1000 seconds

func readAgingSpeeds(ctx context.Context, q sqlQuerier) (v agingSpeeds, err error) {
	for i := range v {
		n, err := agingGet(ctx, q, agingSpeedKey(i))
		if err != nil {
			return v, err
		}
		v[i] = float64(n) / 1000
	}
	return v, nil
}

// AgingProgress is where a run is.
type AgingProgress struct {
	Step  string `json:"step"`
	Done  int64  `json:"done"` // requests, bytes in the steps drop and shrink
	Total int64  `json:"total"`
	AgingForecast
}

// AgingForecast is the time that work needs, pauses included.
type AgingForecast struct {
	Seconds int64 `json:"seconds"`
	// Measured is false while a speed comes from a test machine and not from this one.
	Measured bool `json:"measured"`
}

// agingWorkFor counts what a run with these targets has to do, without reading any content.
func agingWorkFor(ctx context.Context, q sqlQuerier, fts bool, targets []AgingTarget) (w agingWork, err error) {
	one := func(query string, args ...any) (n int64) {
		if err == nil {
			err = q.QueryRowContext(ctx, query, args...).Scan(&n)
		}
		return n
	}
	due := false
	for _, tg := range targets {
		n := one(`SELECT count(*) FROM exchanges WHERE host=? AND ts<=?`, tg.Host, tg.UpTo)
		w[agingCompress] += max(0, n-one(`SELECT COALESCE((SELECT packed FROM aging_hosts WHERE host=?),0)`, tg.Host))
		if tg.Delete {
			due = due || n > 0
			w[agingDelete] += n
		}
	}
	page := one(`SELECT page_size FROM pragma_page_size`)
	w[agingShrink] = page * one(`SELECT freelist_count FROM pragma_freelist_count`)
	if err != nil || !fts {
		return w, err
	}
	state := func(key string) (n int64) {
		if err == nil {
			n, err = agingGet(ctx, q, key)
		}
		return n
	}
	switch state(agingPhase) {
	case phaseReindex:
		w[agingIndex] = max(0, state(agingIndexTotal)-state(agingIndexDone))
		fallthrough
	case phaseRetire:
		w[agingDrop] = max(0, state(agingDropTotal)-state(agingDropDone))
		return w, err
	}
	// What is packed and still in the index is what is packed less what has left it.
	docs := one(`SELECT count(*) FROM ex_fts_docsize`)
	out := one(`SELECT count(*) FROM exchanges`) - docs
	packed := min(docs, max(0, one(`SELECT COALESCE(sum(packed),0) FROM aging_hosts`)-out)+w[agingCompress])
	if err != nil || packed == 0 || !due && packed*agingRotatePart < docs {
		return w, err
	}
	pages, err := ftsPages(ctx, q, "ex_fts")
	w[agingIndex], w[agingDrop] = docs-packed, pages*page
	return w, err
}

// AgingForecast says how long all work for these targets takes.
func (t *Traffic) AgingForecast(ctx context.Context, targets []AgingTarget) (AgingForecast, error) {
	w, err := agingWorkFor(ctx, t.db, t.fts, targets)
	if err != nil {
		return AgingForecast{}, err
	}
	v, err := readAgingSpeeds(ctx, t.db)
	d, measured := w.left(v)
	return AgingForecast{int64(d.Seconds()), measured}, err
}

// agingMeter follows one run.
type agingMeter struct {
	work   agingWork
	speeds agingSpeeds
	step   int
	began  time.Time
	did    int64 // since began
	total  int64 // of the step, with what earlier runs did
	shown  time.Time
}

// enter begins a step. left is what it has to do, done what earlier runs did of it.
func (r *agingRun) enter(step int, done, left int64) {
	r.leave()
	m := &r.meter
	for i := range step {
		m.work[i] = 0
	}
	m.step, m.began, m.did, m.total, m.shown = step, time.Now(), 0, done+left, time.Time{}
	m.work[step] = left
	r.show()
}

// did counts finished work of the present step.
func (r *agingRun) did(n int64) {
	m := &r.meter
	m.did += n
	m.work[m.step] = max(0, m.work[m.step]-n)
	if time.Since(m.shown) > time.Second {
		r.show()
	}
}

// leave notes the speed of the present step.
func (r *agingRun) leave() {
	m := &r.meter
	if speed := m.speed(); speed > 0 && !r.opt.finish { // that one makes no pauses
		m.speeds[m.step] = speed
		_, _, _ = r.hold(func() error { // only for display
			return agingSet(context.WithoutCancel(r.ctx), r.conn, agingSpeedKey(m.step), int64(math.Ceil(speed*1000)))
		})
	}
	m.began = time.Time{}
}

func (m *agingMeter) speed() float64 {
	if took := time.Since(m.began); !m.began.IsZero() && m.did > 0 && took >= agingMeasure {
		return float64(m.did) / took.Seconds()
	}
	return 0
}

func (r *agingRun) show() {
	m := &r.meter
	m.shown = time.Now()
	speeds := m.speeds
	if now := m.speed(); now > 0 {
		speeds[m.step] = now
	}
	d, measured := m.work.left(speeds)
	r.res.Progress = AgingProgress{agingStepNames[m.step], max(0, m.total-m.work[m.step]), m.total, AgingForecast{int64(d.Seconds()), measured}}
	if r.opt.Progress != nil {
		r.opt.Progress(r.res.Progress)
	}
}
