package traffic

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// Aging of captured traffic: what this store does to old exchanges once the server
// has decided that it may (server/traffic_aging.go). In this order:
//
//  1. pack: the content of an exchange is compressed in place (aging_pack.go).
//  2. rotate: the full-text index is replaced by one without the packed exchanges.
//  3. delete: exchanges past the second limit go, in small batches.
//  4. shrink: freed pages go back to the filesystem.
//
// Rows are not deleted from ex_fts one by one. For a contentless index that only
// writes tombstones, and the merge that removes them runs inside whichever statement
// comes next, also one of the recorder; it can stop only after it has written enough
// pages, so on an index whose rows are mostly gone it reads gigabytes under the write
// lock. Instead ex_fts is renamed to ex_fts_aged, an empty ex_fts takes its place, the
// exchanges that stay are indexed again, and the old index is dropped in pieces. A
// search asks both until the new one is complete.
//
// Every step is one short transaction under wmu, followed by a pause: three times its
// length, or a third of it while nothing is being recorded. All progress is committed with the work it describes, so a
// run may end anywhere, also by a kill, and the next one goes on from there.
const agingSchema = `
CREATE TABLE IF NOT EXISTS aging_state (
  key   TEXT PRIMARY KEY,
  value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS aging_hosts (
  host       TEXT PRIMARY KEY,
  packed     INTEGER NOT NULL DEFAULT 0,
  deleted    INTEGER NOT NULL DEFAULT 0,
  deleted_to INTEGER NOT NULL DEFAULT 0,  -- newest deleted exchange, unix seconds
  deleted_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS aging_imports (
  host        TEXT PRIMARY KEY,
  imported_at INTEGER NOT NULL            -- the days of old traffic count from its import
);`

// Keys of aging_state.
const (
	agingPhase    = "phase"      // see below
	agingMaxRowid = "max_rowid"  // newest exchange when the index was last replaced
	agingCursor   = "cursor"     // exchanges up to this rowid are in the new index
	agingBlobsDue = "blobs_due"  // a delete was committed, its blob files may still exist
	agingRotated  = "rotated_to" // max_rowid of the last completed replacement

	// Of the present replacement, for the progress and the room it still needs.
	agingIndexTotal = "index_total" // exchanges
	agingIndexDone  = "index_done"
	agingIndexNeeds = "index_needs" // bytes of the whole new index
	agingDropTotal  = "drop_total"  // bytes of the replaced index
	agingDropDone   = "drop_done"
)

const (
	phaseIdle    = 0
	phaseReindex = 1 // ex_fts is being filled, ex_fts_aged still answers searches
	phaseRetire  = 2 // ex_fts_aged is being dropped
)

const (
	agingHold     = 30 * time.Millisecond // what one step aims to hold the write lock for
	agingMinPause = 5 * time.Millisecond
	agingMaxWAL   = 256 << 20
	agingPageSize = 4096 // of a file made by ARTEX, for display
	// agingRotatePart: the index is replaced once 1/5 of its exchanges are packed.
	agingRotatePart = 5
	// agingNoteMax bounds the count behind a note; more is shown as "more than".
	agingNoteMax = 1000
	// agingQuiet: a recorder that wrote nothing for this long is not kept waiting.
	agingQuiet = 30 * time.Second
	// Returning a page searches the list of free pages, so the list is kept short: from
	// agingTrim pages on it is brought down to half of that at once. One that is already
	// longer than agingTrimMax when a run begins would take long, so it waits for the end
	// and is only kept from growing, see agingRun.keep.
	agingTrim    = 1 << 14
	agingTrimMax = 1 << 18
)

// AgingGrace is the usual AgingOptions.Grace.
const AgingGrace = 30 * time.Second

// agingState is the part of Traffic that aging needs in memory.
type agingState struct {
	oldFTS  atomic.Bool  // ex_fts_aged still answers searches
	turn    atomic.Int64 // goes up before and after oldFTS follows the database, see steady
	rotated atomic.Int64 // exchanges up to this rowid may be missing in ex_fts
	running atomic.Bool
	wrote   atomic.Int64         // when something was last recorded, unix nanoseconds
	free    func() (int64, bool) // for tests, instead of diskFree
}

// recording notes that a running task wants the write lock.
func (a *agingState) recording() { a.wrote.Store(time.Now().UnixNano()) }

func (a *agingState) quiet() bool { return time.Since(time.Unix(0, a.wrote.Load())) > agingQuiet }

func (t *Traffic) agingFree() (int64, bool) {
	if t.aging.free != nil {
		return t.aging.free()
	}
	return diskFree(t.dir)
}

// initAging prepares the index file. The extra column and tables are ignored by
// versions that do not know them.
func (t *Traffic) initAging(ctx context.Context, conn *sql.Conn) error {
	has, err := hasColumn(ctx, conn, "exchange_bodies", "packed")
	if err != nil {
		return err
	}
	if !has {
		if _, err := conn.ExecContext(ctx, `ALTER TABLE exchange_bodies ADD COLUMN packed BLOB`); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, agingSchema); err != nil {
		return err
	}
	phase, err := agingGet(ctx, conn, agingPhase)
	if err != nil {
		return err
	}
	rotated, err := agingGet(ctx, conn, agingRotated)
	if err != nil {
		return err
	}
	t.aging.oldFTS.Store(phase == phaseReindex)
	t.aging.rotated.Store(rotated)
	return nil
}

func agingGet(ctx context.Context, q sqlQuerier, key string) (int64, error) {
	var v int64
	err := q.QueryRowContext(ctx, `SELECT value FROM aging_state WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return v, err
}

func agingSet(ctx context.Context, q sqlQuerier, key string, v int64) error {
	_, err := q.ExecContext(ctx, `INSERT INTO aging_state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, v)
	return err
}

// ftsCond is the full-text condition of ftsFilter, with one argument. While the index
// is being replaced it asks the old and the new one.
func (t *Traffic) ftsCond() string {
	if !t.aging.oldFTS.Load() {
		return `rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)`
	}
	return `rowid IN (WITH q(v) AS (SELECT ?)
SELECT ex_fts.rowid FROM q JOIN ex_fts WHERE ex_fts MATCH q.v
UNION SELECT ex_fts_aged.rowid FROM q JOIN ex_fts_aged WHERE ex_fts_aged MATCH q.v)`
}

// steady runs a search again when the full-text index was replaced meanwhile. Between the
// commit that sets the full index aside and the next look at oldFTS, a search would ask only
// the new, empty one.
func (t *Traffic) steady(search func() error) error {
	for {
		turn := t.aging.turn.Load()
		if turn%2 != 0 { // for one short transaction
			time.Sleep(time.Millisecond)
			continue
		}
		if err := search(); t.aging.turn.Load() == turn {
			return err
		}
	}
}

// deleteAged is the part of deleteWhere that concerns aging: the exchanges also leave
// the index that is being replaced, so that a reused rowid cannot find their text, and
// the count of packed exchanges of their hosts.
func (t *Traffic) deleteAged(tx *sql.Tx, where string, args ...any) error {
	if t.aging.oldFTS.Load() {
		if _, err := tx.Exec(`DELETE FROM ex_fts_aged WHERE rowid IN (SELECT rowid FROM exchanges WHERE `+where+`)`, args...); err != nil {
			return err
		}
	}
	var packed bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM aging_hosts WHERE packed>0)`).Scan(&packed); err != nil || !packed {
		return err
	}
	_, err := tx.Exec(`UPDATE aging_hosts SET packed=max(0,packed-d.n) FROM (
SELECT e.host AS host, count(*) AS n FROM exchanges e JOIN exchange_bodies b ON b.id=e.id
WHERE b.packed IS NOT NULL AND e.id IN (SELECT id FROM exchanges WHERE `+where+`) GROUP BY e.host) d
WHERE aging_hosts.host=d.host`, args...)
	return err
}

// noteImport records that traffic of a host came from a file and not from the recorder.
func noteImport(tx *sql.Tx, host string) error {
	_, err := tx.Exec(`INSERT INTO aging_imports(host,imported_at) VALUES(?,?)
ON CONFLICT(host) DO UPDATE SET imported_at=max(imported_at,excluded.imported_at)`, host, time.Now().Unix())
	return err
}

// resetAging forgets a replaced index and all notes, for DeleteAll. Without it the
// compaction that follows would copy the old index.
func (t *Traffic) resetAging(tx *sql.Tx) error {
	for _, q := range []string{`DROP TABLE IF EXISTS ex_fts_aged`, `DELETE FROM aging_state`, `DELETE FROM aging_hosts`, `DELETE FROM aging_imports`} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

// AgingTarget is one recorded host whose exchanges up to UpTo (unix seconds) may be
// compressed, or with Delete also removed. Host is compared exactly, as recorded.
type AgingTarget struct {
	Host   string
	UpTo   int64
	Delete bool
}

// AgingOptions is one run. The callbacks are the server's say in it, asked again
// before every step because tasks, findings and the settings change meanwhile.
type AgingOptions struct {
	Targets []AgingTarget
	// Stop returns why the run must end now, or "".
	Stop func() string
	// Allowed reports whether the target still holds.
	Allowed func(AgingTarget) bool
	// Delete runs remove with the ids that must stay, while nothing can bind an
	// exchange to a finding. It does not call remove when the target no longer holds.
	// remove may have to wait long for a busy recorder. It asks still, which may be nil,
	// when it has the lock, and deletes nothing when that no longer agrees. still must be quick.
	Delete func(target AgingTarget, ids []string, remove func(keep map[string]bool, still func() (bool, error)) error) error
	// MinFree ends the run when the filesystem has fewer free bytes.
	MinFree int64
	// Grace is how long a replaced index stays readable for a request that chose it
	// just before the switch.
	Grace time.Duration
	// Hold is what one batch aims to hold the write lock for, 0 = agingHold.
	Hold time.Duration
	// Progress is called when a step begins and every second in it, for display only.
	Progress func(AgingProgress)

	finish bool // only complete a started index replacement, without pauses (Unpack)
}

// AgingResult is what one run did. It names no host.
type AgingResult struct {
	Packed      int64  `json:"packed"`
	RawBytes    int64  `json:"raw_bytes"`
	PackedBytes int64  `json:"packed_bytes"`
	Skipped     int64  `json:"skipped"`   // could not be compressed, left as they were
	Reindexed   int64  `json:"reindexed"` // exchanges written to the new full-text index
	Deleted     int64  `json:"deleted"`
	KeptBound   int64  `json:"kept_bound"`
	FileBefore  int64  `json:"file_before"`
	FileAfter   int64  `json:"file_after"`
	LongestMS   int64  `json:"longest_ms"` // longest hold of the write lock
	Stopped     string `json:"stopped"`    // "" when all work was done
	// Progress is where the run ended.
	Progress AgingProgress `json:"progress"`
	// Set when there was no room for a new full-text index, see AgingStopRoom.
	IndexNeeds int64 `json:"index_needs"`
	DiskFree   int64 `json:"disk_free"`
	Reserve    int64 `json:"reserve"` // of DiskFree, AgingOptions.MinFree
}

// Reasons a run ends early that the store itself knows.
const (
	AgingStopDisk     = "disk"
	AgingStopShutdown = "shutdown"
	AgingStopWAL      = "wal"
	// AgingStopRoom: all is done but what needs a new full-text index, for which the disk is
	// too small. It was not begun, or not gone on with.
	AgingStopRoom = "index_disk"
)

type agingStop string

func (s agingStop) Error() string { return "aging stopped: " + string(s) }

// ErrAgingBusy means a run is in progress already.
var ErrAgingBusy = errors.New("traffic aging is running already")

type agingRun struct {
	t        *Traffic
	ctx      context.Context
	opt      AgingOptions
	db       *sql.DB
	conn     *sql.Conn
	res      AgingResult
	diskNext time.Time
	pages    int   // incremental_vacuum step size
	keep     int64 // free pages that trim leaves in the file
	meter    agingMeter
}

// RunAging does the work of opt until it is done or told to stop.
func (t *Traffic) RunAging(ctx context.Context, opt AgingOptions) (res AgingResult, err error) {
	if !t.aging.running.CompareAndSwap(false, true) {
		return res, ErrAgingBusy
	}
	defer t.aging.running.Store(false)
	t.reaping.Add(1) // Close waits for the present step
	defer t.reaping.Done()

	r := &agingRun{t: t, ctx: ctx, opt: opt, pages: 256, keep: agingTrim / 2}
	r.res.FileBefore = t.indexBytes()
	defer func() {
		r.res.FileAfter = t.indexBytes()
		res = r.res
	}()
	if err := r.open(); err != nil {
		return r.res, err
	}
	defer r.db.Close()
	defer r.conn.Close()
	err = r.run()
	if !opt.finish {
		r.leave()
		r.show()
	}
	var stop agingStop
	if errors.As(err, &stop) {
		r.res.Stopped, err = string(stop), nil
	}
	if !t.stopping() {
		r.truncateWAL()
	}
	return r.res, err
}

// open gives the run a connection of its own: its pragmas must not reach the
// recorder's. It never checkpoints inside a commit, which happens under the write
// lock; rest does that afterwards.
func (r *agingRun) open() error {
	index := filepath.Join(r.t.dir, "_index", "index.sqlite")
	db, err := sql.Open("sqlite", index)
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(r.ctx)
	if err != nil {
		db.Close()
		return err
	}
	for _, p := range []string{`PRAGMA busy_timeout=5000`, `PRAGMA wal_autocheckpoint=0`, `PRAGMA synchronous=NORMAL`} {
		if _, err := conn.ExecContext(r.ctx, p); err != nil {
			conn.Close()
			db.Close()
			return err
		}
	}
	r.db, r.conn = db, conn
	return nil
}

func (r *agingRun) run() error {
	if r.opt.finish {
		phase, err := agingGet(r.ctx, r.conn, agingPhase)
		if err != nil || phase == phaseIdle {
			return err
		}
		if r.meter.work, err = agingWorkFor(r.ctx, r.conn, r.t.fts, nil); err != nil {
			return err
		}
		r.meter.work[agingShrink] = 0
		return r.replaceIndex()
	}
	var err error
	if r.meter.work, err = agingWorkFor(r.ctx, r.conn, r.t.fts, r.opt.Targets); err != nil {
		return err
	}
	if r.meter.speeds, err = readAgingSpeeds(r.ctx, r.conn); err != nil {
		return err
	}
	var free int64
	if err := r.conn.QueryRowContext(r.ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
		return err
	}
	if free > agingTrimMax {
		r.keep = free
	}
	r.enter(agingCompress, 0, r.meter.work[agingCompress])
	for _, tg := range r.opt.Targets {
		if err := r.packHost(tg); err != nil {
			return err
		}
	}
	remove := true
	if r.t.fts {
		if err := r.replaceIndex(); err != nil {
			return err
		}
		// Deleting from the replaced index would write to it, see above.
		phase, err := agingGet(r.ctx, r.conn, agingPhase)
		if err != nil {
			return err
		}
		remove = phase != phaseReindex
	}
	if remove {
		r.enter(agingDelete, 0, r.meter.work[agingDelete])
		if err := r.deleteAll(); err != nil {
			return err
		}
	}
	if err := r.conn.QueryRowContext(r.ctx, `SELECT freelist_count*page_size FROM pragma_freelist_count, pragma_page_size`).Scan(&free); err != nil {
		return err
	}
	r.enter(agingShrink, 0, free)
	if err := r.shrink(0); err != nil {
		return err
	}
	r.leave()
	r.meter.work = agingWork{}
	if r.res.IndexNeeds > 0 {
		return agingStop(AgingStopRoom)
	}
	return nil
}

// goOn returns an agingStop when the run must end.
func (r *agingRun) goOn() error {
	if r.ctx.Err() != nil || r.t.stopping() {
		return agingStop(AgingStopShutdown)
	}
	if r.opt.Stop != nil {
		if why := r.opt.Stop(); why != "" {
			return agingStop(why)
		}
	}
	if now := time.Now(); r.opt.MinFree > 0 && now.After(r.diskNext) {
		r.diskNext = now.Add(time.Second)
		if free, ok := r.t.agingFree(); ok && free < r.opt.MinFree {
			return agingStop(AgingStopDisk)
		}
	}
	return nil
}

func (r *agingRun) sleep(d time.Duration) error {
	if r.opt.finish {
		return nil
	}
	select {
	case <-r.ctx.Done():
	case <-r.t.closed:
	case <-time.After(d):
	}
	return nil // goOn reports either
}

// hold runs fn under the write lock and returns how long that took.
func (r *agingRun) hold(fn func() error) (held, waited time.Duration, err error) {
	asked := time.Now()
	r.t.wmu.Lock()
	got := time.Now()
	err = fn()
	r.t.wmu.Unlock()
	held = time.Since(got)
	r.res.LongestMS = max(r.res.LongestMS, held.Milliseconds())
	return held, got.Sub(asked), err
}

// rest moves the step from the log into the database file, then leaves the lock and
// the disk to others. A step that had to wait for the lock met a busy recorder and is
// followed by a longer pause. While nothing is recorded a short one will do: whoever
// comes waits for one step at most, and then the long pauses are back.
func (r *agingRun) rest(held, waited time.Duration) error {
	var busy, logged, moved int
	if err := r.conn.QueryRowContext(r.ctx, `PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &logged, &moved); err != nil && r.ctx.Err() == nil {
		return err
	}
	pause := max(3*held, agingMinPause)
	if r.t.aging.quiet() {
		pause = held / 3
	} else if waited > agingMinPause {
		pause *= 3
	}
	if err := r.sleep(pause); err != nil {
		return err
	}
	// The log only starts over once no reader needs it. When one keeps it growing,
	// wait for that reader instead of filling the disk.
	for i := 0; r.walBytes() > agingMaxWAL; i++ {
		if err := r.goOn(); err != nil {
			return err
		}
		if r.truncateWAL(); r.walBytes() <= agingMaxWAL {
			break
		}
		if i == 300 {
			return agingStop(AgingStopWAL)
		}
		if err := r.sleep(time.Second); err != nil {
			return err
		}
	}
	return nil
}

func (r *agingRun) walBytes() int64 {
	st, err := os.Stat(filepath.Join(r.t.dir, "_index", "index.sqlite-wal"))
	if err != nil {
		return 0
	}
	return st.Size()
}

// truncateWAL does not wait for readers: it holds the write lock.
func (r *agingRun) truncateWAL() {
	ctx := context.WithoutCancel(r.ctx)
	r.t.wmu.Lock()
	defer r.t.wmu.Unlock()
	_, _ = r.conn.ExecContext(ctx, `PRAGMA busy_timeout=0`)
	_, _ = r.conn.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	_, _ = r.conn.ExecContext(ctx, `PRAGMA busy_timeout=5000`)
}

func (r *agingRun) tx(fn func(tx *sql.Tx) error) error {
	tx, err := r.conn.BeginTx(r.ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// prepared is the pause for work outside the lock, which costs disk and CPU too.
func (r *agingRun) prepared(took time.Duration) error {
	if r.t.aging.quiet() {
		return nil
	}
	return r.sleep(took)
}

// step is one transaction under the write lock, with the pause after it.
func (r *agingRun) step(fn func(tx *sql.Tx) error) (time.Duration, error) {
	if err := r.goOn(); err != nil {
		return 0, err
	}
	held, waited, err := r.hold(func() error { return r.tx(fn) })
	if err != nil {
		return held, err
	}
	return held, r.rest(held, waited)
}

// adapt sizes the next batch so that it holds the lock for about opt.Hold.
func (r *agingRun) adapt(n int, held time.Duration, lo, hi int) int {
	aim := cmp.Or(r.opt.Hold, agingHold)
	switch {
	case held > aim:
		n = int(float64(n) * float64(aim) / float64(held))
	case held < aim/2:
		n *= 2
	}
	return min(max(n, lo), hi)
}

// ---- 1. pack ----

type packItem struct {
	id     string
	row    bodyRow
	packed []byte
}

func (r *agingRun) packHost(tg AgingTarget) error {
	var rows, packed int64
	if err := r.conn.QueryRowContext(r.ctx, `SELECT count(*) FROM exchanges WHERE host=? AND ts<=?`, tg.Host, tg.UpTo).Scan(&rows); err != nil {
		return err
	}
	err := r.conn.QueryRowContext(r.ctx, `SELECT packed FROM aging_hosts WHERE host=?`, tg.Host).Scan(&packed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if rows == packed {
		return nil // nothing new since the last run
	}
	var ts, rowid int64 = -1 << 62, 0
	limit := 32
	for {
		if err := r.goOn(); err != nil {
			return err
		}
		if !r.opt.Allowed(tg) {
			return nil
		}
		began := time.Now()
		items, more, err := r.nextToPack(tg, &ts, &rowid, limit)
		if err != nil {
			return err
		}
		took := time.Since(began)
		if len(items) > 0 {
			held, err := r.storeBatch(tg.Host, items)
			if err != nil {
				return err
			}
			limit = r.adapt(limit, held, 1, 512)
			r.did(int64(len(items)))
			if err := r.trim(); err != nil {
				return err
			}
		}
		if !more {
			return nil
		}
		if err := r.prepared(took); err != nil {
			return err
		}
	}
}

// nextToPack reads and compresses the next exchanges of a host, outside the lock.
// Exchanges of the layout before SQLite (path set) have no row here and stay.
func (r *agingRun) nextToPack(tg AgingTarget, ts, rowid *int64, limit int) (items []packItem, more bool, err error) {
	rows, err := r.conn.QueryContext(r.ctx, `SELECT e.rowid,e.ts,e.id,b.req_head,b.req_body,b.resp_head,b.resp_body
FROM exchanges e JOIN exchange_bodies b ON b.id=e.id
WHERE e.host=? AND e.ts<=? AND (e.ts,e.rowid)>(?,?) AND e.path='' AND b.packed IS NULL
ORDER BY e.ts,e.rowid LIMIT ?`, tg.Host, tg.UpTo, *ts, *rowid, limit)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	size := 0
	for rows.Next() {
		var it packItem
		if err := rows.Scan(rowid, ts, &it.id, &it.row.reqHead, &it.row.reqBody, &it.row.respHead, &it.row.respBody); err != nil {
			return nil, false, err
		}
		more = true
		if it.packed, err = packRow(it.row); err != nil {
			r.res.Skipped++
			continue
		}
		items = append(items, it)
		if size += it.row.size(); size > 2<<20 {
			break
		}
	}
	return items, more, rows.Err()
}

func (r *agingRun) storeBatch(host string, items []packItem) (time.Duration, error) {
	var n, raw, small int64
	held, err := r.step(func(tx *sql.Tx) error {
		for _, it := range items {
			changed, err := storePacked(r.ctx, tx, it.id, it.row, it.packed)
			if err != nil {
				return fmt.Errorf("compress an exchange: %w", err)
			}
			if changed {
				n++
				raw += int64(it.row.size())
				small += int64(len(it.packed))
			}
		}
		// In the same transaction, so that the count is right after a kill too.
		_, err := tx.ExecContext(r.ctx, `INSERT INTO aging_hosts(host,packed) VALUES(?,?) ON CONFLICT(host) DO UPDATE SET packed=packed+excluded.packed`, host, n)
		return err
	})
	if err == nil || errors.As(err, new(agingStop)) && held > 0 {
		r.res.Packed += n
		r.res.RawBytes += raw
		r.res.PackedBytes += small
	}
	return held, err
}

// ---- 2. rotate ----

func (r *agingRun) replaceIndex() error {
	phase, err := agingGet(r.ctx, r.conn, agingPhase)
	if err != nil {
		return err
	}
	if phase == phaseIdle {
		due, err := r.rotationDue()
		if err != nil || !due {
			return err
		}
		est, err := r.t.NewAgingEstimator(r.ctx, nil)
		if err != nil {
			return err
		}
		if ok, err := r.room(est.IndexNeeds); err != nil || !ok {
			return err
		}
		if err := r.beginRotation(est); err != nil {
			return err
		}
		phase = phaseReindex
	} else if phase == phaseReindex {
		needs, _, err := agingLeft(r.ctx, r.conn)
		if err != nil {
			return err
		}
		if ok, err := r.room(needs); err != nil || !ok {
			return err
		}
	}
	if phase == phaseReindex {
		if err := r.reindex(); err != nil {
			return err
		}
		if err := r.sleep(r.opt.Grace); err != nil {
			return err
		}
	}
	return r.retire()
}

// room reports whether the disk has room for that much more index beside all there is, and
// for the reserve. A new index that cannot be completed only makes the file larger.
func (r *agingRun) room(needs int64) (bool, error) {
	free, known := r.t.agingFree()
	if !known || r.opt.MinFree <= 0 {
		return true, nil
	}
	var inFile int64
	if err := r.conn.QueryRowContext(r.ctx, `SELECT freelist_count*page_size FROM pragma_freelist_count, pragma_page_size`).Scan(&inFile); err != nil {
		return false, err
	}
	if needs = max(0, needs-inFile); free-needs >= r.opt.MinFree {
		return true, nil
	}
	r.res.IndexNeeds, r.res.DiskFree, r.res.Reserve = max(1, needs), free, r.opt.MinFree
	slog.Warn("[traffic] aging cannot replace the full-text index: the disk is too small", "needs", needs, "free", free, "reserve", r.opt.MinFree)
	return false, nil
}

// counts reads the total of a step and what is done of it.
func (r *agingRun) counts(total, done string) (all, did int64, err error) {
	return agingCounts(r.ctx, r.conn, total, done)
}

func agingCounts(ctx context.Context, q sqlQuerier, total, done string) (all, did int64, err error) {
	if all, err = agingGet(ctx, q, total); err != nil {
		return 0, 0, err
	}
	did, err = agingGet(ctx, q, done)
	return all, min(did, all), err
}

// agingLeft is what a replacement in progress still needs for the new index, and what the
// replaced one still takes, in bytes. Both are 0 when there is none.
func agingLeft(ctx context.Context, q sqlQuerier) (needs, old int64, err error) {
	phase, err := agingGet(ctx, q, agingPhase)
	if err != nil || phase == phaseIdle {
		return 0, 0, err
	}
	all, did, err := agingCounts(ctx, q, agingDropTotal, agingDropDone)
	if err != nil || phase == phaseRetire {
		return 0, all - did, err
	}
	old = all - did
	if needs, err = agingGet(ctx, q, agingIndexNeeds); err != nil {
		return 0, 0, err
	}
	all, did, err = agingCounts(ctx, q, agingIndexTotal, agingIndexDone)
	return int64(float64(needs) * float64(all-did) / float64(max(1, all))), old, err
}

// rotationDue: enough of the index is packed, or an exchange that should go is still
// in it. Exchanges are only deleted once they are out of the index.
func (r *agingRun) rotationDue() (bool, error) {
	var all, packed int64
	if err := r.conn.QueryRowContext(r.ctx, `SELECT count(*) FROM ex_fts_docsize`).Scan(&all); err != nil {
		return false, err
	}
	if err := r.conn.QueryRowContext(r.ctx, `SELECT count(*) FROM ex_fts_docsize d JOIN exchanges e ON e.rowid=d.id
JOIN exchange_bodies b ON b.id=e.id WHERE b.packed IS NOT NULL`).Scan(&packed); err != nil {
		return false, err
	}
	if packed == 0 {
		return false, nil
	}
	if packed*agingRotatePart >= all {
		return true, nil
	}
	for _, tg := range r.opt.Targets {
		if !tg.Delete {
			continue
		}
		var one int
		err := r.conn.QueryRowContext(r.ctx, `SELECT 1 FROM exchanges e JOIN ex_fts_docsize d ON d.id=e.rowid
JOIN exchange_bodies b ON b.id=e.id WHERE e.host=? AND e.ts<=? AND b.packed IS NOT NULL LIMIT 1`, tg.Host, tg.UpTo).Scan(&one)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
	}
	return false, nil
}

func (r *agingRun) beginRotation(est *AgingEstimator) error {
	var plain int64
	if err := r.conn.QueryRowContext(r.ctx, `SELECT count(*) FROM ex_fts_docsize d JOIN exchanges e ON e.rowid=d.id
JOIN exchange_bodies b ON b.id=e.id WHERE b.packed IS NULL`).Scan(&plain); err != nil {
		return err
	}
	return r.switchIndex(func(tx *sql.Tx) error {
		var top int64
		if err := tx.QueryRowContext(r.ctx, `SELECT COALESCE(max(rowid),0) FROM exchanges`).Scan(&top); err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.ctx, `ALTER TABLE ex_fts RENAME TO ex_fts_aged`); err != nil {
			return fmt.Errorf("set the full-text index aside: %w", err)
		}
		if _, err := tx.ExecContext(r.ctx, ftsSchema); err != nil {
			return fmt.Errorf("create the new full-text index: %w", err)
		}
		for k, v := range map[string]int64{agingPhase: phaseReindex, agingMaxRowid: top, agingCursor: 0,
			agingIndexTotal: plain, agingIndexDone: 0, agingIndexNeeds: est.IndexNeeds, agingDropTotal: est.File.FullText, agingDropDone: 0} {
			if err := agingSet(r.ctx, tx, k, v); err != nil {
				return err
			}
		}
		return nil
	})
}

// switchIndex is a step after which searches ask other indexes. They follow before the lock
// is given back, not after the pause that ends a step.
func (r *agingRun) switchIndex(fn func(tx *sql.Tx) error) error {
	if err := r.goOn(); err != nil {
		return err
	}
	held, waited, err := r.hold(func() error {
		r.t.aging.turn.Add(1)
		defer r.t.aging.turn.Add(1)
		defer r.syncFlags()
		return r.tx(fn)
	})
	if err != nil {
		return err
	}
	return r.rest(held, waited)
}

// syncFlags takes the state searches depend on from what was committed.
func (r *agingRun) syncFlags() {
	ctx := context.WithoutCancel(r.ctx)
	if phase, err := agingGet(ctx, r.conn, agingPhase); err == nil {
		r.t.aging.oldFTS.Store(phase == phaseReindex)
	}
	if to, err := agingGet(ctx, r.conn, agingRotated); err == nil {
		r.t.aging.rotated.Store(to)
	}
}

type ftsItem struct {
	rowid int64
	id    string
	text  string
}

// reindex writes the exchanges that are not packed to the new index.
func (r *agingRun) reindex() error {
	top, err := agingGet(r.ctx, r.conn, agingMaxRowid)
	if err != nil {
		return err
	}
	cursor, err := agingGet(r.ctx, r.conn, agingCursor)
	if err != nil {
		return err
	}
	total, before, err := r.counts(agingIndexTotal, agingIndexDone)
	if err != nil {
		return err
	}
	r.enter(agingIndex, before, total-before)
	for {
		if err := r.goOn(); err != nil {
			return err
		}
		began := time.Now()
		items, err := r.nextToIndex(cursor, top)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			break
		}
		took := time.Since(began)
		for len(items) > 0 {
			done, last := 0, cursor
			_, err := r.step(func(tx *sql.Tx) error {
				start := time.Now()
				for _, it := range items {
					// Skipped: packed or deleted meanwhile, or the recorder's own queue has it.
					if _, err := tx.ExecContext(r.ctx, `INSERT INTO ex_fts(rowid,content)
SELECT e.rowid, ? FROM exchanges e JOIN exchange_bodies b ON b.id=e.id
WHERE e.rowid=? AND e.id=? AND b.packed IS NULL
AND NOT EXISTS (SELECT 1 FROM ex_fts_docsize WHERE id=e.rowid)
AND NOT EXISTS (SELECT 1 FROM ex_fts_pending WHERE rowid=e.rowid)`, it.text, it.rowid, it.id); err != nil {
						return fmt.Errorf("fill the new full-text index: %w", err)
					}
					done, last = done+1, it.rowid
					if time.Since(start) > agingHold {
						break
					}
				}
				if err := agingSet(r.ctx, tx, agingIndexDone, before+r.res.Reindexed+int64(done)); err != nil {
					return err
				}
				return agingSet(r.ctx, tx, agingCursor, last)
			})
			if err != nil {
				return err
			}
			r.res.Reindexed += int64(done)
			r.did(int64(done))
			items, cursor = items[done:], last
		}
		if err := r.prepared(took); err != nil {
			return err
		}
	}
	r.leave() // without the wait that follows
	return r.switchIndex(func(tx *sql.Tx) error {
		if err := agingSet(r.ctx, tx, agingRotated, top); err != nil {
			return err
		}
		return agingSet(r.ctx, tx, agingPhase, phaseRetire)
	})
}

// storedExchange is one exchange as its index text is built from it.
type storedExchange struct {
	rowid             int64
	id, url, respType string
	row               bodyRow
	reqBlob, respBlob sql.NullString
}

const storedExchangeSQL = `SELECT e.rowid,e.id,e.url,e.content_type,b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob`

func (x *storedExchange) scan(rows *sql.Rows, more ...any) error {
	return rows.Scan(append([]any{&x.rowid, &x.id, &x.url, &x.respType, &x.row.reqHead, &x.row.reqBody, &x.reqBlob, &x.row.respHead, &x.row.respBody, &x.respBlob}, more...)...)
}

// storedText builds the text the recorder indexes for an exchange (writeViews).
func (t *Traffic) storedText(x *storedExchange) string {
	_, reqH := parseStoredRequestHead(x.row.reqHead)
	_, _, respH := parseStoredResponseHead(x.row.respHead)
	return strings.Join([]string{
		x.url,
		x.row.reqHead, t.storedIndexText(reqH, "", x.row.reqBody, x.reqBlob.String),
		x.row.respHead, t.storedIndexText(respH, x.respType, x.row.respBody, x.respBlob.String),
	}, "\n")
}

func (r *agingRun) nextToIndex(after, top int64) ([]ftsItem, error) {
	rows, err := r.conn.QueryContext(r.ctx, storedExchangeSQL+`
FROM exchanges e JOIN exchange_bodies b ON b.id=e.id
WHERE e.rowid>? AND e.rowid<=? AND b.packed IS NULL ORDER BY e.rowid LIMIT 64`, after, top)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ftsItem
	size := 0
	for rows.Next() {
		var x storedExchange
		if err := x.scan(rows); err != nil {
			return nil, err
		}
		out = append(out, ftsItem{x.rowid, x.id, r.t.storedText(&x)})
		if size += x.row.size(); size > 4<<20 {
			break
		}
	}
	return out, rows.Err()
}

// storedIndexText is the index text of a stored body: decoded, whole when it was
// spilled, and nothing for binary content.
func (t *Traffic) storedIndexText(headers []HARHeader, contentType string, body []byte, blob string) string {
	if blob != "" {
		if data, _, err := t.BlobRange(blob, 0, maxIndexBody); err == nil {
			body = data
		} // else the preview is what is left of it
	}
	h := http.Header{}
	if contentType == "" {
		contentType = findHeaderValue(headers, "Content-Type")
	}
	h.Set("Content-Type", contentType)
	h.Set("Content-Encoding", findHeaderValue(headers, "Content-Encoding"))
	if text, ok := indexBody(h, body); ok {
		return text
	}
	if len(body) == 0 || isBinaryBody(contentType, body) {
		return ""
	}
	return string(clipBytes(body, maxIndexBody))
}

// retire empties the tables behind the replaced index in pieces, then drops it. The
// rows up to id 10 of its data table are fts5's own description, which DROP needs.
func (r *agingRun) retire() error {
	var there bool // not after DeleteAll
	if err := r.conn.QueryRowContext(r.ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='ex_fts_aged')`).Scan(&there); err != nil {
		return err
	}
	if !there {
		_, err := r.step(func(tx *sql.Tx) error { return agingSet(r.ctx, tx, agingPhase, phaseIdle) })
		return err
	}
	total, before, err := r.counts(agingDropTotal, agingDropDone)
	if err != nil {
		return err
	}
	r.enter(agingDrop, before, total-before)
	for i, q := range []struct {
		sql string
		n   int
	}{
		{`DELETE FROM ex_fts_aged_data WHERE id IN (SELECT id FROM ex_fts_aged_data WHERE id>10 ORDER BY id LIMIT ?)`, 256},
		{`DELETE FROM ex_fts_aged_idx WHERE (segid,term) IN (SELECT segid,term FROM ex_fts_aged_idx LIMIT ?)`, 256},
		{`DELETE FROM ex_fts_aged_docsize WHERE id IN (SELECT id FROM ex_fts_aged_docsize ORDER BY id LIMIT ?)`, 256},
	} {
		for n := q.n; ; {
			var gone int64
			held, err := r.step(func(tx *sql.Tx) error {
				res, err := tx.ExecContext(r.ctx, q.sql, n)
				if err == nil {
					gone, err = res.RowsAffected()
				}
				if err == nil && i == 0 { // nearly all of the index, a page each
					before += gone * agingPageSize
					err = agingSet(r.ctx, tx, agingDropDone, before)
				}
				return err
			})
			if err != nil {
				return fmt.Errorf("drop the replaced full-text index: %w", err)
			}
			if gone == 0 {
				break
			}
			n = r.adapt(n, held, 16, 1<<15)
			if i == 0 {
				r.did(gone * agingPageSize)
			}
			if err := r.trim(); err != nil {
				return err
			}
		}
	}
	_, err = r.step(func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(r.ctx, `DROP TABLE ex_fts_aged`); err != nil {
			return err
		}
		return agingSet(r.ctx, tx, agingPhase, phaseIdle)
	})
	return err
}

// ---- 3. delete ----

func (r *agingRun) deleteAll() error {
	due := false
	for _, tg := range r.opt.Targets {
		due = due || tg.Delete
	}
	blobsDue, err := agingGet(r.ctx, r.conn, agingBlobsDue)
	if err != nil || !due && blobsDue == 0 {
		return err
	}
	// A blob file is removed right after the commit that drops its last reference: a
	// power loss must not bring that reference back.
	if _, err := r.conn.ExecContext(r.ctx, `PRAGMA synchronous=FULL`); err != nil {
		return err
	}
	var legacy int
	if err := r.conn.QueryRowContext(r.ctx, `SELECT count(*) FROM (SELECT 1 FROM exchanges WHERE path<>'' LIMIT 1)`).Scan(&legacy); err != nil {
		return err
	}
	for _, tg := range r.opt.Targets {
		if tg.Delete {
			if err := r.deleteHost(tg, legacy > 0); err != nil {
				return err
			}
		}
	}
	// Set by a run that was killed between a commit and its files, or left because the
	// old layout may still point at them.
	if blobsDue, err = agingGet(r.ctx, r.conn, agingBlobsDue); err != nil || blobsDue == 0 {
		return err
	}
	if err := r.collectBlobs(); err != nil {
		return err
	}
	_, err = r.step(func(tx *sql.Tx) error { return agingSet(r.ctx, tx, agingBlobsDue, 0) })
	return err
}

// collectBlobs does what gcBlobs does without holding the lock for the whole sweep:
// candidates are found outside it, and each is checked again inside before it goes.
func (r *agingRun) collectBlobs() error {
	legacy := map[string]struct{}{} // the old layout is never written again
	if err := r.t.legacyBlobRefs(legacy); err != nil {
		return err
	}
	const inUse = `SELECT EXISTS(SELECT 1 FROM blob_refs WHERE hash=?)`
	return filepath.WalkDir(filepath.Join(r.t.dir, "_blobs", "sha256"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		if err := r.goOn(); err != nil {
			return err
		}
		hash := strings.TrimSuffix(d.Name(), ".bin")
		if _, ok := legacy[hash]; ok {
			return nil
		}
		var used bool
		if err := r.conn.QueryRowContext(r.ctx, inUse, hash).Scan(&used); err != nil || used {
			return err
		}
		// A body is written to its file just before its reference, both under the lock.
		_, _, err = r.hold(func() error {
			if err := r.conn.QueryRowContext(r.ctx, inUse, hash).Scan(&used); err != nil || used {
				return err
			}
			_ = os.Remove(p)
			return nil
		})
		return err
	})
}

func (r *agingRun) deleteHost(tg AgingTarget, legacy bool) error {
	var ts, rowid int64 = -1 << 62, 0
	limit := 32
	indexed := ``
	if r.t.fts {
		indexed = ` AND NOT EXISTS (SELECT 1 FROM ex_fts_docsize d WHERE d.id=e.rowid)`
	}
	for {
		if err := r.goOn(); err != nil {
			return err
		}
		rows, err := r.conn.QueryContext(r.ctx, `SELECT e.rowid,e.ts,e.id FROM exchanges e JOIN exchange_bodies b ON b.id=e.id
WHERE e.host=? AND e.ts<=? AND (e.ts,e.rowid)>(?,?) AND e.path='' AND b.packed IS NOT NULL`+indexed+`
ORDER BY e.ts,e.rowid LIMIT ?`, tg.Host, tg.UpTo, ts, rowid, limit)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&rowid, &ts, &id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		var held, waited time.Duration
		asked := false
		if err := r.opt.Delete(tg, ids, func(keep map[string]bool, still func() (bool, error)) error {
			drop := make([]string, 0, len(ids))
			for _, id := range ids {
				if !keep[id] {
					drop = append(drop, id)
				}
			}
			if len(drop) == 0 {
				asked = true
				r.res.KeptBound += int64(len(ids))
				return nil
			}
			var err error
			held, waited, err = r.hold(func() error {
				if still != nil {
					if ok, err := still(); err != nil || !ok {
						return err
					}
				}
				asked = true
				return r.deleteBatch(tg.Host, drop, ts, legacy)
			})
			if err == nil && asked {
				r.res.KeptBound += int64(len(ids) - len(drop))
				r.res.Deleted += int64(len(drop))
			}
			return err
		}); err != nil {
			return err
		}
		if !asked {
			return nil // the host is held again
		}
		if err := r.rest(held, waited); err != nil {
			return err
		}
		limit = r.adapt(limit, held, 1, 500)
		r.did(int64(len(ids)))
		if err := r.trim(); err != nil {
			return err
		}
	}
}

// deleteBatch removes exchanges with all that belongs to them, and the blob files no
// other exchange uses. Callers must hold wmu.
func (r *agingRun) deleteBatch(host string, ids []string, newest int64, legacy bool) error {
	marks := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	var hashes []string
	err := r.tx(func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(r.ctx, `SELECT DISTINCT hash FROM blob_refs WHERE exchange_id IN (`+marks+`)`, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var h string
			if err := rows.Scan(&h); err != nil {
				rows.Close()
				return err
			}
			hashes = append(hashes, h)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		n, err := r.t.deleteWhere(tx, `id IN (`+marks+`)`, args...)
		if err != nil {
			return err
		}
		if len(hashes) > 0 {
			if err := agingSet(r.ctx, tx, agingBlobsDue, 1); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(r.ctx, `INSERT INTO aging_hosts(host,deleted,deleted_to,deleted_at) VALUES(?,?,?,?)
ON CONFLICT(host) DO UPDATE SET deleted=deleted+excluded.deleted,
 deleted_to=max(deleted_to,excluded.deleted_to), deleted_at=excluded.deleted_at`, host, n, newest, time.Now().Unix())
		return err
	})
	if err != nil {
		return err
	}
	// As after every other deletion: nothing remembered may lead to these exchanges.
	r.t.clearSignalCache()
	r.t.invalidateCausalState()
	if len(hashes) == 0 || legacy {
		return nil
	}
	for _, h := range hashes {
		var one int
		err := r.conn.QueryRowContext(r.ctx, `SELECT 1 FROM blob_refs WHERE hash=? LIMIT 1`, h).Scan(&one)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		p, err := r.t.blobPath(h)
		if err != nil {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil // blobs_due stays set for the collector
		}
	}
	return agingSet(r.ctx, r.conn, agingBlobsDue, 0)
}

// ---- 4. shrink ----

// trim keeps the list of free pages short while a step frees more of them. A list that was
// long when the run began never gets longer than the shortest it has been since: the new
// index may have used it up, and then it is as good as any other.
func (r *agingRun) trim() error {
	if !r.t.incrementalVacuum || r.opt.finish {
		return nil
	}
	var free int64
	if err := r.conn.QueryRowContext(r.ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
		return err
	}
	r.keep = min(r.keep, max(free, agingTrim/2))
	if free < r.keep+agingTrim/2 {
		return nil
	}
	return r.shrink(r.keep)
}

// shrink returns free pages to the filesystem until no more than keep are left.
func (r *agingRun) shrink(keep int64) error {
	if !r.t.incrementalVacuum {
		slog.Info("[traffic] aging cannot shrink the index file: it has no incremental vacuum")
		return nil
	}
	for {
		if err := r.goOn(); err != nil {
			return err
		}
		var before, after int64
		held, waited, err := r.hold(func() error {
			if err := r.conn.QueryRowContext(r.ctx, `PRAGMA freelist_count`).Scan(&before); err != nil || before <= keep {
				after = before
				return err
			}
			if _, err := r.conn.ExecContext(r.ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, min(int64(r.pages), before-keep))); err != nil {
				return err
			}
			return r.conn.QueryRowContext(r.ctx, `PRAGMA freelist_count`).Scan(&after)
		})
		if err != nil {
			return fmt.Errorf("return free pages: %w", err)
		}
		if r.meter.step == agingShrink {
			r.did((before - after) * agingPageSize)
		}
		if after <= keep || after >= before {
			return nil
		}
		r.pages = r.adapt(r.pages, held, 16, reclaimChunkPages)
		if err := r.rest(held, waited); err != nil {
			return err
		}
	}
}
