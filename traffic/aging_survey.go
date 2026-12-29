package traffic

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"
)

// Read-only views of aging: what is there, what a run would change, and what the
// notes beside a search say.

// AgingHost is one recorded host.
type AgingHost struct {
	Host      string
	Requests  int64
	Newest    int64 // capture time of its newest exchange, unix seconds
	Imported  int64 // when traffic of it last came from a HAR file or an archive, 0 = never
	Deleted   int64 // exchanges aging has deleted so far
	DeletedAt int64
}

// AgingHosts lists every recorded host, with what aging has done to it.
func (t *Traffic) AgingHosts(ctx context.Context) ([]AgingHost, error) {
	rows, err := t.db.QueryContext(ctx, `SELECT x.host,x.n,x.newest,COALESCE(i.imported_at,0),COALESCE(a.deleted,0),COALESCE(a.deleted_at,0)
FROM (SELECT host, count(*) AS n, max(ts) AS newest FROM exchanges GROUP BY host) x LEFT JOIN aging_hosts a ON a.host=x.host
LEFT JOIN aging_imports i ON i.host=x.host`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgingHost
	for rows.Next() {
		var h AgingHost
		if err := rows.Scan(&h.Host, &h.Requests, &h.Newest, &h.Imported, &h.Deleted, &h.DeletedAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// NewestOfHost is the capture time of a recorded host's newest exchange, and the time of
// its last import.
func (t *Traffic) NewestOfHost(ctx context.Context, host string) (ts, imported int64, err error) {
	err = t.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT max(ts) FROM exchanges WHERE host=?1),0),
COALESCE((SELECT imported_at FROM aging_imports WHERE host=?1),0)`, host).Scan(&ts, &imported)
	return ts, imported, err
}

// IndexBytes is the size of the index file with its log.
func (t *Traffic) IndexBytes() int64 { return t.indexBytes() }

// HostsOf counts the given exchanges that still exist, per recorded host.
func (t *Traffic) HostsOf(ctx context.Context, ids []string) (map[string]int64, error) {
	out := map[string]int64{}
	for _, id := range ids {
		var host string
		err := t.db.QueryRowContext(ctx, `SELECT host FROM exchanges WHERE id=?`, id).Scan(&host)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[host]++
	}
	return out, nil
}

// AgingSizes are estimated bytes of a host in the index file.
type AgingSizes struct {
	Now      int64
	Packed   int64 // once compressed and out of the full-text index
	InIndex  int64 // the part of Now that is full-text index
	ToPack   int64 // exchanges not compressed yet
	RawBytes int64 // their content
}

// AgingFile describes the index file.
type AgingFile struct {
	Bytes     int64 `json:"bytes"`
	Free      int64 `json:"free"`       // pages in it that hold nothing
	FullText  int64 `json:"full_text"`  // the full-text index
	DiskFree  int64 `json:"disk_free"`  // on its filesystem, -1 when unknown
	CanShrink bool  `json:"can_shrink"` // it can return freed pages
	// Pending is by how much the file changes when a replacement of the full-text index that
	// was begun is completed, without the exchanges that leave.
	Pending int64 `json:"pending"`
}

const (
	agingSampleHost = 16
	agingSampleAll  = 400
)

// AgingEstimator turns samples into sizes. The full-text index cannot be divided
// between exchanges exactly without reading all of it, so each exchange is charged by
// the length of its text.
type AgingEstimator struct {
	t       *Traffic
	File    AgingFile
	perText float64 // bytes of full-text index per byte of indexed text
	// IndexNeeds is about what a full-text index without the packed exchanges takes.
	IndexNeeds int64
}

// agingIndexMargin: a new index holds merged segments and their sources for a while.
const agingIndexMargin = 1.3

// NewAgingEstimator takes the samples. For IndexNeeds the targets count as packed.
func (t *Traffic) NewAgingEstimator(ctx context.Context, targets []AgingTarget) (*AgingEstimator, error) {
	e := &AgingEstimator{t: t}
	e.File = AgingFile{Bytes: t.indexBytes(), DiskFree: -1, CanShrink: t.incrementalVacuum}
	if free, ok := t.agingFree(); ok {
		e.File.DiskFree = free
	}
	var free, page int64
	if err := t.db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
		return nil, err
	}
	if err := t.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&page); err != nil {
		return nil, err
	}
	e.File.Free = free * page
	if !t.fts {
		return e, nil
	}
	pages, err := ftsPages(ctx, t.db, "ex_fts")
	if err != nil {
		return nil, err
	}
	e.File.FullText = pages * page
	if t.aging.oldFTS.Load() {
		if old, err := ftsPages(ctx, t.db, "ex_fts_aged"); err == nil {
			e.File.FullText += old * page
		}
	}
	needs, replaced, err := agingLeft(ctx, t.db)
	if err != nil {
		return nil, err
	}
	e.File.Pending = int64(float64(needs)/agingIndexMargin) - replaced
	defer func() {
		if replaced > 0 {
			e.IndexNeeds = needs // what a run checks then
		}
	}()
	var docs, lo, hi int64
	if err := t.db.QueryRowContext(ctx, `SELECT count(*),COALESCE(min(id),0),COALESCE(max(id),0) FROM ex_fts_docsize`).Scan(&docs, &lo, &hi); err != nil || docs == 0 {
		return e, err
	}
	upTo := make(map[string]int64, len(targets))
	for _, tg := range targets {
		upTo[tg.Host] = tg.UpTo
	}
	var text, stays, n int64
	next := lo
	for range min(docs, agingSampleAll) {
		// A small index is read whole, each exchange once.
		from := next
		if docs > agingSampleAll {
			from = lo + rand.Int64N(hi-lo+1)
		}
		var rowid int64
		err := t.db.QueryRowContext(ctx, `SELECT id FROM ex_fts_docsize WHERE id>=? ORDER BY id LIMIT 1`, from).Scan(&rowid)
		if errors.Is(err, sql.ErrNoRows) {
			continue // the last ones were deleted just now
		}
		if err != nil {
			return nil, err
		}
		next = rowid + 1
		s, ok, err := e.sample(ctx, rowid)
		if err != nil {
			return nil, err
		}
		if ok {
			text += s.text
			n++
			if to, due := upTo[s.host]; !s.isPacked && !(due && s.ts <= to) {
				stays += s.text
			}
		}
	}
	if text > 0 {
		e.IndexNeeds = int64(float64(pages*page) * float64(stays) / float64(text) * agingIndexMargin)
		e.perText = float64(pages*page) / (float64(text) / float64(n) * float64(docs))
	}
	return e, nil
}

type agingSample struct {
	raw, stored, packed, meta, text int64
	isPacked, indexed               bool
	host                            string
	ts                              int64
}

// sample reads one exchange. ok is false when it is gone or damaged.
func (e *AgingEstimator) sample(ctx context.Context, rowid int64) (s agingSample, ok bool, err error) {
	rows, err := e.t.db.QueryContext(ctx, storedExchangeSQL+`,b.is_packed,COALESCE((SELECT length(packed) FROM exchange_bodies WHERE id=e.id),0),e.host,e.ts
FROM exchanges e JOIN `+BodiesSQL+` b ON b.id=e.id WHERE e.rowid=?`, rowid)
	if damagedRow(err) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return s, false, rows.Err()
	}
	var x storedExchange
	var packed int64
	if err := x.scan(rows, &s.isPacked, &packed, &s.host, &s.ts); err != nil {
		return s, false, err
	}
	rows.Close()
	s.raw = int64(x.row.size())
	if !s.isPacked {
		if p, err := packRow(x.row); err == nil {
			packed = int64(len(p))
		}
	}
	const other = 48 // id, record header
	s.packed = storedBytes(packed + int64(len(packedNoticeReq)+len(packedNoticeResp)) + other)
	s.stored = s.packed
	if !s.isPacked {
		s.stored = storedBytes(s.raw + other)
	}
	// The row in exchanges and its entries in seven indexes.
	s.meta = 2*int64(len(x.url)) + 3*int64(len(s.host)) + 300
	if e.t.fts {
		if err := e.t.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ex_fts_docsize WHERE id=?)`, rowid).Scan(&s.indexed); err != nil {
			return s, false, err
		}
		if s.indexed {
			s.text = int64(len(e.t.storedText(&x)))
		}
	}
	return s, true, nil
}

// storedBytes is the space of a table row: what does not fit on a page moves to
// overflow pages of its own (SQLite file format, "Cell Payload Overflow Pages").
func storedBytes(payload int64) int64 {
	const usable, link = 4096, 4
	const most, least = usable - 35, (usable-12)*32/255 - 23
	if payload <= most {
		return payload + 10
	}
	local := least + (payload-least)%(usable-link)
	if local > most {
		local = least
	}
	return local + 14 + (payload-local+usable-link-1)/(usable-link)*usable
}

// Host estimates one host from up to agingSampleHost of its exchanges, evenly spread
// over time.
func (e *AgingEstimator) Host(ctx context.Context, host string, requests int64) (out AgingSizes, err error) {
	every := max(1, requests/agingSampleHost)
	rows, err := e.t.db.QueryContext(ctx, `SELECT rowid FROM (
SELECT rowid, row_number() OVER (ORDER BY ts) AS n FROM exchanges WHERE host=?) WHERE n%?=0 LIMIT ?`, host, every, 2*agingSampleHost)
	if err != nil {
		return out, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return out, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}
	var n int64
	for _, id := range ids {
		s, ok, err := e.sample(ctx, id)
		if err != nil {
			return out, err
		}
		if !ok {
			continue
		}
		n++
		index := int64(float64(s.text) * e.perText)
		out.Now += s.stored + s.meta + index
		out.InIndex += index
		out.Packed += s.packed + s.meta
		if !s.isPacked {
			out.ToPack++
			out.RawBytes += s.raw
		}
	}
	if n == 0 {
		return AgingSizes{}, nil
	}
	for _, v := range []*int64{&out.Now, &out.Packed, &out.InIndex, &out.ToPack, &out.RawBytes} {
		*v = int64(float64(*v) / float64(n) * float64(requests))
	}
	return out, nil
}

// ftsPages counts the pages of a full-text index from fts5's own description of its
// segments (row 10 of the data table), which takes one read. Counting them in the
// table would read the whole index.
func ftsPages(ctx context.Context, q sqlQuerier, table string) (int64, error) {
	var b []byte
	if err := q.QueryRowContext(ctx, `SELECT block FROM `+table+`_data WHERE id=10`).Scan(&b); err != nil {
		return 0, err
	}
	bad := fmt.Errorf("unknown layout of the full-text index %s", table)
	if len(b) < 4 {
		return 0, bad
	}
	b = b[4:]
	v2 := len(b) >= 4 && binary.BigEndian.Uint32(b) == 0xFF000001
	if v2 {
		b = b[4:]
	}
	ok := true
	next := func() int64 {
		var v uint64
		for i := 0; ; i++ {
			if i >= len(b) || i > 8 {
				ok = false
				return 0
			}
			if i == 8 {
				v = v<<8 | uint64(b[i])
			} else {
				v = v<<7 | uint64(b[i]&0x7f)
			}
			if i == 8 || b[i] < 0x80 {
				b = b[i+1:]
				return int64(v)
			}
		}
	}
	levels := next()
	next() // segments
	next() // write counter
	var pages int64
	for l := int64(0); l < levels && ok; l++ {
		next() // inputs of a running merge
		for segs := next(); segs > 0 && ok; segs-- {
			next() // segment id
			first := next()
			last := next()
			if last >= first {
				pages += last - first + 1
			}
			if v2 {
				next() // origins
				next()
				pages += next() // tombstone pages
				next()          // tombstones
				next()          // entries
			}
		}
	}
	if !ok {
		return 0, bad
	}
	return pages, nil
}

// AgingNote says what a search on a host cannot find.
type AgingNote struct {
	// Unsearchable exchanges are listed and can be opened, but their text is not in
	// the full-text index. More means there are more than that.
	Unsearchable int64 `json:"unsearchable"`
	More         bool  `json:"more"`
	Deleted      int64 `json:"deleted"`
	DeletedAt    int64 `json:"deleted_at"`
}

// agingNote counts for the hosts the condition selects; "" selects all. cond names the
// column host, which both tables have.
func (t *Traffic) agingNote(cond string, args ...any) (n AgingNote, err error) {
	if cond == "" {
		cond = "1=1"
	}
	var packed int64
	if err := t.db.QueryRow(`SELECT COALESCE(sum(packed),0),COALESCE(sum(deleted),0),COALESCE(max(deleted_at),0) FROM aging_hosts WHERE `+cond, args...).
		Scan(&packed, &n.Deleted, &n.DeletedAt); err != nil {
		return n, err
	}
	rotated := t.aging.rotated.Load()
	if !t.fts || rotated == 0 || packed == 0 {
		return n, nil
	}
	err = t.db.QueryRow(`SELECT count(*) FROM (SELECT 1 FROM exchanges e
WHERE e.host IN (SELECT host FROM aging_hosts WHERE packed>0 AND `+cond+`) AND e.rowid<=?
AND NOT EXISTS (SELECT 1 FROM ex_fts_docsize d WHERE d.id=e.rowid)
AND NOT EXISTS (SELECT 1 FROM ex_fts_pending p WHERE p.rowid=e.rowid) LIMIT ?)`,
		append(append([]any{}, args...), rotated, agingNoteMax+1)...).Scan(&n.Unsearchable)
	if n.Unsearchable > agingNoteMax {
		n.Unsearchable, n.More = agingNoteMax, true
	}
	return n, err
}

// PageAgingNote is the note for the traffic list with this filter.
func (t *Traffic) PageAgingNote(f PageQuery) (AgingNote, error) {
	if f.MatchNone {
		return AgingNote{}, nil
	}
	var conds []string
	var args []any
	if h := strings.TrimSpace(f.Host); h != "" {
		conds, args = append(conds, "host LIKE ?"), append(args, "%"+h+"%")
	}
	if len(f.Hosts) > 0 {
		conds = append(conds, "host IN (?"+strings.Repeat(",?", len(f.Hosts)-1)+")")
		for _, h := range f.Hosts {
			args = append(args, h)
		}
	}
	return t.agingNote(strings.Join(conds, " AND "), args...)
}

// AgingState reports whether one exchange is compressed and whether a text search can
// find it.
func (t *Traffic) AgingState(id string) (packed, searchable bool, err error) {
	var rowid int64
	err = t.db.QueryRow(`SELECT e.rowid, COALESCE(b.packed IS NOT NULL,0) FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id WHERE e.id=?`, id).Scan(&rowid, &packed)
	if err != nil || !t.fts || !packed {
		return packed, true, err
	}
	err = t.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM ex_fts_docsize WHERE id=?)`, rowid).Scan(&searchable)
	return packed, searchable, err
}

// agentAgingNote is what traffic_search adds to its result. Without it an agent would
// take "nothing found" for proof.
func (t *Traffic) agentAgingNote(host string, bodySearch bool) string {
	name, _, err := normalizeSearchHost(host)
	if err != nil {
		return ""
	}
	n, err := t.agingNote("lower(host)=?", name)
	if err != nil {
		return ""
	}
	var out string
	if bodySearch && n.Unsearchable > 0 {
		count := fmt.Sprint(n.Unsearchable)
		if n.More {
			count = "more than " + count
		}
		out += "\nNOTE: " + count + " older exchanges of this host are compressed and NOT covered by body_contains. An empty or short result does not show that the text is absent. Search them by URL (contains) and read them with traffic_get."
	}
	if n.Deleted > 0 {
		out += fmt.Sprintf("\nNOTE: %d older exchanges of this host were deleted by the traffic retention (last on %s) and cannot be found here.",
			n.Deleted, time.Unix(n.DeletedAt, 0).UTC().Format(time.DateOnly))
	}
	return out
}
