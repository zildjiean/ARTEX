package traffic

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rand.Uint32())
	}
	return b
}

func TestPackRowRoundTrip(t *testing.T) {
	for name, r := range map[string]bodyRow{
		"empty":        {},
		"empty bodies": {reqHead: "a", respHead: "b", reqBody: []byte{}, respBody: []byte{}},
		"null request": {reqHead: "GET / HTTP/1.1\n", respHead: "HTTP 200\n", respBody: []byte("ok")},
		"null answer":  {reqHead: "GET / HTTP/1.1\n", respHead: "HTTP 200\n", reqBody: []byte("ok")},
		"not utf-8":    {reqHead: "GET /\xff\x00 HTTP/1.1\n", respHead: "HTTP 200\n", respBody: []byte{0, 0xff, 0xfe}},
		"random":       {reqHead: "x", respHead: "y", reqBody: randomBytes(5000), respBody: randomBytes(200000)},
		"text":         {reqHead: headDict, respHead: headDict, respBody: bytes.Repeat([]byte("<p>hello</p>"), 20000)},
	} {
		p, err := packRow(r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := unpackRow(p)
		if err != nil || !got.equal(r) {
			t.Fatalf("%s: does not come back equal: %v", name, err)
		}
	}
}

// Every single changed or missing byte is an error, never other content or a panic.
func TestDamagedPackedRow(t *testing.T) {
	r := bodyRow{reqHead: "GET / HTTP/1.1\nHost: example.com\n", respHead: "HTTP 200\n", reqBody: []byte("a=1"), respBody: bytes.Repeat([]byte("text "), 50)}
	p, err := packRow(r)
	if err != nil {
		t.Fatal(err)
	}
	for i := range p {
		for _, x := range []byte{1, 0x80, 0xff} {
			bad := bytes.Clone(p)
			bad[i] ^= x
			if got, err := unpackRow(bad); err == nil && !got.equal(r) {
				t.Fatalf("byte %d changed by %x: wrong content without an error", i, x)
			}
		}
		if _, err := unpackRow(p[:i]); err == nil {
			t.Fatalf("cut at %d: no error", i)
		}
	}
}

// packedBomb is a well-formed row whose body stream expands to size bytes while its
// header says declared.
func packedBomb(t *testing.T, size, declared int) []byte {
	t.Helper()
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, flate.BestCompression)
	if _, err := io.CopyN(w, zeros{}, int64(size)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	p := []byte{packVersion, 2, 0, 0, 0}
	p = binary.AppendUvarint(p, uint64(declared))
	p = append(p, packStored, 0, 0, 0, 0, 0, packFlate)
	p = binary.AppendUvarint(p, uint64(z.Len()))
	p = binary.LittleEndian.AppendUint32(p, crc32.ChecksumIEEE(make([]byte, min(declared, 1<<20))))
	return append(p, z.Bytes()...)
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestDecompressionBomb(t *testing.T) {
	for _, declared := range []int{100, 512 << 20} {
		p := packedBomb(t, 2*maxPackedRaw, declared)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, err := unpackRow(p); err == nil {
			t.Fatal("a bomb was unpacked")
		}
		runtime.ReadMemStats(&after)
		if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
			t.Fatalf("declared %d: %d bytes allocated", declared, n)
		}
	}
	if _, err := packRow(bodyRow{respBody: make([]byte, maxPackedRaw+1)}); err == nil {
		t.Fatal("a row over the limit was packed")
	}
}

// Every read of exchange_bodies must go through BodiesSQL. The scan covers the whole
// repository and does not try to tell which columns a query wants, so a new reader
// anywhere fails here.
func TestEveryBodyReaderUnpacks(t *testing.T) {
	reads := regexp.MustCompile(`(?is)(\w+)\s+(FROM|JOIN)\s+exchange_bodies\b|(FROM|JOIN)\s+exchange_bodies\b`)
	own := map[string]bool{"aging.go": true, "aging_pack.go": true, "aging_survey.go": true, "aging_unpack.go": true}
	readers := 0
	err := filepath.WalkDir("..", func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == "node_modules" || n == ".git" || n == "web" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if !bytes.Contains(bytes.ToLower(b), []byte("exchange_bodies")) && !bytes.Contains(b, []byte("BodiesSQL+")) {
			return nil // the expression below is slow on the whole source
		}
		src := string(b)
		readers += strings.Count(src, "BodiesSQL+")
		if filepath.Dir(p) == filepath.Join("..", "traffic") && own[d.Name()] {
			return nil
		}
		for _, m := range reads.FindAllStringSubmatchIndex(src, -1) {
			if m[2] < 0 || !strings.EqualFold(src[m[2]:m[3]], "DELETE") {
				t.Errorf("%s:%d reads exchange_bodies past BodiesSQL", p, 1+strings.Count(src[:m[0]], "\n"))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if readers < 6 {
		t.Fatalf("found %d readers through BodiesSQL, want at least the 6 known ones", readers)
	}
}

// The lists of the upstream version read substr() of a body through a LEFT JOIN. Both
// forms must stay a lookup by key.
func TestBodiesSQLKeepsKeyLookup(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, q := range []string{
		`SELECT resp_body FROM ` + BodiesSQL + ` WHERE id=?`,
		`SELECT substr(b.resp_body,1,100) FROM exchanges e LEFT JOIN ` + BodiesSQL + ` b ON b.id=e.id WHERE e.id=?`,
		`SELECT substr(b.resp_body,1,100) FROM exchanges e JOIN ` + BodiesSQL + ` b ON b.id=e.id WHERE e.host=?`,
	} {
		plan := queryPlan(t, tr, q, "x")
		if strings.Contains(plan, "SCAN") || strings.Contains(plan, "MATERIALIZE") {
			t.Errorf("%s\n%s", q, plan)
		}
	}
}

// ---- runs ----

func agingAll(targets ...AgingTarget) AgingOptions {
	return AgingOptions{
		Targets: targets,
		Allowed: func(AgingTarget) bool { return true },
		Delete: func(_ AgingTarget, _ []string, remove func(map[string]bool, func() (bool, error)) error) error {
			return remove(nil, nil)
		},
	}
}

func runAging(t testing.TB, tr *Traffic, opt AgingOptions) AgingResult {
	t.Helper()
	res, err := tr.RunAging(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func future() int64 { return time.Now().Add(time.Hour).Unix() }

type exchangeText struct{ req, resp string }

func allTexts(t testing.TB, tr *Traffic) map[string]exchangeText {
	t.Helper()
	rows, err := tr.db.Query(`SELECT id FROM exchanges`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	out := map[string]exchangeText{}
	for _, id := range ids {
		req, resp, err := tr.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		out[id] = exchangeText{req, resp}
	}
	return out
}

func found(t testing.TB, tr *Traffic, text string) int {
	t.Helper()
	_, n, err := tr.Page(PageQuery{Body: text, RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func ids(t testing.TB, tr *Traffic, host string) []string {
	t.Helper()
	rows, _, err := tr.Page(PageQuery{Hosts: []string{host}, RespMin: -1, RespMax: -1}, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return out
}

func seed(tr *Traffic, host string, n int, mark string) {
	for i := range n {
		tr.record(newFlow(host, "POST", fmt.Sprintf("/%s/%d", mark, i), []byte(fmt.Sprintf(`{"n":%d}`, i)),
			[]byte(fmt.Sprintf(`{"text":"%s-%d","pad":"%s"}`, mark, i, strings.Repeat("lorem ipsum ", 30)))))
	}
}

func integrity(t testing.TB, tr *Traffic) {
	t.Helper()
	rows, err := tr.db.Query(`PRAGMA integrity_check`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		// The replaced index is taken apart in pieces, so it alone may be incomplete.
		if err := rows.Scan(&s); err != nil || s != "ok" && !strings.Contains(s, "ex_fts_aged") {
			t.Fatalf("integrity: %s %v", s, err)
		}
	}
	rows.Close()
	if _, err := tr.db.Exec(`INSERT INTO ex_fts(ex_fts) VALUES('integrity-check')`); err != nil {
		t.Fatalf("full-text index: %v", err)
	}
}

// The whole of the first rule: an aged host is out of the word search and compressed,
// everything about it can still be read, and the others are untouched.
func TestAgingPacksAndLeavesTheIndex(t *testing.T) {
	tr, dir := openTraffic(t)
	seed(tr, "old.example.com", 40, "oldmark")
	seed(tr, "new.example.com", 40, "newmark")
	big := bytes.Repeat([]byte("spilled words "), 40000)
	tr.record(newFlow("old.example.com", "GET", "/big", nil, big, withRespType("text/plain")))
	tr.record(newFlow("new.example.com", "GET", "/big2", nil, append(big, "tailmark"...), withRespType("text/plain")))
	before := allTexts(t, tr)
	if found(t, tr, "oldmark-7") != 1 || found(t, tr, "newmark-7") != 1 {
		t.Fatal("seed is not searchable")
	}

	res := runAging(t, tr, agingAll(AgingTarget{Host: "old.example.com", UpTo: future()}))
	if res.Packed != 41 || res.Deleted != 0 || res.Skipped != 0 || res.Stopped != "" || res.PackedBytes >= res.RawBytes {
		t.Fatalf("%+v", res)
	}
	after := allTexts(t, tr)
	if len(after) != len(before) {
		t.Fatalf("%d exchanges, want %d", len(after), len(before))
	}
	for id, b := range before {
		if after[id] != b {
			t.Fatalf("exchange %s changed", id)
		}
	}
	if found(t, tr, "oldmark-7") != 0 {
		t.Fatal("compressed traffic is still in the word search")
	}
	if found(t, tr, "newmark-7") != 1 || found(t, tr, "tailmark") != 1 {
		t.Fatal("other traffic left the word search")
	}
	rows, n, err := tr.Page(PageQuery{Host: "old.example", Method: "post", Path: "oldmark", Status: "2xx", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || n != 40 || len(rows) != 10 {
		t.Fatalf("list by host, method, path and status: %d %v", n, err)
	}
	seed(tr, "new.example.com", 1, "latermark")
	if found(t, tr, "latermark-0") != 1 {
		t.Fatal("new traffic is not searchable after the index was replaced")
	}
	integrity(t, tr)

	// The notes.
	note, err := tr.PageAgingNote(PageQuery{})
	if err != nil || note.Unsearchable != 41 || note.More {
		t.Fatalf("note %+v %v", note, err)
	}
	if note, _ := tr.PageAgingNote(PageQuery{Host: "new.example"}); note.Unsearchable != 0 {
		t.Fatalf("note for a host without old traffic: %+v", note)
	}
	got := toolText(t, tr, "traffic_search", `{"host":"old.example.com:80","body_contains":"oldmark-7"}`)
	if !strings.Contains(got, "NOT covered by body_contains") || !strings.Contains(got, "41 older") {
		t.Fatalf("agent is not told: %s", got)
	}
	if got := toolText(t, tr, "traffic_search", `{"host":"new.example.com","body_contains":"nothing-like-this"}`); strings.Contains(got, "NOTE") {
		t.Fatalf("needless note: %s", got)
	}
	id := ids(t, tr, "old.example.com")[0]
	if packed, searchable, err := tr.AgingState(id); err != nil || !packed || searchable {
		t.Fatal(packed, searchable, err)
	}

	// A second run has nothing to do.
	if res := runAging(t, tr, agingAll(AgingTarget{Host: "old.example.com", UpTo: future()})); res.Packed+res.Reindexed != 0 {
		t.Fatalf("second run: %+v", res)
	}

	// The same after a restart.
	tr.Close()
	tr2, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr2.Close()
	if after[id] != allTexts(t, tr2)[id] {
		t.Fatal("changed by a restart")
	}
	if note, _ := tr2.PageAgingNote(PageQuery{}); note.Unsearchable != 41 {
		t.Fatalf("note after a restart: %+v", note)
	}
}

// Every reader of the store gives the same answer before and after.
func TestReadersSeeNoDifference(t *testing.T) {
	tr, _ := openTraffic(t)
	seed(tr, "a.example.com", 5, "mark")
	since := time.Now().Add(-time.Hour).Unix()
	read := func() string {
		var b strings.Builder
		har, _, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
		if err != nil {
			t.Fatal(err)
		}
		har.Log.Creator = HARCreator{}
		b.WriteString(mustJSON(t, har))
		if err := tr.ReadEvidence(context.Background(), ids(t, tr, "a.example.com"), func(e EvidenceExchange) error {
			b.WriteString(mustJSON(t, e))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		status, n, hash, ok, err := tr.LatestProbeResponse("a.example.com", "/mark/3", since)
		fmt.Fprintln(&b, status, n, hash, ok, err)
		b.WriteString(toolText(t, tr, "traffic_get", `{"id":"`+ids(t, tr, "a.example.com")[2]+`"}`))
		dir := t.TempDir()
		if _, _, err := tr.ExportHosts([]string{"a.example.com"}, dir); err != nil {
			t.Fatal(err)
		}
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				c, _ := os.ReadFile(p)
				b.Write(c)
			}
			return nil
		})
		return b.String()
	}
	before := read()
	runAging(t, tr, agingAll(AgingTarget{Host: "a.example.com", UpTo: future()}))
	after := read()
	if before != after {
		t.Fatalf("a reader gives another answer:\n%.3000s\n----\n%.3000s", before, after)
	}
	if strings.Contains(after, "X-ARTEX-Compressed") {
		t.Fatal("a reader shows the notice")
	}
}

func TestAgingDeletes(t *testing.T) {
	tr, dir := openTraffic(t)
	big := bytes.Repeat([]byte("only here "), 40000)
	shared := bytes.Repeat([]byte("in both.. "), 40000)
	seed(tr, "old.example.com", 30, "oldmark")
	tr.record(newFlow("old.example.com", "GET", "/big", nil, big, withRespType("text/plain")))
	tr.record(newFlow("old.example.com", "GET", "/shared", nil, shared, withRespType("text/plain")))
	tr.record(newFlow("keep.example.com", "GET", "/shared", nil, shared, withRespType("text/plain")))
	seed(tr, "keep.example.com", 30, "keepmark")
	bound := ids(t, tr, "old.example.com")[10]
	want := allTexts(t, tr)[bound]

	opt := agingAll(AgingTarget{Host: "old.example.com", UpTo: future(), Delete: true}, AgingTarget{Host: "keep.example.com", UpTo: future()})
	opt.Delete = func(tg AgingTarget, ids []string, remove func(map[string]bool, func() (bool, error)) error) error {
		if tg.Host != "old.example.com" {
			t.Errorf("delete asked for %s", tg.Host)
		}
		return remove(map[string]bool{bound: true}, nil)
	}
	res := runAging(t, tr, opt)
	if res.Deleted != 31 || res.KeptBound != 1 || res.Stopped != "" {
		t.Fatalf("%+v", res)
	}
	if left := ids(t, tr, "old.example.com"); len(left) != 1 || left[0] != bound || allTexts(t, tr)[bound] != want {
		t.Fatalf("left %v", left)
	}
	if n := len(ids(t, tr, "keep.example.com")); n != 31 {
		t.Fatalf("%d of 31 exchanges of the other host", n)
	}
	blobs := 0
	_ = filepath.WalkDir(filepath.Join(dir, "_blobs", "sha256"), func(_ string, d os.DirEntry, _ error) error {
		if d != nil && !d.IsDir() {
			blobs++
		}
		return nil
	})
	if blobs != 1 {
		t.Fatalf("%d body files, want the shared one only", blobs)
	}
	note, _ := tr.PageAgingNote(PageQuery{Host: "old.example"})
	if note.Deleted != 31 || note.DeletedAt == 0 {
		t.Fatalf("%+v", note)
	}
	if got := toolText(t, tr, "traffic_search", `{"host":"old.example.com"}`); !strings.Contains(got, "31 older exchanges of this host were deleted") {
		t.Fatal(got)
	}
	integrity(t, tr)
}

// A deletion that had to wait for the recorder asks again when it has the lock.
func TestAgingAsksAgainAfterTheWait(t *testing.T) {
	tr, _ := openTraffic(t)
	seed(tr, "old.example.com", 6, "mark")
	found(t, tr, "mark") // the recorder's queue is empty
	opt := agingAll(AgingTarget{Host: "old.example.com", UpTo: future(), Delete: true})
	var free atomic.Bool
	opt.Delete = func(_ AgingTarget, _ []string, remove func(map[string]bool, func() (bool, error)) error) error {
		tr.wmu.Lock()
		go func() {
			time.Sleep(200 * time.Millisecond)
			free.Store(true)
			tr.wmu.Unlock()
		}()
		return remove(nil, func() (bool, error) {
			if !free.Load() {
				t.Error("asked before it had the lock")
			}
			return false, nil
		})
	}
	if res := runAging(t, tr, opt); res.Deleted != 0 || res.KeptBound != 0 || res.Stopped != "" {
		t.Fatalf("%+v", res)
	}
	if n := len(ids(t, tr, "old.example.com")); n != 6 || !free.Load() {
		t.Fatalf("%d of 6 left", n)
	}
}

// Exchanges newer than the limit, of a target that is no longer allowed, or of the old
// layout on disk are not touched, whatever the target asks for.
func TestAgingLeavesWhatItMust(t *testing.T) {
	tr, dir := openTraffic(t)
	seed(tr, "a.example.com", 6, "mark")
	seed(tr, "b.example.com", 6, "mark")
	all := ids(t, tr, "a.example.com")
	found(t, tr, "mark") // the recorder's queue is empty
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=1000 WHERE id IN (?,?)`, all[0], all[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('legacy',1000,'a.example.com','GET','/x','http://a.example.com/x',200,'text/plain',0,2,'a.example.com/x/1')`); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "a.example.com/x/1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.example.com/x/1/response.http"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	opt := agingAll(AgingTarget{Host: "a.example.com", UpTo: 2000, Delete: true}, AgingTarget{Host: "b.example.com", UpTo: future(), Delete: true})
	opt.Allowed = func(tg AgingTarget) bool { return tg.Host == "a.example.com" }
	opt.Delete = func(tg AgingTarget, _ []string, remove func(map[string]bool, func() (bool, error)) error) error {
		if tg.Host != "a.example.com" {
			return nil
		}
		return remove(nil, nil)
	}
	res := runAging(t, tr, opt)
	if res.Packed != 2 || res.Deleted != 2 {
		t.Fatalf("%+v", res)
	}
	if n := len(ids(t, tr, "a.example.com")); n != 5 {
		t.Fatalf("%d left, want 4 newer and the legacy one", n)
	}
	if n := len(ids(t, tr, "b.example.com")); n != 6 {
		t.Fatalf("%d of 6 left", n)
	}
	if _, resp, err := tr.Get("legacy"); err != nil || resp != "ok" {
		t.Fatal(resp, err)
	}
}

// While the index is being replaced a search finds the exchanges that are in either.
func TestSearchDuringIndexReplacement(t *testing.T) {
	tr, _ := openTraffic(t)
	seed(tr, "old.example.com", 30, "oldmark")
	seed(tr, "new.example.com", 200, "newmark")
	found(t, tr, "newmark") // the recorder's queue is empty
	steps := 0
	opt := agingAll(AgingTarget{Host: "old.example.com", UpTo: future()})
	opt.Targets = append(opt.Targets, AgingTarget{Host: "none.example.com"})
	opt.Stop = func() string {
		if !tr.aging.oldFTS.Load() {
			return ""
		}
		steps++
		if n := found(t, tr, "newmark-199"); n != 1 {
			t.Errorf("step %d: %d results", steps, n)
		}
		if n := found(t, tr, "newmark"); n != 200 {
			t.Errorf("step %d: %d results of 200", steps, n)
		}
		if steps == 2 {
			seed(tr, "new.example.com", 1, "duringmark")
			if found(t, tr, "duringmark") != 1 {
				t.Error("traffic recorded meanwhile is not found")
			}
			if _, err := tr.DeleteHostsExact([]string{"old.example.com"}); err != nil {
				t.Error(err)
			}
			if found(t, tr, "oldmark") != 0 {
				t.Error("deleted traffic is found")
			}
		}
		return ""
	}
	// Few enough are packed that only the share decides; force it.
	seed(tr, "old.example.com", 60, "oldmark")
	runAging(t, tr, opt)
	if steps < 3 {
		t.Fatalf("only %d steps seen", steps)
	}
	if found(t, tr, "newmark") != 200 || found(t, tr, "duringmark") != 1 {
		t.Fatal("results lost after the replacement")
	}
	integrity(t, tr)
}

// Not even the moment in which the replacement begins hides older traffic.
func TestSearchWhileIndexReplacementBegins(t *testing.T) {
	tr, _ := openTraffic(t)
	seed(tr, "old.example.com", 60, "oldmark")
	seed(tr, "new.example.com", 200, "newmark")
	found(t, tr, "newmark")
	began := make(chan struct{})
	stop := make(chan struct{})
	var searches, missed atomic.Int64
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, n, err := tr.Page(PageQuery{Body: "newmark-199", RespMin: -1, RespMax: -1}, 0, 10)
				if searches.Add(1); err != nil || n != 1 {
					missed.Add(1)
				}
				if rows, err := tr.query("new.example.com", "", "newmark-199", 0, 3); err != nil || len(rows) != 1 {
					missed.Add(1)
				}
			}
		}()
	}
	var once sync.Once
	opt := agingAll(AgingTarget{Host: "old.example.com", UpTo: future()})
	opt.Stop = func() string {
		if tr.aging.oldFTS.Load() {
			once.Do(func() { close(began) })
		}
		return ""
	}
	tr.aging.recording() // the longer pauses
	runAging(t, tr, opt)
	close(stop)
	wg.Wait()
	select {
	case <-began:
	default:
		t.Fatal("the index was not replaced")
	}
	if missed.Load() != 0 || searches.Load() < 20 {
		t.Fatalf("%d of %d searches missed older traffic", missed.Load(), searches.Load())
	}
}

// The way back in the middle of a replacement: with too little disk it says so before it
// writes anything, and otherwise it shows how far it is.
func TestUnpackDuringIndexReplacement(t *testing.T) {
	ctx := context.Background()
	tr, dir := openTraffic(t)
	seed(tr, "old.example.com", 60, "oldmark")
	seed(tr, "keep.example.com", 200, "keepmark")
	found(t, tr, "keepmark")
	opt := agingAll(AgingTarget{Host: "old.example.com", UpTo: future()})
	steps := 0
	opt.Stop = func() string {
		if tr.aging.oldFTS.Load() {
			steps++
		}
		if steps > 3 {
			return "test"
		}
		return ""
	}
	if res := runAging(t, tr, opt); res.Stopped != "test" || res.Reindexed >= 200 {
		t.Fatalf("%+v", res)
	}
	// The dry run knows that the old index goes, and needs room only for the rest of the new one.
	needs, old, err := agingLeft(ctx, tr.db)
	if err != nil || needs <= 0 || old <= 0 {
		t.Fatal(needs, old, err)
	}
	if e, err := tr.NewAgingEstimator(ctx, nil); err != nil || e.IndexNeeds != needs || e.File.Pending != int64(float64(needs)/agingIndexMargin)-old {
		t.Fatalf("%+v %v, %d and %d are left", e, err, needs, old)
	}
	// As with a large index.
	if err := agingSet(ctx, tr.db, agingIndexNeeds, 19<<30); err != nil {
		t.Fatal(err)
	}
	done := func() (n int64) {
		t.Helper()
		n, err := agingGet(ctx, tr.db, agingIndexDone)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := done()
	tr.Close()
	reopen := func() {
		t.Helper()
		var err error
		if tr, err = Open(dir, "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	err = unpack(ctx, dir, &out, func() (int64, bool) { return 10 << 30, true })
	if err == nil || !strings.Contains(err.Error(), "not enough free disk") {
		t.Fatal(err, out.String())
	}
	reopen()
	if after := done(); after != before || !tr.aging.oldFTS.Load() {
		t.Fatalf("%d, before %d", after, before)
	}
	tr.Close()
	// The disk fills up in the middle.
	asked := 0
	err = unpack(ctx, dir, &out, func() (int64, bool) {
		if asked++; asked > 2 {
			return unpackReserve - 1, true
		}
		return 1 << 40, true
	})
	if err == nil {
		t.Fatal("went on on a full disk")
	}
	out.Reset()
	if err := unpack(ctx, dir, &out, func() (int64, bool) { return 1 << 40, true }); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"takes hours", "new index: ", " of 200 exchanges", "old index: ", "60 exchanges unpacked"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in %s", want, out.String())
		}
	}
	reopen()
	defer tr.Close()
	if found(t, tr, "keepmark") != 200 || tr.aging.oldFTS.Load() {
		t.Fatal("the index is not complete")
	}
	integrity(t, tr)
}

// Clearing all traffic in the middle leaves nothing behind for the next run.
func TestDeleteAllDuringIndexReplacement(t *testing.T) {
	tr, _ := openTraffic(t)
	seed(tr, "old.example.com", 60, "oldmark")
	seed(tr, "new.example.com", 100, "newmark")
	opt := agingAll(AgingTarget{Host: "old.example.com", UpTo: future()})
	n := 0
	opt.Stop = func() string {
		if tr.aging.oldFTS.Load() {
			if n++; n == 2 {
				return "test"
			}
		}
		return ""
	}
	if res := runAging(t, tr, opt); res.Stopped != "test" {
		t.Fatalf("%+v", res)
	}
	if _, _, err := tr.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	seed(tr, "new.example.com", 3, "aftermark")
	if found(t, tr, "aftermark") != 3 {
		t.Fatal("not searchable")
	}
	runAging(t, tr, agingAll())
	if note, _ := tr.PageAgingNote(PageQuery{}); note != (AgingNote{}) {
		t.Fatalf("%+v", note)
	}
	integrity(t, tr)
}

// ---- kill ----

// TestAgingChild is the process that TestAgingSurvivesKill kills.
func TestAgingChild(t *testing.T) {
	dir := os.Getenv("ARTEX_AGING_CHILD")
	if dir == "" {
		t.Skip("run by TestAgingSurvivesKill")
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for i := 0; ; i++ { // a recorder that goes on meanwhile
			tr.record(newFlow("live.example.com", "GET", fmt.Sprintf("/live/%d", i), nil, []byte(`{"text":"livemark"}`)))
			time.Sleep(2 * time.Millisecond)
		}
	}()
	fmt.Println("ready")
	res, err := tr.RunAging(context.Background(), killTargets())
	if err != nil {
		t.Fatal(err)
	}
	tr.Close()
	fmt.Println("done", res.Stopped)
	os.Exit(0)
}

func killTargets() AgingOptions {
	return agingAll(AgingTarget{Host: "pack.example.com", UpTo: future()}, AgingTarget{Host: "delete.example.com", UpTo: future(), Delete: true})
}

// Killed at any moment, no exchange is lost or changed that was not to be deleted, and
// the next run completes the work.
func TestAgingSurvivesKill(t *testing.T) {
	if raceEnabled {
		// The child is so slow then that it is killed before it has done anything. CI
		// runs this test in the job without the race detector.
		t.Skip("needs the speed of a build without the race detector")
	}
	tr, dir := openTraffic(t)
	seed(tr, "pack.example.com", 300, "packmark")
	seed(tr, "delete.example.com", 300, "deletemark")
	seed(tr, "keep.example.com", 300, "keepmark")
	for i := range 5 {
		tr.record(newFlow("delete.example.com", "GET", fmt.Sprintf("/blob/%d", i), nil, bytes.Repeat([]byte(fmt.Sprintf("blob %d ", i)), 50000), withRespType("text/plain")))
	}
	want := allTexts(t, tr)
	toDelete := map[string]bool{}
	for _, id := range ids(t, tr, "delete.example.com") {
		toDelete[id] = true
	}
	found(t, tr, "keepmark")
	tr.Close()
	time.Sleep(1100 * time.Millisecond) // the child starts the sequence of the ids again

	kills, finished := 0, false
	phases := map[int64]int{}
	for try := 0; try < 60 && !finished; try++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestAgingChild$", "-test.v")
		cmd.Env = append(os.Environ(), "ARTEX_AGING_CHILD="+dir)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		buf, seen := make([]byte, 4096), ""
		for !strings.Contains(seen, "ready") {
			n, err := out.Read(buf)
			seen += string(buf[:n])
			if err != nil {
				t.Fatalf("child: %s %v", seen, err)
			}
		}
		rest := make(chan string, 1)
		go func() { b, _ := io.ReadAll(out); rest <- string(b) }()
		select {
		case s := <-rest:
			finished = strings.Contains(s, "done")
			if !finished {
				t.Fatalf("child failed: %s", s)
			}
		case <-time.After(time.Duration(5+rand.IntN(60)) * time.Millisecond):
			_ = cmd.Process.Kill()
			<-rest
			kills++
		}
		_ = cmd.Wait()

		tr, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatalf("after kill %d: %v", kills, err)
		}
		phase, _ := agingGet(context.Background(), tr.db, agingPhase)
		phases[phase]++
		got := allTexts(t, tr)
		for id, w := range want {
			g, ok := got[id]
			if !ok && !toDelete[id] {
				t.Fatalf("after kill %d: exchange %s is gone", kills, id)
			}
			if ok && g != w {
				t.Fatalf("after kill %d: exchange %s changed", kills, id)
			}
		}
		if n := found(t, tr, "keepmark"); n != 300 {
			t.Fatalf("after kill %d: %d of 300 found", kills, n)
		}
		integrity(t, tr)
		tr.Close()
	}
	t.Logf("%d kills, phases seen after them: %v", kills, phases)
	if kills == 0 {
		t.Fatal("never killed")
	}

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	runAging(t, tr, killTargets())
	if n := len(ids(t, tr, "delete.example.com")); n != 0 {
		t.Fatalf("%d still there", n)
	}
	if found(t, tr, "packmark") != 0 || found(t, tr, "keepmark") != 300 {
		t.Fatal("the last run did not complete")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "_blobs", "sha256", "*", "*.bin")); len(left) != 0 {
		t.Fatalf("%d body files left", len(left))
	}
	integrity(t, tr)
}

// ---- way back ----

func TestOldVersionShowsNoticeAndUnpackRestores(t *testing.T) {
	tr, dir := openTraffic(t)
	seed(tr, "old.example.com", 50, "oldmark")
	want := allTexts(t, tr)
	runAging(t, tr, agingAll(AgingTarget{Host: "old.example.com", UpTo: future()}))

	// What the version before reads from the table.
	var reqHead, respHead string
	var reqBody, respBody []byte
	if err := tr.db.QueryRow(`SELECT req_head,req_body,resp_head,resp_body FROM exchange_bodies LIMIT 1`).Scan(&reqHead, &reqBody, &respHead, &respBody); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reqHead, "artex -traffic-unpack") || !strings.Contains(respHead, "artex -traffic-unpack") || reqBody != nil || respBody != nil {
		t.Fatalf("%q %q %q %q", reqHead, reqBody, respHead, respBody)
	}
	if _, _, hs := parseStoredResponseHead(respHead); len(hs) != 1 {
		t.Fatalf("the notice is not a valid head: %v", hs)
	}

	var out bytes.Buffer
	if err := Unpack(context.Background(), dir, &out); err == nil {
		t.Fatal("unpacked while the index was open")
	}
	tr.Close()
	if err := Unpack(context.Background(), dir, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "50 exchanges unpacked") {
		t.Fatal(out.String())
	}
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	var packed int
	if err := tr.db.QueryRow(`SELECT count(*) FROM exchange_bodies WHERE packed IS NOT NULL OR req_head LIKE '%Compressed%'`).Scan(&packed); err != nil || packed != 0 {
		t.Fatal(packed, err)
	}
	got := allTexts(t, tr)
	for id, w := range want {
		if got[id] != w {
			t.Fatalf("exchange %s changed", id)
		}
	}
}

// The page count read from fts5's description is the one in the table.
func TestFTSPages(t *testing.T) {
	tr, _ := openTraffic(t)
	for i := range 6 {
		bulkRecord(tr, fmt.Sprintf("h%d.example.com", i), 40, 3000)
	}
	if _, err := tr.DeleteHostsExact([]string{"h1.example.com"}); err != nil {
		t.Fatal(err)
	}
	tr.reaping.Wait()
	var want int64
	if err := tr.db.QueryRow(`SELECT count(*) FROM ex_fts_data WHERE id>10`).Scan(&want); err != nil {
		t.Fatal(err)
	}
	got, err := ftsPages(context.Background(), tr.db, "ex_fts")
	if err != nil || got == 0 || got > want || want > got+got/10+8 {
		t.Fatalf("%d pages, table has %d, %v", got, want, err)
	}
}

func TestStoppedByFullDisk(t *testing.T) {
	tr, _ := openTraffic(t)
	seed(tr, "old.example.com", 5, "oldmark")
	opt := agingAll(AgingTarget{Host: "old.example.com", UpTo: future(), Delete: true})
	opt.MinFree = 1 << 62
	if res := runAging(t, tr, opt); res.Stopped != AgingStopDisk || res.Packed != 0 {
		t.Fatalf("%+v", res)
	}
}

// Without room for a new full-text index the run compresses, changes nothing else, and says
// what is missing. The replacement goes on where it was once there is room.
func TestNoRoomForTheNewIndex(t *testing.T) {
	const keep = 1 << 30
	state := func(tr *Traffic, key string) int64 {
		v, err := agingGet(context.Background(), tr.db, key)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	tr, _ := openTraffic(t)
	seed(tr, "old.example.com", 100, "oldmark")
	seed(tr, "gone.example.com", 50, "gonemark")
	seed(tr, "keep.example.com", 200, "keepmark")
	found(t, tr, "keepmark")
	free := int64(keep)
	tr.aging.free = func() (int64, bool) { return free, true }
	opt := agingAll(AgingTarget{Host: "old.example.com", UpTo: future()}, AgingTarget{Host: "gone.example.com", UpTo: future(), Delete: true})
	opt.MinFree = keep

	before := tr.indexBytes()
	for range 3 {
		res := runAging(t, tr, opt)
		if res.Stopped != AgingStopRoom || res.IndexNeeds <= 0 || res.DiskFree != keep || res.Reserve != keep || res.Reindexed != 0 || res.Deleted != 0 {
			t.Fatalf("%+v", res)
		}
		if state(tr, agingPhase) != phaseIdle || found(t, tr, "oldmark") != 100 || found(t, tr, "keepmark") != 200 {
			t.Fatal("the full-text index was touched")
		}
	}
	if now := tr.indexBytes(); now > before+1<<20 {
		t.Fatalf("the file grew from %d to %d", before, now)
	}

	// Begun, stopped in the middle, and now there is no room for the rest.
	free = 1 << 40
	steps := 0
	opt.Stop = func() string {
		if state(tr, agingPhase) == phaseReindex {
			steps++
		}
		if steps > 3 {
			return "test"
		}
		return ""
	}
	if res := runAging(t, tr, opt); res.Stopped != "test" || res.Progress.Step != "index" || res.Progress.Total != 200 || res.Progress.Seconds == 0 {
		t.Fatalf("%+v", res)
	}
	opt.Stop = nil
	done := state(tr, agingIndexDone)
	free = keep
	if res := runAging(t, tr, opt); done < 200 && (res.Stopped != AgingStopRoom || res.Reindexed != 0 || res.Deleted != 0 || state(tr, agingIndexDone) != done) {
		t.Fatalf("%+v", res)
	}
	if found(t, tr, "keepmark") != 200 {
		t.Fatal("not everything is found meanwhile")
	}
	free = 1 << 40
	res := runAging(t, tr, opt)
	if res.Stopped != "" || res.Reindexed != 200-done || res.Deleted != 50 || res.IndexNeeds != 0 || res.Progress.Seconds != 0 {
		t.Fatalf("%d before, then %+v", done, res)
	}
	if found(t, tr, "oldmark") != 0 || found(t, tr, "keepmark") != 200 {
		t.Fatal("the replacement did not complete")
	}
	integrity(t, tr)
}

// A replacement that takes several runs says each time how far it is, and the speed it
// measured outlives the run.
func TestAgingProgressOverRuns(t *testing.T) {
	old := agingMeasure
	agingMeasure = time.Millisecond
	defer func() { agingMeasure = old }()
	ctx := context.Background()
	tr, _ := openTraffic(t)
	seed(tr, "old.example.com", 100, "oldmark")
	seed(tr, "keep.example.com", 300, "keepmark")
	found(t, tr, "keepmark")
	target := AgingTarget{Host: "old.example.com", UpTo: future()}
	first, err := tr.AgingForecast(ctx, []AgingTarget{target})
	if err != nil || first.Measured || first.Seconds < 300/int64(agingGuess[agingIndex]) {
		t.Fatalf("%+v %v", first, err)
	}
	w, err := agingWorkFor(ctx, tr.db, true, []AgingTarget{target})
	if err != nil || w[agingCompress] != 100 || w[agingIndex] != 300 || w[agingDrop] == 0 {
		t.Fatalf("%v %v", w, err)
	}
	opt := agingAll(target)
	var last AgingProgress
	runs := 0
	for ; runs < 200; runs++ {
		left := 8 // steps of this run
		opt.Stop = func() string {
			if left--; left < 0 {
				return "window"
			}
			return ""
		}
		res := runAging(t, tr, opt)
		p := res.Progress
		if p.Done > p.Total || p.Step == last.Step && p.Step != "compress" && (p.Done < last.Done || p.Total != last.Total) {
			t.Fatalf("run %d: %+v after %+v", runs, p, last)
		}
		if last = p; res.Stopped == "" {
			break
		}
	}
	if runs < 3 || last.Seconds != 0 {
		t.Fatalf("%d runs, then %+v", runs, last)
	}
	v, err := readAgingSpeeds(ctx, tr.db)
	if err != nil || v[agingCompress] <= 0 {
		t.Fatalf("%v %v", v, err)
	}
	if left, err := tr.AgingForecast(ctx, []AgingTarget{target}); err != nil || left.Seconds > 1 {
		t.Fatalf("%+v %v", left, err)
	}
	if found(t, tr, "oldmark") != 0 || found(t, tr, "keepmark") != 300 {
		t.Fatal("the replacement did not complete")
	}
}

// The count of compressed exchanges goes with every batch, so that no step at the end of a
// large host has to count them all under the write lock.
func TestPackedIsCountedPerBatch(t *testing.T) {
	tr, _ := openTraffic(t)
	seed(tr, "old.example.com", 200, "oldmark")
	counted := func() (packed, noted int64) {
		if err := tr.db.QueryRow(`SELECT (SELECT count(*) FROM exchange_bodies WHERE packed IS NOT NULL), COALESCE((SELECT packed FROM aging_hosts),0)`).Scan(&packed, &noted); err != nil {
			t.Fatal(err)
		}
		return packed, noted
	}
	opt := agingAll(AgingTarget{Host: "old.example.com", UpTo: future()})
	steps := 4
	opt.Stop = func() string {
		if steps--; steps < 0 {
			return "test"
		}
		return ""
	}
	runAging(t, tr, opt)
	if packed, noted := counted(); packed == 0 || packed == 200 || packed != noted {
		t.Fatalf("%d packed, %d noted", packed, noted)
	}
	opt.Stop = nil
	runAging(t, tr, opt)
	if packed, noted := counted(); packed != 200 || noted != 200 {
		t.Fatalf("%d packed, %d noted", packed, noted)
	}
	if res := runAging(t, tr, opt); res.Packed != 0 {
		t.Fatalf("%+v", res)
	}
}

// Free pages go back while a step frees more: with a long list of them every page costs a
// search through it.
func TestFreePagesAreReturnedMeanwhile(t *testing.T) {
	tr, _ := openTraffic(t)
	seed(tr, "keep.example.com", 20, "keepmark")
	found(t, tr, "keepmark") // waits for the full-text index
	free := func() (n int) {
		if err := tr.db.QueryRow(`PRAGMA freelist_count`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := tr.db.Exec(`CREATE TABLE junk(b BLOB)`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<25) INSERT INTO junk SELECT zeroblob(4<<20) FROM n`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`DROP TABLE junk`); err != nil {
		t.Fatal(err)
	}
	r := &agingRun{t: tr, ctx: context.Background(), pages: 256, keep: agingTrim / 2}
	if err := r.open(); err != nil {
		t.Fatal(err)
	}
	defer r.db.Close()
	defer r.conn.Close()
	had := free()
	// Long when the run began: what comes on top of it goes back, the rest waits for the end.
	if r.keep = int64(had); had < agingTrim || r.trim() != nil || free() != had {
		t.Fatalf("%d, then %d", had, free())
	}
	if _, err := tr.db.Exec(`PRAGMA incremental_vacuum(100)`); err != nil {
		t.Fatal(err)
	}
	more := func() {
		t.Helper()
		for _, q := range []string{`CREATE TABLE more(b BLOB)`, `CREATE TABLE some(b BLOB)`,
			`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<40) INSERT INTO more SELECT zeroblob(4<<20) FROM n`, `DROP TABLE more`, `DROP TABLE some`} {
			if _, err := tr.db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
	}
	more()
	if grown := free(); grown <= had || r.trim() != nil || free() != had {
		t.Fatalf("%d, then %d, then %d", had, grown, free())
	}
	// The new index has used the free pages: from then on the list stays that short.
	if err := r.shrink(agingTrim / 4); err != nil || r.trim() != nil || r.keep != agingTrim/2 {
		t.Fatalf("keeps %d, %v", r.keep, err)
	}
	more()
	if r.trim() != nil || free() > agingTrim/2 || free() == 0 {
		t.Fatalf("%d left", free())
	}
	if err := r.shrink(0); err != nil || free() != 0 {
		t.Fatalf("%d left, %v", free(), err)
	}
	integrity(t, tr)
}

// Only a recorder that is silent gets the short pauses.
func TestPauseBesideARecorder(t *testing.T) {
	tr, _ := openTraffic(t)
	if !tr.aging.quiet() {
		t.Fatal("nothing was recorded")
	}
	seed(tr, "live.example.com", 1, "livemark")
	if tr.aging.quiet() {
		t.Fatal("something was recorded just now")
	}
}

// One damaged row must not keep the rest from being exported or archived.
func TestDamagedRowIsLeftOut(t *testing.T) {
	tr, _ := openTraffic(t)
	seed(tr, "a.example.com", 4, "mark")
	runAging(t, tr, agingAll(AgingTarget{Host: "a.example.com", UpTo: future()}))
	bad := ids(t, tr, "a.example.com")[1]
	if _, err := tr.db.Exec(`UPDATE exchange_bodies SET packed=substr(packed,1,20) WHERE id=?`, bad); err != nil {
		t.Fatal(err)
	}
	har, meta, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil || meta.Exported != 3 || len(meta.Damaged) != 1 || meta.Damaged[0] != bad || len(har.Log.Damaged) != 1 {
		t.Fatal(meta, err)
	}
	n, damaged, err := tr.ExportHosts([]string{"a.example.com"}, t.TempDir())
	if err != nil || n != 3 || len(damaged) != 1 || damaged[0] != (DamagedExchange{bad, "a.example.com"}) {
		t.Fatal(n, damaged, err)
	}
	est, err := tr.NewAgingEstimator(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if size, err := est.Host(context.Background(), "a.example.com", 4); err != nil || size.Now == 0 {
		t.Fatal(size, err)
	}
}

// After the aging deleted exchanges, neither the signals nor the leads of the planner name them.
func TestAgingDeletionLeavesNothingRemembered(t *testing.T) {
	tr, _ := openTraffic(t)
	host, ctx := "gone.example.org", context.Background()
	insertRow(t, tr, secretRow(1, "7", host, "/old-a"), secretRow(2, "7", host, "/old-b"))
	if _, err := tr.db.Exec(`UPDATE exchanges SET path=''`); err != nil {
		t.Fatal(err)
	}
	if rep, err := tr.Signals(ctx, host, 50); err != nil || len(rep.Signals) == 0 || len(readLeads(t, tr, 7, domains(host))) == 0 {
		t.Fatal("no signals or leads at first", err)
	}
	causal := tr.causalGen.Load()
	if res := runAging(t, tr, agingAll(AgingTarget{Host: host, UpTo: future(), Delete: true})); res.Deleted != 2 {
		t.Fatalf("%+v", res)
	}
	if left := readLeads(t, tr, 7, domains(host)); len(left) > 0 {
		t.Errorf("leads of deleted exchanges: %+v", left)
	}
	if tr.causalGen.Load() == causal {
		t.Error("the causal state was not dropped")
	}
	// New traffic takes the free row numbers, so the numbers alone do not tell.
	for _, id := range []string{"new-1", "new-2"} {
		insertRow(t, tr, leadRow{id: id, host: host, path: "/" + id, ts: time.Now().Unix(), respBody: `{"ok":1}`})
	}
	rep, err := tr.Signals(ctx, host, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range rep.Signals {
		if !strings.HasPrefix(sig.SampleID, "new-") {
			t.Errorf("signal of a deleted exchange: %+v", sig)
		}
	}
}

// One damaged row is left out of every reader of many rows and counted there; only a
// question about that exchange itself fails.
func TestDamagedRowDoesNotStopTheAnalysis(t *testing.T) {
	tr, _ := openTraffic(t)
	ctx, host := context.Background(), "app.example.test"
	recordGuessedApp(t, tr, "7")
	recordDeceptionExchange(t, tr, "7", "GET", "/.env", 200, nil, decoyMockHeaders(), "TOKEN=x")
	recordDeceptionExchange(t, tr, "7", "GET", "/damaged", 200, nil, decoyMockHeaders(), strings.Repeat("some text ", 50))
	// Content that a target sends cannot pass itself off as damaged.
	recordDeceptionExchange(t, tr, "7", "GET", "/pretends", 200, nil, decoyMockHeaders(), "damaged ")
	decoy, bad := exchangeIDOf(t, tr, "7", "/.env"), exchangeIDOf(t, tr, "7", "/damaged")
	before, err := tr.SuspectedDecoys(ctx, 7, []string{decoy})
	if err != nil || before[decoy] == "" {
		t.Fatal(before, err)
	}
	sum, err := tr.Surface(ctx, host, 100)
	if err != nil || sum.Damaged != 0 {
		t.Fatal(sum, err)
	}
	total := sum.Scanned
	runAging(t, tr, agingAll(AgingTarget{Host: host, UpTo: future()}))

	var whole []byte
	if err := tr.db.QueryRow(`SELECT packed FROM exchange_bodies WHERE id=?`, bad).Scan(&whole); err != nil {
		t.Fatal(err)
	}
	for name, damage := range map[string]string{
		"cut":      `substr(packed,1,length(packed)-3)`,
		"no head":  `substr(packed,1,3)`,
		"no magic": `x'ff'`,
	} {
		t.Run(name, func(t *testing.T) {
			// Each case damages the whole value, not what the case before left of it.
			if _, err := tr.db.Exec(`UPDATE exchange_bodies SET packed=? WHERE id=?`, whole, bad); err != nil {
				t.Fatal(err)
			}
			if _, err := tr.db.Exec(`UPDATE exchange_bodies SET packed=`+damage+` WHERE id=?`, bad); err != nil {
				t.Fatal(err)
			}
			tr.clearSignalCache()
			check := func(reader string, scanned, damaged int, err error) {
				t.Helper()
				if err != nil || scanned != total-1 || damaged != 1 {
					t.Errorf("%s: %d scanned, %d damaged, %v; want %d and 1", reader, scanned, damaged, err, total-1)
				}
			}
			for range 2 { // the second time from the cache
				sig, err := tr.Signals(ctx, host, 100)
				check("signals", sig.Scanned, sig.Damaged, err)
			}
			sum, err := tr.Surface(ctx, host, 100)
			check("surface", sum.Scanned, sum.Damaged, err)
			ai, err := tr.AISurface(ctx, host, 100)
			check("AI surface", ai.Scanned, ai.Damaged, err)
			flow, err := tr.ObjectFlow(ctx, host, 100)
			check("object flow", flow.Scanned, flow.Damaged, err)
			twin, err := tr.StateTwin(ctx, StateTwinOptions{Host: host})
			check("state twin", twin.Scanned, twin.Damaged, err)

			if got, err := tr.SuspectedDecoys(ctx, 7, []string{decoy}); err != nil || got[decoy] != before[decoy] {
				t.Errorf("decoy: %v, %v, want %v", got, err, before)
			}
			if got, err := tr.SuspectedDecoys(ctx, 7, []string{bad}); !damagedRow(err) {
				t.Errorf("the damaged exchange passes the decoy check: %v, %v", got, err)
			}
			var row int64
			if err := tr.db.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, decoy).Scan(&row); err != nil {
				t.Fatal(err)
			}
			if why, _, err := tr.guessedDecoyWithBaseline(ctx, 7, host, decoy, row); err != nil || why == "" {
				t.Errorf("decoy with baseline: %q, %v", why, err)
			}
			for _, l := range readLeads(t, tr, 7, domains(host)) {
				if l.SampleID == bad {
					t.Errorf("lead of the damaged exchange: %+v", l)
				}
			}
		})
	}
}

// A damaged row may be the page that gives a decoy away. Then the decoy check fails instead
// of calling the exchange unsuspected.
func TestDamagedRowDoesNotHideADecoy(t *testing.T) {
	tr, _ := openTraffic(t)
	ctx, host := context.Background(), "app.example.test"
	recordGuessedApp(t, tr, "7")
	recordDeceptionExchange(t, tr, "7", "GET", "/.env", 200, nil, decoyMockHeaders(), "TOKEN=x")
	recordDeceptionExchange(t, tr, "8", "GET", "/other-task", 200, nil, decoyMockHeaders(), "x")
	decoy, home := exchangeIDOf(t, tr, "7", "/.env"), exchangeIDOf(t, tr, "7", "/")
	before, err := tr.SuspectedDecoys(ctx, 7, []string{decoy})
	if err != nil || before[decoy] == "" {
		t.Fatal(before, err)
	}
	runAging(t, tr, agingAll(AgingTarget{Host: host, UpTo: future()}))
	damage := func(where string, arg any) {
		t.Helper()
		if _, err := tr.db.Exec(`UPDATE exchange_bodies SET packed=x'ff' WHERE id IN (SELECT id FROM exchanges WHERE `+where+`)`, arg); err != nil {
			t.Fatal(err)
		}
		tr.clearSignalCache()
	}

	damage(`task_id=?`, "8") // the rows of another task are not asked
	if got, err := tr.SuspectedDecoys(ctx, 7, []string{home}); err != nil || len(got) != 0 {
		t.Errorf("a damaged row of another task: %v, %v", got, err)
	}
	damage(`id<>? AND task_id='7'`, decoy) // all that the check compares it with
	for range 2 {                          // the second time from the cache
		if got, err := tr.SuspectedDecoys(ctx, 7, []string{decoy}); !damagedRow(err) {
			t.Errorf("the decoy passes: %v, %v", got, err)
		}
	}
	var row int64
	if err := tr.db.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, decoy).Scan(&row); err != nil {
		t.Fatal(err)
	}
	if why, damaged, err := tr.guessedDecoyWithBaseline(ctx, 7, host, decoy, row); err != nil || why != "" || damaged == 0 {
		t.Errorf("with baseline: %q, %d damaged, %v", why, damaged, err)
	}
}
