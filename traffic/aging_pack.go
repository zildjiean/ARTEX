package traffic

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"strings"
	"sync"

	"modernc.org/sqlite"
)

// Compressed rows of exchange_bodies.
//
// A packed row keeps the four texts of an exchange (request and response head,
// request and response body) in one extra column, `packed`. The plain columns
// then hold a short notice, so a program that does not know the column (the image
// before, or one that reads the table directly) shows that notice and never
// compressed bytes. Everything else of the exchange stays where it was.
//
// Readers do not unpack anything themselves: they read BodiesSQL instead of
// exchange_bodies and get plain content for both kinds of rows, also inside
// substr() or length(). TestEveryBodyReaderUnpacks fails on a query that names the
// table directly.

// BodiesSQL stands in for exchange_bodies wherever its content is read. It has the
// same columns with the plain content, and is_packed (0 or 1). It has no join, so
// SQLite folds it into the query around it and a lookup by id stays one.
const BodiesSQL = `(SELECT id,
 CASE WHEN packed IS NULL THEN req_head ELSE artex_unpack(packed,0) END AS req_head,
 CASE WHEN packed IS NULL THEN req_body ELSE artex_unpack(packed,1) END AS req_body,
 req_blob,
 CASE WHEN packed IS NULL THEN resp_head ELSE artex_unpack(packed,2) END AS resp_head,
 CASE WHEN packed IS NULL THEN resp_body ELSE artex_unpack(packed,3) END AS resp_body,
 resp_blob,
 packed IS NOT NULL AS is_packed FROM exchange_bodies)`

// lenientBodiesSQL is BodiesSQL for a query over many rows: a damaged row does not end it,
// but has damagedMark in each part that cannot be read. The reader leaves such a row out,
// see isDamaged, and counts it in its report.
var lenientBodiesSQL = strings.ReplaceAll(BodiesSQL, "artex_unpack(", "artex_unpack_lenient(")

// damagedMark is random, so that no recorded content can pass itself off as damaged.
var damagedMark = "damaged " + rand.Text()

// isDamaged reports whether one of these parts of a row stands for damaged content.
func isDamaged(heads []string, bodies ...[]byte) bool {
	return slices.Contains(heads, damagedMark) ||
		slices.ContainsFunc(bodies, func(b []byte) bool { return string(b) == damagedMark })
}

// storedBodiesSQL is for a reader of many rows that has to go on past a damaged one: in
// BodiesSQL such a row ends the whole query. It reads the column packed too and calls
// unpackRow itself.
const storedBodiesSQL = `exchange_bodies`

// What the plain columns of a packed row say. Both are valid heads, so an older
// reader parses them without an error.
const (
	packedNoticeReq  = "X-ARTEX-Compressed: run artex -traffic-unpack\n"
	packedNoticeResp = "HTTP 000\nX-ARTEX-Compressed: run artex -traffic-unpack\n"
)

const (
	packVersion = 1
	// maxPackedRaw bounds what one row may unpack to, and so the memory a damaged
	// or crafted row can ask for. Inline bodies are at most maxInlineBody each, so
	// only absurd headers come near it; such a row is left as it is.
	maxPackedRaw = 16 << 20

	packStored = 0 // the stream did not get smaller
	packFlate  = 1
)

// headDict primes the compression of heads: most are a few hundred bytes of the same
// names. It is part of format version 1 and must never change.
const headDict = "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n" +
	"Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'\n" +
	"Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\n" +
	"X-Frame-Options: SAMEORIGIN\nX-Content-Type-Options: nosniff\nX-Xss-Protection: 1; mode=block\nX-Powered-By: PHP/\n" +
	"Referrer-Policy: strict-origin-when-cross-origin\nServer: cloudflare\nServer: nginx\nServer: Apache\nEtag: \"\nAge: 0\n" +
	"Expires: Thu, 01 Jan 1970 00:00:00 GMT\nLast-Modified: Mon, 01 Jan 2026 00:00:00 GMT\nVary: Accept-Encoding\nVia: 1.1 \n" +
	"Set-Cookie: session=; Path=/; HttpOnly; Secure; SameSite=Lax\nPragma: no-cache\nTransfer-Encoding: chunked\n" +
	"Location: https://\nConnection: keep-alive\nCache-Control: no-cache, no-store, must-revalidate\n" +
	"Authorization: Bearer eyJhbGciOiJ\nOrigin: https://\nReferer: https://\nX-Requested-With: XMLHttpRequest\nCookie: \n" +
	"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\nAccept: */*\n" +
	"Accept-Encoding: gzip, deflate, br\nAccept-Language: en-US,en;q=0.9\n" +
	"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36\n" +
	"User-Agent: curl/8.5.0\nContent-Encoding: gzip\nContent-Length: \nDate: Mon, 01 Jan 2026 00:00:00 GMT\n" +
	"Content-Type: application/x-www-form-urlencoded\nContent-Type: application/json; charset=utf-8\nContent-Type: text/html; charset=UTF-8\n" +
	"HTTP 404\nHTTP 302\nHTTP 200\nPOST / HTTP/1.1\nGET / HTTP/1.1\nHost: "

// bodyRow is the content of one exchange_bodies row. A nil body is SQL NULL.
type bodyRow struct {
	reqHead, respHead string
	reqBody, respBody []byte
}

func (r bodyRow) size() int {
	return len(r.reqHead) + len(r.respHead) + len(r.reqBody) + len(r.respBody)
}

func (r bodyRow) equal(o bodyRow) bool {
	same := func(a, b []byte) bool { return (a == nil) == (b == nil) && bytes.Equal(a, b) }
	return r.reqHead == o.reqHead && r.respHead == o.respHead && same(r.reqBody, o.reqBody) && same(r.respBody, o.respBody)
}

var errPacked = errors.New("compressed traffic row is damaged")

// damagedRow reports whether reading a row failed because its compressed content is
// damaged. SQLite passes on only the text of the error of artex_unpack.
func damagedRow(err error) bool {
	return err != nil && strings.Contains(err.Error(), errPacked.Error())
}

var (
	headWriters = sync.Pool{New: func() any {
		w, _ := flate.NewWriterDict(io.Discard, flate.DefaultCompression, []byte(headDict)) // the level is valid
		return w
	}}
	bodyWriters = sync.Pool{New: func() any {
		w, _ := flate.NewWriter(io.Discard, flate.DefaultCompression)
		return w
	}}
)

func deflate(pool *sync.Pool, raw []byte) (method byte, out []byte) {
	if len(raw) == 0 {
		return packStored, nil
	}
	w := pool.Get().(*flate.Writer)
	defer pool.Put(w)
	var buf bytes.Buffer
	w.Reset(&buf) // keeps the dictionary
	_, err := w.Write(raw)
	if err == nil {
		err = w.Close()
	}
	if err != nil || buf.Len() >= len(raw) {
		return packStored, raw
	}
	return packFlate, buf.Bytes()
}

// packRow compresses a row and proves that it unpacks to the same content. Heads and
// bodies are separate streams, so reading a head does not unpack a body.
func packRow(r bodyRow) ([]byte, error) {
	if r.size() > maxPackedRaw {
		return nil, fmt.Errorf("row of %d bytes is over the limit of %d", r.size(), maxPackedRaw)
	}
	var flags byte
	if r.reqBody != nil {
		flags |= 1
	}
	if r.respBody != nil {
		flags |= 2
	}
	out := []byte{packVersion, flags}
	for _, n := range []int{len(r.reqHead), len(r.respHead), len(r.reqBody), len(r.respBody)} {
		out = binary.AppendUvarint(out, uint64(n))
	}
	sizes := crc32.ChecksumIEEE(out) // the first checksum also covers what is before it
	heads := []byte(r.reqHead + r.respHead)
	bodies := slices.Concat(r.reqBody, r.respBody)
	hm, hz := deflate(&headWriters, heads)
	bm, bz := deflate(&bodyWriters, bodies)
	out = append(out, hm)
	out = binary.AppendUvarint(out, uint64(len(hz)))
	out = binary.LittleEndian.AppendUint32(out, crc32.Update(sizes, crc32.IEEETable, heads))
	out = append(out, bm)
	out = binary.AppendUvarint(out, uint64(len(bz)))
	out = binary.LittleEndian.AppendUint32(out, crc32.ChecksumIEEE(bodies))
	out = append(append(out, hz...), bz...)
	back, err := unpackRow(out)
	if err != nil {
		return nil, err
	}
	if !back.equal(r) {
		return nil, errPacked
	}
	return out, nil
}

type packedStream struct {
	method byte
	raw    int
	seed   uint32 // checksum of what comes before the stream
	crc    uint32
	data   []byte
}

type packedRow struct {
	flags         byte
	lens          [4]int // request head, response head, request body, response body
	heads, bodies packedStream
}

func parsePacked(p []byte) (r packedRow, err error) {
	if len(p) < 2 || p[0] != packVersion {
		return r, errPacked
	}
	r.flags = p[1]
	all := p
	p = p[2:]
	uvarint := func() int {
		v, n := binary.Uvarint(p)
		if n <= 0 || v > maxPackedRaw {
			err = errPacked
			return 0
		}
		p = p[n:]
		return int(v)
	}
	total := 0
	for i := range r.lens {
		r.lens[i] = uvarint()
		total += r.lens[i]
	}
	if err != nil || total > maxPackedRaw {
		return r, errPacked
	}
	r.heads.seed = crc32.ChecksumIEEE(all[:len(all)-len(p)])
	r.heads.raw, r.bodies.raw = r.lens[0]+r.lens[1], r.lens[2]+r.lens[3]
	var sizes [2]int
	for i, s := range []*packedStream{&r.heads, &r.bodies} {
		if len(p) < 1 {
			return r, errPacked
		}
		s.method, p = p[0], p[1:]
		sizes[i] = uvarint()
		if err != nil || len(p) < 4 {
			return r, errPacked
		}
		s.crc, p = binary.LittleEndian.Uint32(p), p[4:]
	}
	if len(p) != sizes[0]+sizes[1] {
		return r, errPacked
	}
	r.heads.data, r.bodies.data = p[:sizes[0]], p[sizes[0]:]
	return r, nil
}

// open returns the plain stream. It never holds more than the declared size, which
// parsePacked has bounded, whatever the compressed data would expand to.
func (s packedStream) open(dict []byte) ([]byte, error) {
	out := s.data
	switch s.method {
	case packStored:
	case packFlate:
		zr := flate.NewReaderDict(bytes.NewReader(s.data), dict)
		out = make([]byte, s.raw)
		if _, err := io.ReadFull(zr, out); err != nil {
			return nil, errPacked
		}
		if n, err := zr.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			return nil, errPacked
		}
	default:
		return nil, errPacked
	}
	if len(out) != s.raw || crc32.Update(s.seed, crc32.IEEETable, out) != s.crc {
		return nil, errPacked
	}
	return out, nil
}

func (r packedRow) openHeads() (req, resp string, err error) {
	b, err := r.heads.open([]byte(headDict))
	if err != nil {
		return "", "", err
	}
	return string(b[:r.lens[0]]), string(b[r.lens[0]:]), nil
}

func (r packedRow) openBodies() (req, resp []byte, err error) {
	b, err := r.bodies.open(nil)
	if err != nil {
		return nil, nil, err
	}
	n := r.lens[2]
	if r.flags&1 != 0 {
		req = append([]byte{}, b[:n]...)
	}
	if r.flags&2 != 0 {
		resp = append([]byte{}, b[n:]...)
	}
	return req, resp, nil
}

func unpackRow(p []byte) (r bodyRow, err error) {
	pr, err := parsePacked(p)
	if err != nil {
		return r, err
	}
	if r.reqHead, r.respHead, err = pr.openHeads(); err != nil {
		return bodyRow{}, err
	}
	if r.reqBody, r.respBody, err = pr.openBodies(); err != nil {
		return bodyRow{}, err
	}
	return r, nil
}

// artex_unpack(packed, part) returns one text of a packed row: 0 request head,
// 1 request body, 2 response head, 3 response body. A damaged row is an SQL error,
// never wrong content.
func init() {
	sqlite.MustRegisterDeterministicScalarFunction("artex_unpack", 2, unpackPart)
	sqlite.MustRegisterDeterministicScalarFunction("artex_unpack_lenient", 2,
		func(c *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			v, err := unpackPart(c, args)
			if errors.Is(err, errPacked) {
				return damagedMark, nil
			}
			return v, err
		})
}

func unpackPart(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
	p, ok := args[0].([]byte)
	part, okPart := args[1].(int64)
	if !ok || !okPart {
		return nil, errPacked
	}
	r, err := parsePacked(p)
	if err != nil {
		return nil, err
	}
	switch part {
	case 0, 2:
		req, resp, err := r.openHeads()
		if err != nil {
			return nil, err
		}
		if part == 0 {
			return req, nil
		}
		return resp, nil
	case 1, 3:
		req, resp, err := r.openBodies()
		if err != nil {
			return nil, err
		}
		if part == 3 {
			req = resp
		}
		if req == nil {
			return nil, nil
		}
		return req, nil
	}
	return nil, errPacked
}

type sqlQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func hasColumn(ctx context.Context, q sqlQuerier, table, column string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info(?) WHERE name=?`, table, column).Scan(&n)
	return n > 0, err
}

// readBodyRow reads one row through BodiesSQL.
func readBodyRow(ctx context.Context, q sqlQuerier, id string) (r bodyRow, packed bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT req_head,req_body,resp_head,resp_body,is_packed FROM `+BodiesSQL+` WHERE id=?`, id).
		Scan(&r.reqHead, &r.reqBody, &r.respHead, &r.respBody, &packed)
	return r, packed, err
}

// storePacked replaces the content of one row inside tx, then reads it back through
// the path every reader uses. changed is false when the row is no longer the one that
// was compressed. After an error the caller must roll back.
func storePacked(ctx context.Context, tx sqlQuerier, id string, want bodyRow, packed []byte) (changed bool, err error) {
	res, err := tx.ExecContext(ctx, `UPDATE exchange_bodies SET packed=?, req_head=?, req_body=NULL, resp_head=?, resp_body=NULL
WHERE id=? AND packed IS NULL AND req_head IS ? AND req_body IS ? AND resp_head IS ? AND resp_body IS ?`,
		packed, packedNoticeReq, packedNoticeResp, id, want.reqHead, blobArg(want.reqBody), want.respHead, blobArg(want.respBody))
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	got, isPacked, err := readBodyRow(ctx, tx, id)
	if err != nil {
		return false, err
	}
	if !isPacked || !got.equal(want) {
		return false, errPacked
	}
	return true, nil
}

// blobArg keeps a nil body SQL NULL; database/sql would do so for a nil []byte too,
// but not for an empty one, which must stay an empty blob.
func blobArg(b []byte) any {
	if b == nil {
		return nil
	}
	return b
}

// packedRawSize reads the plain size from the start of a packed row.
func packedRawSize(head []byte) (int64, bool) {
	if len(head) < 2 || head[0] != packVersion {
		return 0, false
	}
	head = head[2:]
	var total int64
	for range 4 {
		v, n := binary.Uvarint(head)
		if n <= 0 || v > maxPackedRaw {
			return 0, false
		}
		total += int64(v)
		head = head[n:]
	}
	return total, true
}
