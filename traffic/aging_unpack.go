package traffic

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// unpackReserve stays free on the disk beyond what unpacking needs.
const unpackReserve = 1 << 30

const unpackMargin = 8 << 20

// Unpack turns every compressed exchange back into a plain row (artex
// -traffic-unpack), for a return to a version that cannot read them. ARTEX must be
// stopped. It may be interrupted and started again. Unpacked exchanges do not return
// to the full-text index.
func Unpack(ctx context.Context, dir string, out io.Writer) error {
	index := filepath.Join(dir, "_index", "index.sqlite")
	if _, err := os.Stat(index); err != nil {
		return fmt.Errorf("no traffic index: %w", err)
	}
	if err := alone(ctx, index); err != nil {
		return err
	}
	t, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer t.Close()
	if t.aging.oldFTS.Load() {
		fmt.Fprintln(out, "Completing the full-text index that was being replaced.")
	}
	if _, err := t.RunAging(ctx, AgingOptions{finish: true}); err != nil {
		return err
	}
	rows, need, err := t.unpackNeed(ctx)
	if err != nil {
		return err
	}
	free, known := diskFree(dir)
	fmt.Fprintf(out, "%d compressed exchanges. The index file grows by up to %d MB; %d MB are free.\n", rows, need>>20, free>>20)
	if known && free < need+unpackReserve {
		return fmt.Errorf("not enough free disk: %d MB needed, %d MB free", (need+unpackReserve)>>20, free>>20)
	}
	var done, damaged int64
	last, shown := "", time.Now()
	for {
		n, bad, next, err := t.unpackBatch(ctx, last)
		if err != nil {
			return err
		}
		done, damaged = done+n, damaged+bad
		if next == "" {
			break
		}
		last = next
		if time.Since(shown) > 10*time.Second {
			shown = time.Now()
			fmt.Fprintf(out, "%d of %d\n", done, rows)
		}
	}
	if damaged > 0 {
		return fmt.Errorf("%d exchanges unpacked and checked, %d are damaged and were left as they are", done, damaged)
	}
	if _, err := t.db.ExecContext(ctx, `UPDATE aging_hosts SET packed=0`); err != nil {
		return err
	}
	if _, err := t.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return err
	}
	fmt.Fprintf(out, "%d exchanges unpacked and checked.\n", done)
	return nil
}

// alone fails when another process has the index open: in WAL mode each connection
// keeps a shared lock on the file, which the exclusive mode cannot join.
func alone(ctx context.Context, index string) error {
	db, err := sql.Open("sqlite", index)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `PRAGMA locking_mode=EXCLUSIVE`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `BEGIN EXCLUSIVE`); err != nil {
		return fmt.Errorf("the traffic index is in use, stop ARTEX first: %w", err)
	}
	_, err = db.ExecContext(ctx, `ROLLBACK`)
	return err
}

// unpackNeed reads only the head of each compressed row, which holds its plain sizes.
func (t *Traffic) unpackNeed(ctx context.Context) (n, need int64, err error) {
	rows, err := t.db.QueryContext(ctx, `SELECT substr(packed,1,64),length(packed) FROM exchange_bodies WHERE packed IS NOT NULL`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var head []byte
		var size int64
		if err := rows.Scan(&head, &size); err != nil {
			return 0, 0, err
		}
		n++
		if raw, ok := packedRawSize(head); ok {
			need += max(0, storedBytes(raw)-storedBytes(size))
		}
	}
	// The file grows in whole steps, and small rows move to other pages.
	return n, need + unpackMargin, rows.Err()
}

func (t *Traffic) unpackBatch(ctx context.Context, after string) (n, damaged int64, last string, err error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	if free, ok := diskFree(t.dir); ok && free < unpackReserve/2 {
		return 0, 0, "", errors.New("the disk is nearly full; what was unpacked so far is kept")
	}
	tx, err := t.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, "", err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	rows, err := tx.QueryContext(ctx, `SELECT id FROM exchange_bodies WHERE id>? AND packed IS NOT NULL ORDER BY id LIMIT 200`, after)
	if err != nil {
		return 0, 0, "", err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, 0, "", err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, "", err
	}
	for _, id := range ids {
		last = id
		want, _, err := readBodyRow(ctx, tx, id)
		if err != nil {
			if ctx.Err() != nil {
				return 0, 0, "", err
			}
			damaged++
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE exchange_bodies SET packed=NULL, req_head=?, req_body=?, resp_head=?, resp_body=? WHERE id=?`,
			want.reqHead, blobArg(want.reqBody), want.respHead, blobArg(want.respBody), id); err != nil {
			return 0, 0, "", err
		}
		got, packed, err := readBodyRow(ctx, tx, id)
		if err != nil {
			return 0, 0, "", err
		}
		if packed || !got.equal(want) {
			return 0, 0, "", errPacked
		}
		if _, err := tx.ExecContext(ctx, `UPDATE aging_hosts SET packed=max(0,packed-1) WHERE host=(SELECT host FROM exchanges WHERE id=?)`, id); err != nil {
			return 0, 0, "", err
		}
		n++
	}
	return n, damaged, last, tx.Commit()
}
