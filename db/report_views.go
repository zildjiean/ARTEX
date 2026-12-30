package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The views that the report portal reads with a read-only role of its own
// (docs/FINDING-PICTURES.md). They are the only way to it: ARTEX creates them and
// grants nothing, the operator grants SELECT on them. They have no migration:
// every start brings them to the text below.
const (
	reportStepsView          = "xfinit_report_steps"
	maskedReportPicturesView = "xfinit_report_pictures_masked"
	realReportPicturesView   = "xfinit_report_pictures_real"
	archivedPicturesView     = "xfinit_report_pictures_archived"
)

type reportView struct{ name, query string }

var reportViews = []reportView{
	// One row per step, without what only ARTEX needs: traffic ids and who wrote them.
	// request_no counts the bound requests as FindingTraffic lists them.
	{reportStepsView, `SELECT s.finding_id,e.n::int AS position,COALESCE(e.step->>'action','') AS action,COALESCE(e.step->>'url','') AS url,
COALESCE(e.step->>'expected','') AS expected,COALESCE(e.step->>'seen','') AS seen,COALESCE(e.step->>'detail','') AS detail,
CASE WHEN e.step->>'picture_id' ~ '^[0-9]{1,18}$' THEN (e.step->>'picture_id')::bigint END AS picture_id,
COALESCE(e.step->>'no_picture','') AS no_picture,s.version,s.updated_at,r.request_no,r.request_status
FROM xfinit_finding_steps s CROSS JOIN LATERAL jsonb_array_elements(s.steps) WITH ORDINALITY AS e(step,n)
LEFT JOIN LATERAL (SELECT q.request_no,q.request_status FROM (SELECT row_number() OVER (ORDER BY b.position,b.id)::int AS request_no,t.status AS request_status,t.source_traffic_id
  FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots t ON t.id=b.snapshot_id WHERE b.finding_id=s.finding_id) q
  WHERE q.source_traffic_id=e.step->>'traffic_id' ORDER BY q.request_no LIMIT 1) r ON e.step->>'traffic_id'<>''`},
	{maskedReportPicturesView, maskedReportPicturesQuery},
	{realReportPicturesView, realReportPicturesQuery},
	{archivedPicturesView, `SELECT picture_id AS id,finding_id,task_id,checked_at,copy_sha256 AS sha256 FROM xfinit_archived_pictures`},
}

// ddl has security_barrier: without it a role that may only read the view could
// see rows that the view leaves out, through a function of its own in WHERE.
func (v reportView) ddl() string {
	return "CREATE VIEW " + v.name + " WITH (security_barrier=true) AS " + v.query
}

// mark is the comment of the view, so that a start sees whether it is current.
func (v reportView) mark() string {
	sum := sha256.Sum256([]byte(v.ddl()))
	return "ARTEX " + hex.EncodeToString(sum[:])
}

// reportViewGrantsKey keeps the grants while a view does not exist. It is written
// with the drop and removed with the new view, so a stop in between loses none.
const reportViewGrantsKey = "xfinit_report_view_grants"

type reportViewGrant struct {
	View string `json:"view"`
	Role string `json:"role"` // empty is PUBLIC
}

func reportViewsTx(ctx context.Context, conn *sql.Conn, action func(*sql.Tx) error) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	// A reader that never ends its transaction must not hold up the start.
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout='10s'`); err != nil {
		return err
	}
	if err := action(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// dropReportViews makes way for migrations: PostgreSQL refuses to change a column
// that a view uses. A failure is only logged, the migration may not need it.
func dropReportViews(ctx context.Context, conn *sql.Conn) {
	err := reportViewsTx(ctx, conn, func(tx *sql.Tx) error {
		for _, v := range reportViews {
			if err := dropReportViewTx(ctx, tx, v.name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		slog.Error("[db] the views for the report portal could not make way for the migrations", "err", err)
	}
}

// schemaWithoutReportViews runs schema.sql, which every start does before the
// migrations. When it wants to change a column that a view uses, it runs again
// without the views.
func schemaWithoutReportViews(ctx context.Context, conn *sql.Conn, schema func() error) error {
	err := schema()
	var pgErr *pgconn.PgError
	// feature_not_supported for the type of a column, dependent_objects_still_exist
	if errors.As(err, &pgErr) && (pgErr.Code == "0A000" || pgErr.Code == "2BP01") {
		dropReportViews(ctx, conn)
		return schema()
	}
	return err
}

// refreshReportViews creates what is missing or has another text, with the grants
// it had. A failure is only logged: the panel does not need the views.
func refreshReportViews(ctx context.Context, conn *sql.Conn) {
	if err := reportViewsTx(ctx, conn, func(tx *sql.Tx) error { return refreshReportViewsTx(ctx, tx) }); err != nil {
		slog.Error("[db] the views for the report portal are not up to date", "err", err)
	}
}

func refreshReportViewsTx(ctx context.Context, tx *sql.Tx) error {
	var tables bool
	if err := tx.QueryRowContext(ctx, `SELECT to_regclass('xfinit_finding_steps') IS NOT NULL AND to_regclass('xfinit_finding_picture_checks') IS NOT NULL AND to_regclass('xfinit_archived_pictures') IS NOT NULL`).Scan(&tables); err != nil || !tables {
		return err
	}
	for _, v := range reportViews {
		var mark sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT obj_description(to_regclass($1),'pg_class')`, v.name).Scan(&mark); err != nil {
			return err
		}
		if mark.String == v.mark() {
			continue
		}
		if err := dropReportViewTx(ctx, tx, v.name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, v.ddl()); err != nil {
			return fmt.Errorf("create %s: %w", v.name, err)
		}
		if _, err := tx.ExecContext(ctx, "COMMENT ON VIEW "+v.name+" IS '"+v.mark()+"'"); err != nil {
			return err
		}
	}
	grants, err := savedReportGrantsTx(ctx, tx)
	if err != nil {
		return err
	}
	for _, g := range grants {
		if !slices.ContainsFunc(reportViews, func(v reportView) bool { return v.name == g.View }) {
			continue
		}
		role := "PUBLIC"
		if g.Role != "" {
			var exists bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname=$1)`, g.Role).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				continue
			}
			role = pgx.Identifier{g.Role}.Sanitize()
		}
		if _, err := tx.ExecContext(ctx, "GRANT SELECT ON "+g.View+" TO "+role); err != nil {
			return fmt.Errorf("grant %s: %w", g.View, err)
		}
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM settings WHERE key=$1`, reportViewGrantsKey)
	return err
}

func savedReportGrantsTx(ctx context.Context, tx *sql.Tx) (grants []reportViewGrant, err error) {
	var raw string
	err = tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, reportViewGrantsKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return grants, json.Unmarshal([]byte(raw), &grants)
}

// dropReportViewTx removes the view, if there is one, and saves who may read it.
func dropReportViewTx(ctx context.Context, tx *sql.Tx, name string) error {
	grants, err := savedReportGrantsTx(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT COALESCE(r.rolname,'') FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a LEFT JOIN pg_roles r ON r.oid=a.grantee
WHERE c.oid=to_regclass($1) AND a.privilege_type='SELECT' AND a.grantee<>c.relowner`, name)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		g := reportViewGrant{View: name}
		if err := rows.Scan(&g.Role); err != nil {
			return err
		}
		if !slices.Contains(grants, g) {
			grants, found = append(grants, g), true
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if found {
		raw, err := json.Marshal(grants)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value,updated_at=now()`, reportViewGrantsKey, string(raw)); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, "DROP VIEW IF EXISTS "+name)
	return err
}
