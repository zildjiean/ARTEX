package db

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgconn"
)

// portalRole is a new role with the grants of docs/FINDING-PICTURES.md, if any.
func portalRole(t *testing.T, d *DB, suffix string, views ...string) string {
	t.Helper()
	role := fmt.Sprintf("Portal reader %s %d", suffix, os.Getpid())
	if _, err := d.Exec(`CREATE ROLE "` + role + `" NOLOGIN`); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42501" {
			t.Skip("the test user may not create roles")
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DROP OWNED BY "` + role + `"; DROP ROLE "` + role + `"`); err != nil {
			t.Error(err)
		}
	})
	if len(views) > 0 {
		if _, err := d.Exec(`GRANT SELECT ON ` + strings.Join(views, ",") + ` TO "` + role + `"`); err != nil {
			t.Fatal(err)
		}
	}
	return role
}

var allReportViews = []string{reportStepsView, maskedReportPicturesView, realReportPicturesView, archivedPicturesView}

// reportFixture has one finding with a checked picture and four that no report
// may show, and the steps that name two of them.
func reportFixture(t *testing.T, d *DB) (finding, checked int64) {
	t.Helper()
	_, f := stepsFixture(t, d, "report views")
	add := func(state, copySum string, original int) int64 {
		p, err := addPicture(t, d, FindingPicture{FindingID: &f.FindingID, URL: "https://shop.example.com/?token=abc", SHA256: strings.Repeat(fmt.Sprint(original), 64)})
		if err != nil {
			t.Fatal(err)
		}
		if state != "" {
			if _, err := d.Exec(`UPDATE xfinit_finding_pictures SET checked_at=now() WHERE id=$1`, p.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Exec(`INSERT INTO xfinit_finding_picture_checks(picture_id,version,state,updated_by,updated_by_id,original_sha256,copy_data,copy_sha256,copy_mime,url,real_data,real_sha256,real_mime,hidden,edits)
VALUES($1,1,$2,'operator',1,$3,'copy',encode(sha256($4::bytea),'hex'),'image/png','https://shop.example.com/','real',encode(sha256('real'),'hex'),'image/png','{Jane Sample,Jane}',
'[{"kind":"arrow","x":90,"y":80,"w":-30,"h":5,"label":"Jane"},{"kind":"hide","x":7,"y":7,"w":7,"h":7},{"kind":"frame","x":1,"y":2,"w":30,"h":40,"note":{"kind":"hide"}}]')`, p.ID, state, strings.Repeat("1", 64), copySum); err != nil {
				t.Fatal(err)
			}
		}
		return p.ID
	}
	checked = add("checked", "copy", 1)
	unchecked := add("", "", 1)
	add("open", "copy", 1)
	add("unusable", "copy", 1)
	add("checked", "changed", 1) // the copy is damaged
	add("checked", "copy", 2)    // another original than the one that was checked
	// Bound in another order than they were added, one of them twice.
	for i, r := range []struct {
		source           string
		status, position int
	}{{"t-1", 500, 2}, {"t-1", 403, 1}, {"t-0", 200, 0}} {
		id := fmt.Sprintf("snapshot-%d", i)
		if _, err := d.Exec(`INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
VALUES($1,$2,0,'https://shop.example.com/','GET',$3,'','','','',0,0)`, id, r.source, r.status); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,position) VALUES($1,$2,$3)`, f.FindingID, id, r.position); err != nil {
			t.Fatal(err)
		}
	}
	steps := []FindingStep{
		{Action: "Open the order", URL: "https://shop.example.com/", Expected: "403", Seen: "200", Detail: "a\nb", TrafficID: "t-1", PictureID: fmt.Sprint(checked)},
		{Action: "Open another", TrafficID: "t-9", PictureID: fmt.Sprint(unchecked)},
		{Action: "Sign out", NoPicture: "the traffic shows it"},
	}
	if err := d.SaveOperatorFindingSteps(t.Context(), f.FindingID, 0, steps); err != nil {
		t.Fatal(err)
	}
	return f.FindingID, checked
}

// asRole runs the statements with the rights of the role and returns the one value
// of the last.
func asRole(t *testing.T, d *DB, role string, statements ...string) (string, error) {
	t.Helper()
	conn, err := d.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	defer conn.ExecContext(context.Background(), `RESET ROLE`) //nolint:errcheck
	if _, err := conn.ExecContext(t.Context(), `SET ROLE "`+role+`"`); err != nil {
		t.Fatal(err)
	}
	last := len(statements) - 1
	for _, s := range statements[:last] {
		if _, err := conn.ExecContext(t.Context(), s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	var out string
	err = conn.QueryRowContext(t.Context(), statements[last]).Scan(&out)
	return out, err
}

const (
	stepsAsText   = `SELECT string_agg(concat_ws('|',position,action,url,expected,seen,detail,picture_id,no_picture,version,COALESCE(request_no::text,'none'),COALESCE(request_status::text,'none')),E'\n' ORDER BY position) FROM xfinit_report_steps`
	picturesAsTxt = `SELECT string_agg(concat_ws('|',id,finding_id,sha256,convert_from(data,'UTF8'),url,"real",hidden,frames),E'\n' ORDER BY "real") FROM (SELECT id,finding_id,sha256,data,url,"real",hidden,frames FROM xfinit_report_pictures_masked UNION ALL SELECT id,finding_id,sha256,data,url,"real",NULL,frames FROM xfinit_report_pictures_real) v`
)

func checkPortalReads(t *testing.T, d *DB, role string, finding, checked int64) {
	t.Helper()
	got, err := asRole(t, d, role, stepsAsText)
	if want := fmt.Sprintf("1|Open the order|https://shop.example.com/|403|200|a\nb|%d||1|2|403\n2|Open another|||||%d||1|none|none\n3|Sign out|||||the traffic shows it|1|none|none", checked, checked+1); err != nil || got != want {
		t.Fatalf("steps:\n%s\nwant\n%s\n%v", got, want, err)
	}
	// In the order drawn, no hide box and no other key.
	const frames = `[{"h": 5, "w": -30, "x": 90, "y": 80, "kind": "arrow"}, {"h": 40, "w": 30, "x": 1, "y": 2, "kind": "frame"}]`
	got, err = asRole(t, d, role, picturesAsTxt)
	sum := func(data string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(data))) }
	if want := fmt.Sprintf("%d|%d|%s|copy|https://shop.example.com/|f|{\"Jane Sample\",Jane}|%s\n%d|%d|%s|real|https://shop.example.com/?token=abc|t|%s",
		checked, finding, sum("copy"), frames, checked, finding, sum("real"), frames); err != nil || got != want {
		t.Fatalf("pictures:\n%s\nwant\n%s\n%v", got, want, err)
	}
}

func readable(t *testing.T, d *DB, role string) []string {
	t.Helper()
	got, err := queryList(d, scanString, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','f')
AND (has_any_column_privilege($1::name,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR has_table_privilege($1::name,c.oid,'DELETE,TRUNCATE,TRIGGER')) ORDER BY 1`, role)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestReportViewsRights(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "views_rights")
	var open int
	if err := d.QueryRow(`SELECT count(*) FROM pg_class WHERE relname = ANY($1) AND relkind='v' AND relacl IS NULL`, allReportViews).Scan(&open); err != nil || open != 4 {
		t.Fatalf("%d views without a grant, want 4: %v", open, err)
	}
	finding, checked := reportFixture(t, d)
	nobody := portalRole(t, d, "nobody")
	if got := readable(t, d, nobody); len(got) != 0 {
		t.Fatalf("a new role reads %v", got)
	}
	role := portalRole(t, d, "rights", allReportViews...)
	if got := readable(t, d, role); !slices.Equal(got, []string{archivedPicturesView, maskedReportPicturesView, realReportPicturesView, reportStepsView}) {
		t.Fatalf("the role of the portal reaches %v", got)
	}
	checkPortalReads(t, d, role, finding, checked)
	for _, q := range []string{
		`SELECT count(*)::text FROM xfinit_finding_pictures`, `SELECT count(*)::text FROM xfinit_finding_picture_checks`, `SELECT count(*)::text FROM xfinit_finding_steps`, `SELECT count(*)::text FROM settings`, `SELECT count(*)::text FROM xfinit_archived_pictures`,
		`DELETE FROM xfinit_report_steps RETURNING action`, `UPDATE xfinit_report_pictures_masked SET url='' RETURNING url`, `DELETE FROM xfinit_report_pictures_archived RETURNING sha256`,
	} {
		if got, err := asRole(t, d, role, q); err == nil {
			t.Errorf("%s gave %q", q, got)
		}
	}
	// A function of the role in WHERE must not see the rows that the view leaves out.
	seen, err := asRole(t, d, role, `CREATE TEMP TABLE seen(id bigint)`,
		`CREATE FUNCTION pg_temp.peek(bigint) RETURNS bool LANGUAGE plpgsql COST 0.0001 AS 'BEGIN INSERT INTO pg_temp.seen VALUES($1); RETURN true; END'`,
		`DO 'BEGIN PERFORM id FROM xfinit_report_pictures_masked WHERE pg_temp.peek(id); PERFORM id FROM xfinit_report_pictures_real WHERE pg_temp.peek(id); END'`,
		`SELECT string_agg(DISTINCT id::text,',') FROM pg_temp.seen`)
	if err != nil || seen != fmt.Sprint(checked) {
		t.Fatalf("a function in WHERE saw the pictures %s, want only %d: %v", seen, checked, err)
	}
}

func withAllEmbedded(t *testing.T, extra fstest.MapFS) fstest.MapFS {
	t.Helper()
	names, err := fs.Glob(migrationsFS(), "*.sql")
	if err != nil || len(names) == 0 {
		t.Fatal(names, err)
	}
	out := maps.Clone(extra)
	if out == nil {
		out = fstest.MapFS{}
	}
	for _, name := range names {
		content, err := fs.ReadFile(migrationsFS(), name)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = &fstest.MapFile{Data: content}
	}
	return out
}

// The views stay, with the grants of the operator, through restarts, changes of
// their own text and of the columns below them, and a migration that failed.
func TestReportViewsFollowTheSchema(t *testing.T) {
	t.Parallel()
	dsn, d := openScratchMigratedDBWithDSN(t, "views_follow")
	finding, checked := reportFixture(t, d)
	role := portalRole(t, d, "follow", allReportViews...)
	restart := func(files fstest.MapFS) error {
		again, err := openWithMigrations(dsn, withAllEmbedded(t, files))
		if err == nil {
			err = again.Close()
		}
		return err
	}
	oid := func() (out string) {
		t.Helper()
		if err := d.QueryRow(`SELECT string_agg(COALESCE(to_regclass(v)::oid::text,'none'),',') FROM unnest($1::text[]) v`, allReportViews).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	check := func() {
		t.Helper()
		checkPortalReads(t, d, role, finding, checked)
		if got := readable(t, d, role); len(got) != 4 {
			t.Fatal(got)
		}
		if _, ok, err := d.GetSetting(reportViewGrantsKey); ok || err != nil {
			t.Fatal("the saved grants are still there", err)
		}
	}
	before := oid()
	if err := restart(nil); err != nil {
		t.Fatal(err)
	}
	if oid() != before {
		t.Fatal("a plain restart made the views anew")
	}
	check()

	// An older text with other columns.
	for _, v := range allReportViews {
		if _, err := d.Exec(`DROP VIEW ` + v + `; CREATE VIEW ` + v + ` AS SELECT 1 AS old; GRANT SELECT ON ` + v + ` TO "` + role + `"`); err != nil {
			t.Fatal(err)
		}
	}
	if err := restart(nil); err != nil {
		t.Fatal(err)
	}
	check()

	// A migration that PostgreSQL refuses while a view uses the column, first with
	// one behind it that fails.
	change := &fstest.MapFile{Data: []byte("-- depends-on: finding_pictures_check\nALTER TABLE xfinit_finding_picture_checks ALTER COLUMN url TYPE VARCHAR(4000);\nALTER TABLE xfinit_finding_steps ADD COLUMN probe INT;")}
	if err := restart(fstest.MapFS{"xfinit_probe_a.sql": change, "xfinit_probe_b.sql": {Data: []byte("-- depends-on: xfinit_probe_a\nSELECT 1/0;")}}); err == nil {
		t.Fatal("the broken migration was accepted")
	}
	if got := oid(); got != "none,none,none,none" {
		t.Fatal(got)
	}
	if err := restart(fstest.MapFS{"xfinit_probe_a.sql": change}); err != nil {
		t.Fatal(err)
	}
	check()

	// The same in schema.sql, on a table of upstream.
	conn, err := d.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	runs := 0
	if err := schemaWithoutReportViews(t.Context(), conn, func() error {
		runs++
		_, err := conn.ExecContext(t.Context(), `ALTER TABLE traffic_evidence_snapshots ALTER COLUMN status TYPE BIGINT`)
		return err
	}); err != nil || runs != 2 {
		t.Fatal(runs, err)
	}
	refreshReportViews(t.Context(), conn)
	check()
}

// A dump as scripts/backup.sh makes it, restored into an empty database.
func TestReportViewsDumpAndRestore(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"pg_dump", "psql"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	dsn, d := openScratchMigratedDBWithDSN(t, "views_dump")
	finding, checked := reportFixture(t, d)
	role := portalRole(t, d, "dump", allReportViews...)
	dump, err := exec.CommandContext(t.Context(), "pg_dump", dsn).Output()
	if err != nil {
		t.Fatal(err)
	}
	target := scratchDSN(t, "views_restored")
	if err := ensureDatabase(target); err != nil {
		t.Fatal(err)
	}
	load := exec.CommandContext(t.Context(), "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", target)
	load.Stdin = strings.NewReader(string(dump))
	if out, err := load.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for range 2 { // the second start finds everything in place
		restored, err := Open(target)
		if err != nil {
			t.Fatal(err)
		}
		checkPortalReads(t, restored, role, finding, checked)
		if got := readable(t, restored, role); len(got) != 4 {
			t.Error(got)
		}
		restored.Close()
	}
}
