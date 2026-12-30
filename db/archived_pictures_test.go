package db

import (
	"database/sql"
	"fmt"
	"io"
	"strings"
	"testing"
)

const archivedAsText = `SELECT COALESCE(string_agg(concat_ws('|',id,finding_id,task_id,COALESCE(checked_at::text,'none'),COALESCE(sha256,'none')),E'\n' ORDER BY id),'') FROM xfinit_report_pictures_archived`

// maskedAsText is what the archive has to keep of the pictures, in the same form.
const maskedAsText = `SELECT COALESCE(string_agg(concat_ws('|',p.id,p.finding_id,p.task_id,COALESCE(v.checked_at::text,'none'),COALESCE(v.sha256,'none')),E'\n' ORDER BY p.id),'')
FROM xfinit_finding_pictures p LEFT JOIN xfinit_report_pictures_masked v ON v.id=p.id WHERE p.finding_id=$1`

// archiveFixture is reportFixture without its traffic, whose hashes are made up: a
// restore refuses them.
func archiveFixture(t *testing.T, d *DB) (finding, checked, task int64) {
	t.Helper()
	finding, checked = reportFixture(t, d)
	if _, err := d.Exec(`DELETE FROM finding_traffic_bindings; DELETE FROM traffic_evidence_snapshots`); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`UPDATE xfinit_finding_pictures p SET task_id=f.task_id FROM findings f WHERE f.id=p.finding_id RETURNING p.task_id`).Scan(&task); err != nil {
		t.Fatal(err)
	}
	return finding, checked, task
}

func oneText(t *testing.T, d *DB, q string, args ...any) (out string) {
	t.Helper()
	if err := d.QueryRow(q, args...).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func restoreArchivedTask(t *testing.T, d *DB, id int64, snap *TaskArchiveSnapshot, records io.Reader) {
	t.Helper()
	if _, err := d.QueueTaskArchiveRestore(id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchiveWithLLMRecords(id, snap, 0, records); err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchiveRestore(id); err != nil {
		t.Fatal(err)
	}
}

// Of the pictures of an archived task the portal sees which copy was the checked one
// at that moment, through a view of its own and without a word of them.
func TestArchivedPicturesForThePortal(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "archived_pictures")
	finding, checked, task := archiveFixture(t, d)
	_, otherFinding := stepsFixture(t, d, "another task")
	if _, err := addPicture(t, d, FindingPicture{FindingID: &otherFinding.FindingID}); err != nil {
		t.Fatal(err)
	}
	role := portalRole(t, d, "archived", archivedPicturesView)
	portal := func() string {
		t.Helper()
		got, err := asRole(t, d, role, archivedAsText)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := readable(t, d, role); len(got) != 1 || got[0] != archivedPicturesView {
		t.Fatalf("the role reaches %v", got)
	}
	if got, err := asRole(t, d, role, `SELECT count(*)::text FROM xfinit_archived_pictures`); err == nil {
		t.Fatalf("the role reads the table: %s", got)
	}
	if columns := oneText(t, d, `SELECT string_agg(column_name||' '||udt_name,',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_name=$1`, archivedPicturesView); columns != "id int8,finding_id int8,task_id int8,checked_at timestamptz,sha256 text" {
		t.Fatalf("the contract with the portal changed: %s", columns)
	}
	if got := portal(); got != "" {
		t.Fatalf("a live task has rows: %s", got)
	}

	// Archive: one checked, five that no report may show.
	first := oneText(t, d, maskedAsText, finding)
	if strings.Count(first, "\n") != 5 || strings.Count(first, "none|none") != 5 || !strings.HasPrefix(first, fmt.Sprintf("%d|", checked)) {
		t.Fatalf("fixture:\n%s", first)
	}
	id, snap, records := archiveTargetTask(t, d, task)
	if got := portal(); got != first {
		t.Fatalf("archived:\n%s\nwant\n%s", got, first)
	}
	// Restore: the masked view says the same as before, so nothing looks changed.
	restoreArchivedTask(t, d, id, snap, records)
	if got := portal(); got != "" {
		t.Fatalf("restored, but the rows are still there: %s", got)
	}
	if got := oneText(t, d, maskedAsText, finding); got != first {
		t.Fatalf("restored:\n%s\nwant\n%s", got, first)
	}

	// Withdrawn just before the second archive; another picture is deleted.
	if _, err := d.Exec(`UPDATE xfinit_finding_picture_checks SET state='unusable' WHERE picture_id=$1`, checked); err != nil {
		t.Fatal(err)
	}
	if err := d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error {
		_, _, err := DeletePictureTx(t.Context(), tx, finding, checked+1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	id, snap, records = archiveTargetTask(t, d, task)
	second := portal()
	if strings.Count(second, "\n") != 4 || strings.Count(second, "none|none") != 5 || !strings.HasPrefix(second, fmt.Sprintf("%d|", checked)) || strings.Contains(second, fmt.Sprintf("\n%d|", checked+1)) {
		t.Fatalf("second archive:\n%s", second)
	}

	// Checked again, with another copy, before the third.
	restoreArchivedTask(t, d, id, snap, records)
	if _, err := d.Exec(`UPDATE xfinit_finding_picture_checks SET state='checked',copy_data='again',copy_sha256=encode(sha256('again'),'hex') WHERE picture_id=$1`, checked); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE xfinit_finding_pictures SET checked_at=now() WHERE id=$1`, checked); err != nil {
		t.Fatal(err)
	}
	id, _, _ = archiveTargetTask(t, d, task)
	line := func(s string) string { l, _, _ := strings.Cut(s, "\n"); return l }
	if got := line(portal()); got == line(first) || strings.Contains(got, "none") {
		t.Fatalf("a new check looks like %s, before it was %s", got, line(first))
	}

	// The archive is deleted, and the task with it.
	if _, err := d.QueueTaskArchiveDelete(id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTaskArchiveStub(id); err != nil {
		t.Fatal(err)
	}
	if got := portal(); got != "" {
		t.Fatalf("the archive is deleted, left are %s", got)
	}
}

// Whatever fails in the transaction of the archive or of the restore, the rows and
// the pictures never say two things.
func TestArchivedPicturesWhenAnArchiveFails(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "archived_pictures_fail")
	finding, _, task := archiveFixture(t, d)
	want := oneText(t, d, maskedAsText, finding)
	if _, err := d.Exec(`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN IF NEW.archived_at IS DISTINCT FROM OLD.archived_at THEN RAISE EXCEPTION ''half way''; END IF; RETURN NEW; END';
CREATE TRIGGER refuse BEFORE UPDATE ON tasks FOR EACH ROW EXECUTE FUNCTION refuse()`); err != nil {
		t.Fatal(err)
	}
	broken := func(on bool) {
		t.Helper()
		word := map[bool]string{true: "ENABLE", false: "DISABLE"}[on]
		if _, err := d.Exec(`ALTER TABLE tasks ` + word + ` TRIGGER refuse`); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	var records strings.Builder
	snap, err := d.SnapshotTaskArchiveWithLLMRecords(task, &records)
	if err != nil {
		t.Fatal(err)
	}
	complete := func() error { return d.CompleteTaskArchive(archive.ID, snap, "/tmp/half.tar.zst", "abc", 1, 1) }
	if err := complete(); err == nil || !strings.Contains(err.Error(), "half way") {
		t.Fatalf("the archive did not fail: %v", err)
	}
	if got := oneText(t, d, archivedAsText); got != "" {
		t.Fatalf("a failed archive left %s", got)
	}
	if got := oneText(t, d, maskedAsText, finding); got != want {
		t.Fatalf("a failed archive changed the pictures:\n%s", got)
	}
	broken(false)
	if err := complete(); err != nil {
		t.Fatal(err)
	}
	if got := oneText(t, d, archivedAsText); got != want {
		t.Fatalf("the next try:\n%s\nwant\n%s", got, want)
	}

	// The restore fails, then works.
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	restore := func() error {
		_, err := d.RestoreTaskArchiveWithLLMRecords(archive.ID, snap, 0, strings.NewReader(records.String()))
		return err
	}
	broken(true)
	if err := restore(); err == nil || !strings.Contains(err.Error(), "half way") {
		t.Fatalf("the restore did not fail: %v", err)
	}
	if got := oneText(t, d, archivedAsText); got != want {
		t.Fatalf("a failed restore left\n%s", got)
	}
	broken(false)
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	if got := oneText(t, d, archivedAsText); got != "" {
		t.Fatalf("restored, left are %s", got)
	}

	// A task that is deleted outright takes its rows along, whoever wrote them.
	if _, err := d.Exec(`INSERT INTO xfinit_archived_pictures(picture_id,finding_id,task_id) VALUES(999,$1,$2)`, finding, task); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteFindingsByTask(task); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTask(task); err != nil {
		t.Fatal(err)
	}
	if got := oneText(t, d, archivedAsText); got != "" {
		t.Fatalf("the task is deleted, left are %s", got)
	}
}
