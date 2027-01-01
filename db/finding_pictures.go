package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits of picture evidence (docs/FINDING-PICTURES.md).
const (
	MaxPictureBytes     = 3 << 20
	MaxFindingPictures  = 6
	MaxTaskPictures     = 200
	MaxTaskPictureBytes = 200 << 20
)

const (
	PictureByServer   = "server"   // the server took it from the page in the browser
	PictureByOperator = "operator" // a person added it by hand
)

// ErrPictureLimit is wrapped by every refusal because of a limit.
var ErrPictureLimit = errors.New("picture limit reached")

// ErrPictureNotFound is returned for a picture the finding does not have.
var ErrPictureNotFound = errors.New("picture not found")

// FindingPicture is one picture. URL and HTTPStatus come from the browser, Title
// from the page and Role from the agent: show them as plain text. CheckedAt,
// OriginalUntil and OriginalDeletedAt belong to the check by a person.
type FindingPicture struct {
	ID                int64      `json:"id,string"`
	FindingID         *int64     `json:"finding_id"`
	TaskID            *int64     `json:"task_id"`
	Source            string     `json:"source"`
	SHA256            string     `json:"sha256"`
	Mime              string     `json:"mime"`
	Size              int64      `json:"size"`
	Width             int        `json:"width"`
	Height            int        `json:"height"`
	URL               string     `json:"url"`
	Title             string     `json:"title"`
	HTTPStatus        int        `json:"http_status"`
	Role              string     `json:"role"`
	Warnings          []string   `json:"warnings"`
	TrafficID         string     `json:"traffic_id"`
	CapturedAt        time.Time  `json:"captured_at"`
	CheckedAt         *time.Time `json:"checked_at"`
	OriginalUntil     *time.Time `json:"original_until"`
	OriginalDeletedAt *time.Time `json:"original_deleted_at"`
}

const pictureCols = `id,finding_id,task_id,source,sha256,mime,size,width,height,url,title,http_status,role,warnings,traffic_id,captured_at,checked_at,original_until,original_deleted_at`

func scanPicture(row interface{ Scan(...any) error }) (*FindingPicture, error) {
	var p FindingPicture
	var warnings []byte
	if err := row.Scan(&p.ID, &p.FindingID, &p.TaskID, &p.Source, &p.SHA256, &p.Mime, &p.Size, &p.Width, &p.Height, &p.URL, &p.Title, &p.HTTPStatus, &p.Role,
		&warnings, &p.TrafficID, &p.CapturedAt, &p.CheckedAt, &p.OriginalUntil, &p.OriginalDeletedAt); err != nil {
		return nil, err
	}
	p.Warnings = []string{}
	return &p, json.Unmarshal(warnings, &p.Warnings)
}

// clean bounds the texts that a page or a model wrote.
func (p *FindingPicture) clean() {
	cut := func(s string, n int) string {
		s = cleanStepText(s, false)
		if utf8.RuneCountInString(s) > n {
			s = string([]rune(s)[:n-1]) + "…"
		}
		return s
	}
	p.URL, p.Title, p.Role, p.TrafficID = cut(p.URL, 2000), cut(p.Title, 200), cut(p.Role, 60), cut(p.TrafficID, 200)
	if p.Warnings == nil {
		p.Warnings = []string{}
	}
	p.Warnings = slices.Clone(p.Warnings[:min(len(p.Warnings), 20)])
	for i := range p.Warnings {
		p.Warnings[i] = cut(p.Warnings[i], 40)
	}
}

// ListFindingPictures returns the pictures of a finding, oldest first.
func (d *DB) ListFindingPictures(ctx context.Context, findingID int64) ([]FindingPicture, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+pictureCols+` FROM xfinit_finding_pictures WHERE finding_id=$1 ORDER BY captured_at,id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingPicture{}
	for rows.Next() {
		p, err := scanPicture(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (d *DB) GetFindingPicture(ctx context.Context, findingID, id int64) (*FindingPicture, error) {
	p, err := scanPicture(d.QueryRowContext(ctx, `SELECT `+pictureCols+` FROM xfinit_finding_pictures WHERE finding_id=$1 AND id=$2`, findingID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPictureNotFound
	}
	return p, err
}

// CheckPictureRoomTx refuses a picture of size bytes that would break a limit.
func CheckPictureRoomTx(ctx context.Context, tx *sql.Tx, findingID, taskID *int64, size int64) error {
	if size > MaxPictureBytes {
		return fmt.Errorf("%w: the picture is larger than %d MB", ErrPictureLimit, MaxPictureBytes>>20)
	}
	if findingID != nil {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM xfinit_finding_pictures WHERE finding_id=$1`, *findingID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxFindingPictures {
			return fmt.Errorf("%w: a finding has at most %d pictures", ErrPictureLimit, MaxFindingPictures)
		}
	}
	if taskID != nil {
		var n, bytes int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(size),0) FROM xfinit_finding_pictures WHERE task_id=$1`, *taskID).Scan(&n, &bytes); err != nil {
			return err
		}
		if n >= MaxTaskPictures || bytes+size > MaxTaskPictureBytes {
			return fmt.Errorf("%w: a task has at most %d pictures and %d MB", ErrPictureLimit, MaxTaskPictures, MaxTaskPictureBytes>>20)
		}
	}
	return nil
}

// InsertPictureTx stores the row of a picture whose file is written. The caller
// holds the evidence lock (WithEvidenceTx), so the limits hold too. A picture for
// a finding gets the task of that finding.
func InsertPictureTx(ctx context.Context, tx *sql.Tx, p FindingPicture) (*FindingPicture, error) {
	p.clean()
	if p.FindingID != nil {
		if err := LockFindingEvidenceTx(tx, *p.FindingID, nil); err != nil {
			return nil, err
		}
		var owner *int64
		if err := tx.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1`, *p.FindingID).Scan(&owner); err != nil {
			return nil, err
		}
		if p.TaskID != nil && (owner == nil || *owner != *p.TaskID) {
			return nil, errors.New("the finding belongs to another task")
		}
		p.TaskID = owner
	} else if p.TaskID == nil {
		return nil, errors.New("a picture needs a task or a finding")
	} else if err := LockTaskEvidenceTx(tx, *p.TaskID); err != nil {
		return nil, err
	}
	if err := CheckPictureRoomTx(ctx, tx, p.FindingID, p.TaskID, p.Size); err != nil {
		return nil, err
	}
	warnings, err := json.Marshal(p.Warnings)
	if err != nil {
		return nil, err
	}
	return scanPicture(tx.QueryRowContext(ctx, `INSERT INTO xfinit_finding_pictures(finding_id,task_id,source,sha256,mime,size,width,height,url,title,http_status,role,warnings,traffic_id)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb,$14) RETURNING `+pictureCols,
		p.FindingID, p.TaskID, p.Source, p.SHA256, p.Mime, p.Size, p.Width, p.Height, p.URL, p.Title, p.HTTPStatus, p.Role, string(warnings), p.TrafficID))
}

// DeletePictureTx removes the row and returns it. lastUse is true when no other
// picture has the same file.
func DeletePictureTx(ctx context.Context, tx *sql.Tx, findingID, id int64) (p *FindingPicture, lastUse bool, err error) {
	if err = LockFindingEvidenceTx(tx, findingID, nil); err != nil {
		return nil, false, err
	}
	p, err = scanPicture(tx.QueryRowContext(ctx, `DELETE FROM xfinit_finding_pictures WHERE finding_id=$1 AND id=$2 RETURNING `+pictureCols, findingID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrPictureNotFound
	}
	if err != nil {
		return nil, false, err
	}
	err = tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM xfinit_finding_pictures WHERE sha256=$1)`, p.SHA256).Scan(&lastUse)
	return p, lastUse, err
}

// PictureFilesTx drops pictures that have neither a finding nor a task any more
// and returns the hashes that are still needed.
func PictureFilesTx(ctx context.Context, tx *sql.Tx) (map[string]bool, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM xfinit_finding_pictures WHERE finding_id IS NULL AND task_id IS NULL`); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT sha256 FROM xfinit_finding_pictures WHERE original_deleted_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return nil, err
		}
		out[hash] = true
	}
	return out, rows.Err()
}

// linkStepPicturesTx gives the finding the pictures its steps name. An id that is
// no picture of this task, or one too many, is removed from the step. Steps of an
// agent that leave a picture out keep it where the address is the same, and keep the
// reason for no picture when they have neither.
func linkStepPicturesTx(ctx context.Context, tx *sql.Tx, findingID int64, by string, old, steps []FindingStep) error {
	if by == stepsByAgent {
		named := map[string]bool{}
		for _, s := range steps {
			named[PictureRef(s.PictureID)] = true
		}
		for _, o := range old {
			if ref := PictureRef(o.PictureID); ref != "" && !named[ref] && o.URL != "" {
				if i := slices.IndexFunc(steps, func(s FindingStep) bool { return s.PictureID == "" && s.URL == o.URL }); i >= 0 {
					steps[i].PictureID = ref
				}
			}
		}
	}
	for i := range steps {
		ref := PictureRef(steps[i].PictureID)
		steps[i].PictureID = ref
		if ref == "" {
			continue
		}
		res, err := tx.ExecContext(ctx, `UPDATE xfinit_finding_pictures p SET finding_id=f.id FROM findings f
WHERE f.id=$1 AND p.id=$2::bigint AND (p.finding_id=f.id OR (p.finding_id IS NULL AND p.task_id=f.task_id
  AND (SELECT count(*) FROM xfinit_finding_pictures WHERE finding_id=f.id)<$3))`, findingID, ref, MaxFindingPictures)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			steps[i].PictureID = ""
		}
	}
	if by == stepsByAgent {
		keepPictureReason(old, steps)
	}
	return nil
}

// PictureRef reads "12" or "#12"; anything else is no picture.
func PictureRef(s string) string {
	id, err := strconv.ParseInt(strings.TrimPrefix(strings.TrimSpace(s), "#"), 10, 64)
	if err != nil || id <= 0 {
		return ""
	}
	return strconv.FormatInt(id, 10)
}

const findingPicturesArchiveTable = "xfinit_finding_pictures"

const findingPicturesArchiveQuery = `SELECT p.* FROM xfinit_finding_pictures p WHERE p.task_id=$1 ORDER BY p.id`

type archivedPicture struct {
	FindingPicture
	ID int64 `json:"id"`
}

// ArchivePictures reads the pictures of an archive; one from before this table has
// none. Their files are in the package under evidence/pictures.
func ArchivePictures(snapshot *TaskArchiveSnapshot) ([]FindingPicture, error) {
	raw := snapshot.Tables[findingPicturesArchiveTable]
	if rawRowCount(raw) == 0 {
		return nil, nil
	}
	var rows []archivedPicture
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	out := make([]FindingPicture, len(rows))
	for i, row := range rows {
		out[i] = row.FindingPicture
		out[i].ID = row.ID
	}
	return out, nil
}

// restoreFindingPicturesTx puts the rows back. A finding must belong to the task.
func restoreFindingPicturesTx(tx *sql.Tx, snapshot *TaskArchiveSnapshot) error {
	pictures, err := ArchivePictures(snapshot)
	if err != nil {
		return err
	}
	// Pictures without a finding stayed with the task row.
	if _, err := tx.Exec(`DELETE FROM xfinit_finding_pictures WHERE task_id=$1`, snapshot.TaskID); err != nil {
		return err
	}
	for _, p := range pictures {
		p.clean()
		if p.FindingID != nil {
			var ok bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)`, *p.FindingID, snapshot.TaskID).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("picture %d references a finding outside the archived task", p.ID)
			}
		}
		warnings, err := json.Marshal(p.Warnings)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO xfinit_finding_pictures(`+pictureCols+`)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,$15,$16,$17,$18,$19)`,
			p.ID, p.FindingID, snapshot.TaskID, p.Source, p.SHA256, p.Mime, p.Size, p.Width, p.Height, p.URL, p.Title, p.HTTPStatus, p.Role,
			string(warnings), p.TrafficID, p.CapturedAt, p.CheckedAt, p.OriginalUntil, p.OriginalDeletedAt); err != nil {
			return err
		}
	}
	return nil
}
