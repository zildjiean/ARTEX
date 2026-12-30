package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"
)

// States of a picture. Only SavePictureCheck sets them, for a signed-in person.
const (
	PictureOpen     = "open"
	PictureChecked  = "checked"
	PictureUnusable = "unusable"
)

// PictureOriginalDays is how long an original is kept after the check.
const PictureOriginalDays = 90

// MaxPictureEdits bounds the boxes and marks of one picture.
const MaxPictureEdits = 200

// Limits of the words of a page. The text of a longer one is cut, and what stands
// behind the last one is not known: the picture window says so.
const (
	MaxPictureWords      = 6000
	MaxPictureWordLength = 4000
	MaxPictureText       = 200_000 // of all words together
)

// PictureTextCut reports whether these limits cut the text of the page.
func PictureTextCut(words []PictureWord) bool {
	n := 0
	for _, w := range words {
		n += utf8.RuneCountInString(w.Text)
	}
	return len(words) >= MaxPictureWords || n >= MaxPictureText
}

const (
	EditHide  = "hide"
	EditFrame = "frame"
	EditArrow = "arrow"
)

// PictureEdit is a hide box or a mark, in pixels of the original. An arrow goes
// from X,Y to X+W,Y+H, so its W and H can be negative.
type PictureEdit struct {
	Kind string `json:"kind"`
	X    int    `json:"x"`
	Y    int    `json:"y"`
	W    int    `json:"w"`
	H    int    `json:"h"`
}

// PictureWord is one word the page showed, and where. Words with the same Group
// belong to one block of text. Label is the text before that block or above it.
type PictureWord struct {
	Text  string `json:"t"`
	X     int    `json:"x"`
	Y     int    `json:"y"`
	W     int    `json:"w"`
	H     int    `json:"h"`
	Group int    `json:"g,omitempty"`
	Space bool   `json:"s,omitempty"`
	Label string `json:"l,omitempty"`
	// Field is the kind of an input field: password, or field for another one.
	Field string `json:"f,omitempty"`
}

// PictureCheck is what is stored about the check, without the bytes. URL, Title
// and Role are the texts that go with the copy into a masked report.
type PictureCheck struct {
	PictureID      int64         `json:"picture_id,string"`
	Version        int64         `json:"version"`
	State          string        `json:"state"`
	Edits          []PictureEdit `json:"edits"`
	URL            string        `json:"url"`
	Title          string        `json:"title"`
	Role           string        `json:"role"`
	UpdatedBy      string        `json:"updated_by"`
	UpdatedAt      *time.Time    `json:"updated_at"`
	OriginalSHA256 string        `json:"original_sha256"`
	CopySHA256     string        `json:"copy_sha256"`
	CopyMime       string        `json:"copy_mime"`
	CopySize       int64         `json:"copy_size"`
	CopyWidth      int           `json:"copy_width"`
	CopyHeight     int           `json:"copy_height"`
}

// PictureReviewer is the signed-in person of a request.
type PictureReviewer struct {
	ID   int64
	Name string
}

// PictureCopy is a picture made from the original.
type PictureCopy struct {
	Data          []byte
	SHA256        string
	Mime          string
	Width, Height int
}

func (c *PictureCopy) fits() bool {
	sum := sha256.Sum256(c.Data)
	return len(c.Data) > 0 && hex.EncodeToString(sum[:]) == c.SHA256
}

func bytesOrNull(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// PictureConflictError says that someone else saved the picture first.
type PictureConflictError struct{ Current PictureCheck }

func (e *PictureConflictError) Error() string {
	return "someone else changed this picture meanwhile, so nothing was saved"
}

var (
	// ErrPictureOriginalGone: the boxes cannot change without the original.
	ErrPictureOriginalGone = errors.New("the original was deleted, so boxes and marks can no longer change")
	// ErrPictureTextsChanged: a text of the finding is not as the person read it.
	ErrPictureTextsChanged = errors.New("the texts of the finding changed after they were read; read them again")
	// ErrPictureChanged: the file on the disk is not the picture that was taken.
	ErrPictureChanged = errors.New("the file of the original was changed on the disk")
)

const pictureCheckCols = `c.picture_id,c.version,c.state,c.edits,c.url,c.title,c.role,c.updated_by,c.updated_at,c.original_sha256,c.copy_sha256,c.copy_mime,COALESCE(length(c.copy_data),0),c.copy_width,c.copy_height`

func scanPictureCheck(row interface{ Scan(...any) error }) (*PictureCheck, error) {
	var c PictureCheck
	var edits []byte
	if err := row.Scan(&c.PictureID, &c.Version, &c.State, &edits, &c.URL, &c.Title, &c.Role, &c.UpdatedBy, &c.UpdatedAt, &c.OriginalSHA256,
		&c.CopySHA256, &c.CopyMime, &c.CopySize, &c.CopyWidth, &c.CopyHeight); err != nil {
		return nil, err
	}
	c.Edits = []PictureEdit{}
	return &c, json.Unmarshal(edits, &c.Edits)
}

// ListPictureChecks returns the checks of the pictures of a finding by picture.
// A picture nobody has opened may have none.
func (d *DB) ListPictureChecks(ctx context.Context, findingID int64) (map[int64]PictureCheck, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+pictureCheckCols+` FROM xfinit_finding_picture_checks c JOIN xfinit_finding_pictures p ON p.id=c.picture_id WHERE p.finding_id=$1`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]PictureCheck{}
	for rows.Next() {
		c, err := scanPictureCheck(rows)
		if err != nil {
			return nil, err
		}
		out[c.PictureID] = *c
	}
	return out, rows.Err()
}

func pictureCheckOf(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id int64) (*PictureCheck, error) {
	c, err := scanPictureCheck(q.QueryRowContext(ctx, `SELECT `+pictureCheckCols+` FROM xfinit_finding_picture_checks c WHERE c.picture_id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return &PictureCheck{PictureID: id, State: PictureOpen, Edits: []PictureEdit{}}, nil
	}
	return c, err
}

// GetPictureCheck returns the check and the words of the page. words is nil when
// nothing is known about the page.
func (d *DB) GetPictureCheck(ctx context.Context, id int64) (c *PictureCheck, words []PictureWord, err error) {
	if c, err = pictureCheckOf(ctx, d, id); err != nil {
		return nil, nil, err
	}
	var raw []byte
	err = d.QueryRowContext(ctx, `SELECT page FROM xfinit_finding_picture_checks WHERE picture_id=$1`, id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return c, nil, nil
	}
	if err != nil || raw == nil {
		return c, nil, err
	}
	return c, words, json.Unmarshal(raw, &words)
}

// SetPicturePageTx keeps the words of the page of a new picture.
func SetPicturePageTx(ctx context.Context, tx *sql.Tx, id int64, words []PictureWord) error {
	for i := range words {
		words[i].Text, words[i].Label = cleanStepText(words[i].Text, false), cleanStepText(words[i].Label, false)
	}
	raw, err := json.Marshal(words)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO xfinit_finding_picture_checks(picture_id,page) VALUES($1,$2::jsonb)`, id, string(raw))
	return err
}

// GetPictureCopy returns the copy for masked reports.
func (d *DB) GetPictureCopy(ctx context.Context, findingID, id int64) (*PictureCopy, error) {
	var c PictureCopy
	err := d.QueryRowContext(ctx, `SELECT c.copy_data,c.copy_sha256,c.copy_mime,c.copy_width,c.copy_height FROM xfinit_finding_picture_checks c
JOIN xfinit_finding_pictures p ON p.id=c.picture_id WHERE p.finding_id=$1 AND p.id=$2 AND c.copy_data IS NOT NULL`, findingID, id).Scan(&c.Data, &c.SHA256, &c.Mime, &c.Width, &c.Height)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPictureNotFound
	}
	if err == nil && !c.fits() {
		return nil, errors.New("the stored copy is damaged")
	}
	return &c, err
}

// PictureReview is what a person saves.
type PictureReview struct {
	Version          int64
	State            string
	Edits            []PictureEdit
	URL, Title, Role string
	// OriginalSHA256, Copy and Real are set for PictureChecked: the original that
	// the person saw, and the pictures made from it.
	OriginalSHA256 string
	Copy, Real     *PictureCopy
	// Hidden is what the page showed under the hide boxes, for PictureChecked; nil
	// when the words of the page are not known.
	Hidden []string
	// HiddenGapKnown: ARTEX knows that Hidden misses something under the boxes. False says
	// only that it knows of no gap, never that Hidden is complete. Nil with Hidden.
	HiddenGapKnown *bool
	// ReadTexts are the TextsBeside the picture that the person has confirmed. When they
	// are no longer the same, nothing is saved. Nil: not compared.
	ReadTexts []FindingText
}

// CheckPictureEdits refuses what does not fit on the picture.
func CheckPictureEdits(edits []PictureEdit, width, height int) error {
	if len(edits) > MaxPictureEdits {
		return fmt.Errorf("a picture has at most %d boxes and marks", MaxPictureEdits)
	}
	for _, e := range edits {
		// Each number by itself first, so that no sum can overflow.
		for _, n := range []int{e.X, e.Y, e.W, e.H} {
			if n < -100000 || n > 100000 {
				return errors.New("a box or mark is outside the picture")
			}
		}
		if e.X < 0 || e.Y < 0 || e.X > width || e.Y > height || e.X+e.W < 0 || e.Y+e.H < 0 || e.X+e.W > width || e.Y+e.H > height {
			return errors.New("a box or mark is outside the picture")
		}
		switch e.Kind {
		case EditHide, EditFrame:
			if e.W < 1 || e.H < 1 {
				return errors.New("a box has no size")
			}
		case EditArrow:
			if e.W == 0 && e.H == 0 {
				return errors.New("an arrow has no length")
			}
		default:
			return errors.New("unknown kind of box or mark")
		}
	}
	return nil
}

// SavePictureCheck is the only way to a checked picture. It needs a signed-in
// person and the version that the person saw. Everything that is saved without
// the state checked puts the picture back to not checked and drops the copies.
func (d *DB) SavePictureCheck(ctx context.Context, findingID, id int64, by PictureReviewer, in PictureReview) error {
	if by.ID <= 0 || by.Name == "" {
		return errors.New("only a signed-in person can check a picture")
	}
	if in.State != PictureOpen && in.State != PictureChecked && in.State != PictureUnusable {
		return errors.New("unknown state")
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		// Not while the task goes into an archive: the check would be lost.
		if err := LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		p, err := scanPicture(tx.QueryRowContext(ctx, `SELECT `+pictureCols+` FROM xfinit_finding_pictures WHERE finding_id=$1 AND id=$2 FOR UPDATE`, findingID, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrPictureNotFound
		}
		if err != nil {
			return err
		}
		current, err := pictureCheckOf(ctx, tx, id)
		if err != nil {
			return err
		}
		if current.Version != in.Version {
			return &PictureConflictError{Current: *current}
		}
		if in.ReadTexts != nil {
			texts, err := findingTexts(ctx, tx, findingID)
			if err != nil {
				return err
			}
			if !slices.Equal(TextsBeside(id, texts), in.ReadTexts) {
				return ErrPictureTextsChanged
			}
		}
		if p.OriginalDeletedAt != nil {
			return saveWithoutOriginalTx(ctx, tx, current, by, in)
		}
		if err := CheckPictureEdits(in.Edits, p.Width, p.Height); err != nil {
			return err
		}
		texts := FindingPicture{URL: in.URL, Title: in.Title, Role: in.Role}
		texts.clean()
		edits, err := json.Marshal(append([]PictureEdit{}, in.Edits...))
		if err != nil {
			return err
		}
		var original string
		var hidden []string
		var unsure *bool
		copied, real := &PictureCopy{}, &PictureCopy{}
		if in.State == PictureChecked {
			if in.OriginalSHA256 != p.SHA256 {
				return ErrPictureChanged
			}
			if in.Copy == nil || in.Real == nil || !in.Copy.fits() || !in.Real.fits() {
				return errors.New("a checked picture needs its copies")
			}
			original, copied, real, hidden, unsure = p.SHA256, in.Copy, in.Real, in.Hidden, in.HiddenGapKnown
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO xfinit_finding_picture_checks AS c(picture_id,version,state,edits,url,title,role,updated_by,updated_by_id,updated_at,original_sha256,copy_sha256,copy_mime,copy_width,copy_height,copy_data,real_sha256,real_mime,real_data,hidden,hidden_gap_known)
VALUES($1,1,$2,$3::jsonb,$4,$5,$6,$7,$8,now(),$9,$10,$11,$12,$13,$14,$15,$16,$17,$18::text[],$19)
ON CONFLICT(picture_id) DO UPDATE SET version=c.version+1,state=EXCLUDED.state,edits=EXCLUDED.edits,url=EXCLUDED.url,title=EXCLUDED.title,role=EXCLUDED.role,
updated_by=EXCLUDED.updated_by,updated_by_id=EXCLUDED.updated_by_id,updated_at=EXCLUDED.updated_at,original_sha256=EXCLUDED.original_sha256,
copy_sha256=EXCLUDED.copy_sha256,copy_mime=EXCLUDED.copy_mime,copy_width=EXCLUDED.copy_width,copy_height=EXCLUDED.copy_height,copy_data=EXCLUDED.copy_data,
real_sha256=EXCLUDED.real_sha256,real_mime=EXCLUDED.real_mime,real_data=EXCLUDED.real_data,hidden=EXCLUDED.hidden,hidden_gap_known=EXCLUDED.hidden_gap_known`,
			id, in.State, string(edits), texts.URL, texts.Title, texts.Role, by.Name, by.ID, original,
			copied.SHA256, copied.Mime, copied.Width, copied.Height, bytesOrNull(copied.Data), real.SHA256, real.Mime, bytesOrNull(real.Data), hidden, unsure); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE xfinit_finding_pictures SET checked_at=CASE WHEN $2 THEN now() END,
original_until=CASE WHEN $2 THEN now()+make_interval(days=>$3) END WHERE id=$1`, id, in.State == PictureChecked, PictureOriginalDays)
		return err
	})
}

// saveWithoutOriginalTx: only the copy is left, so a person can only say whether
// it may be used.
func saveWithoutOriginalTx(ctx context.Context, tx *sql.Tx, current *PictureCheck, by PictureReviewer, in PictureReview) error {
	if in.State == PictureOpen || current.CopySize == 0 || !slices.Equal(in.Edits, current.Edits) {
		return ErrPictureOriginalGone
	}
	if _, err := tx.ExecContext(ctx, `UPDATE xfinit_finding_picture_checks SET version=version+1,state=$2,updated_by=$3,updated_by_id=$4,updated_at=now() WHERE picture_id=$1`,
		current.PictureID, in.State, by.Name, by.ID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE xfinit_finding_pictures SET checked_at=CASE WHEN $2 THEN now() END WHERE id=$1`, current.PictureID, in.State == PictureChecked)
	return err
}

// ReopenPictureTx puts a checked picture back to not checked, because its
// original is no longer the one that was checked.
func ReopenPictureTx(ctx context.Context, tx *sql.Tx, id int64) error {
	res, err := tx.ExecContext(ctx, `UPDATE xfinit_finding_picture_checks SET version=version+1,state='open',updated_by='',updated_by_id=0,updated_at=now(),
original_sha256='',copy_sha256='',copy_mime='',copy_width=0,copy_height=0,copy_data=NULL,real_sha256='',real_mime='',real_data=NULL,hidden=NULL,hidden_gap_known=NULL WHERE picture_id=$1 AND state='checked'`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE xfinit_finding_pictures SET checked_at=NULL,original_until=NULL WHERE id=$1`, id)
	return err
}

// pictureIsDue: the original may go, because a person checked the picture long
// enough ago.
const pictureIsDue = `p.original_until<=$1 AND p.original_deleted_at IS NULL AND p.checked_at IS NOT NULL AND c.state='checked' AND c.original_sha256=p.sha256`

// DuePictureOriginals lists pictures whose original has to go at now.
func (d *DB) DuePictureOriginals(ctx context.Context, now time.Time) ([]int64, error) {
	return queryList(d, scanInt64, `SELECT p.id FROM xfinit_finding_pictures p JOIN xfinit_finding_picture_checks c ON c.picture_id=p.id WHERE `+pictureIsDue+` ORDER BY p.original_until,p.id`, now)
}

// DuePictureTx reads one of them again under the lock, with its copy; nil when it
// is no longer due.
func DuePictureTx(ctx context.Context, tx *sql.Tx, id int64, now time.Time) (*FindingPicture, *PictureCopy, error) {
	// The finding first, as a change of its texts does: OriginalDeletedTx reads them.
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM findings WHERE id=(SELECT finding_id FROM xfinit_finding_pictures WHERE id=$1) FOR UPDATE`, id); err != nil {
		return nil, nil, err
	}
	p, err := scanPicture(tx.QueryRowContext(ctx, `SELECT `+pictureCols+` FROM xfinit_finding_pictures WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var c PictureCopy
	err = tx.QueryRowContext(ctx, `SELECT c.copy_data,c.copy_sha256,c.copy_mime FROM xfinit_finding_pictures p JOIN xfinit_finding_picture_checks c ON c.picture_id=p.id
WHERE p.id=$2 AND `+pictureIsDue, now, id).Scan(&c.Data, &c.SHA256, &c.Mime)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if !c.fits() {
		return nil, nil, fmt.Errorf("the copy of picture %d is damaged, so its original stays", id)
	}
	return p, &c, nil
}

// PictureRest are the texts of a picture that stay without its original. RecordedURL
// takes the place of the address in the browser; its title and account become those of
// the copy.
type PictureRest struct {
	URL, Title, Role, RecordedURL string
	Hidden                        []string
}

// PictureRestOf makes them from the check, the words of the page (nil when they are
// not known) and the hidden values.
type PictureRestOf func(c PictureCheck, words []PictureWord, hidden []string) PictureRest

// OriginalDeletedTx records that the original goes, and with it everything else
// that shows what the boxes hide: the picture with real values, the words of the page,
// and the address, title and account as recorded. Hidden values that stand in a text of
// the finding stay, so that a masked report can hide them there. The caller has the
// lock of DuePictureTx.
func OriginalDeletedTx(ctx context.Context, tx *sql.Tx, p *FindingPicture, now time.Time, rest PictureRestOf) error {
	if p.FindingID == nil {
		return fmt.Errorf("picture %d has no finding", p.ID)
	}
	check, err := pictureCheckOf(ctx, tx, p.ID)
	if err != nil {
		return err
	}
	var page, list []byte
	if err := tx.QueryRowContext(ctx, `SELECT page,to_jsonb(hidden) FROM xfinit_finding_picture_checks WHERE picture_id=$1`, p.ID).Scan(&page, &list); err != nil {
		return err
	}
	var words []PictureWord
	var hidden []string
	for _, x := range []struct {
		raw []byte
		to  any
	}{{page, &words}, {list, &hidden}} {
		if x.raw != nil {
			if err := json.Unmarshal(x.raw, x.to); err != nil {
				return err
			}
		}
	}
	r := rest(*check, words, hidden)
	if _, err := tx.ExecContext(ctx, `UPDATE xfinit_finding_pictures SET original_deleted_at=$2,url=$3,title=$4,role=$5 WHERE id=$1`, p.ID, now, r.RecordedURL, r.Title, r.Role); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE xfinit_finding_picture_checks SET real_sha256='',real_mime='',real_data=NULL,page=NULL,url=$2,title=$3,role=$4,hidden=$5::text[] WHERE picture_id=$1`,
		p.ID, r.URL, r.Title, r.Role, r.Hidden); err != nil {
		return err
	}
	return pruneHiddenTx(ctx, tx, *p.FindingID)
}

// ReportPicture is a picture as a report may show it.
type ReportPicture struct {
	ID             int64
	FindingID      int64
	CapturedAt     time.Time
	CheckedAt      time.Time
	HTTPStatus     int
	OriginalSHA256 string
	SHA256         string // of Data
	Mime           string
	Data           []byte
	URL            string
	Title          string
	Role           string
	Real           bool // Data and texts show real values
	Marks          int  // number of boxes and marks that were added
}

// reportPictureRule is the one rule for reports: a person checked exactly this
// original, and the bytes are the ones that were made then.
const reportPictureRule = `c.state='checked' AND p.checked_at IS NOT NULL AND c.original_sha256=p.sha256 AND p.finding_id IS NOT NULL AND encode(sha256(c.copy_data),'hex')=c.copy_sha256`

// The bodies of the two views of pictures that the report portal reads
// (report_views.go). Only the masked one has the hidden values. frames says where
// the frames and arrows are. It is built key by key and leaves the hide boxes out: a
// report must not tell where something was hidden.
const (
	reportPictureFrames = `(SELECT COALESCE(jsonb_agg(jsonb_build_object('kind',e.edit->'kind','x',e.edit->'x','y',e.edit->'y','w',e.edit->'w','h',e.edit->'h') ORDER BY e.n),'[]'::jsonb)
FROM jsonb_array_elements(c.edits) WITH ORDINALITY AS e(edit,n) WHERE e.edit->>'kind' IN ('frame','arrow')) AS frames`
	maskedReportPicturesQuery = `SELECT p.id,p.finding_id,p.captured_at,p.checked_at,p.http_status,p.sha256 AS original_sha256,c.copy_sha256 AS sha256,c.copy_mime AS mime,c.copy_data AS data,c.url,c.title,c.role,false AS real,jsonb_array_length(c.edits) AS marks,c.hidden,c.hidden_gap_known,` + reportPictureFrames + `
FROM xfinit_finding_pictures p JOIN xfinit_finding_picture_checks c ON c.picture_id=p.id WHERE ` + reportPictureRule
	realReportPicturesQuery = `SELECT p.id,p.finding_id,p.captured_at,p.checked_at,p.http_status,p.sha256 AS original_sha256,c.real_sha256 AS sha256,c.real_mime AS mime,c.real_data AS data,p.url,p.title,p.role,true AS real,jsonb_array_length(c.edits) AS marks,` + reportPictureFrames + `
FROM xfinit_finding_pictures p JOIN xfinit_finding_picture_checks c ON c.picture_id=p.id WHERE ` + reportPictureRule + ` AND c.real_data IS NOT NULL AND encode(sha256(c.real_data),'hex')=c.real_sha256`
)

// ReportPictures returns the pictures a report of the finding may show. With real
// values it falls back to the copy where the original is gone.
func (d *DB) ReportPictures(ctx context.Context, findingID int64, real bool) ([]ReportPicture, error) {
	read := func(view string) ([]ReportPicture, error) {
		rows, err := d.QueryContext(ctx, `SELECT id,finding_id,captured_at,checked_at,http_status,original_sha256,sha256,mime,data,url,title,role,"real",marks FROM `+view+` WHERE finding_id=$1 ORDER BY captured_at,id`, findingID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []ReportPicture
		for rows.Next() {
			var p ReportPicture
			if err := rows.Scan(&p.ID, &p.FindingID, &p.CapturedAt, &p.CheckedAt, &p.HTTPStatus, &p.OriginalSHA256, &p.SHA256, &p.Mime, &p.Data, &p.URL, &p.Title, &p.Role, &p.Real, &p.Marks); err != nil {
				return nil, err
			}
			out = append(out, p)
		}
		return out, rows.Err()
	}
	masked, err := read(maskedReportPicturesView)
	if err != nil || !real {
		return masked, err
	}
	originals, err := read(realReportPicturesView)
	if err != nil {
		return nil, err
	}
	for i := range masked {
		if j := slices.IndexFunc(originals, func(p ReportPicture) bool { return p.ID == masked[i].ID }); j >= 0 {
			masked[i] = originals[j]
		}
	}
	return masked, nil
}

// noteArchivedPicturesTx runs in the transaction of an archive, before the findings
// go. It writes what the masked view says about each picture at that moment; a
// picture that it does not show gets a row without a check.
func noteArchivedPicturesTx(tx *sql.Tx, taskID int64) error {
	_, err := tx.Exec(`INSERT INTO xfinit_archived_pictures(picture_id,finding_id,task_id,checked_at,copy_sha256)
SELECT p.id,p.finding_id,f.task_id,CASE WHEN c.picture_id IS NOT NULL THEN p.checked_at END,c.copy_sha256
FROM findings f JOIN xfinit_finding_pictures p ON p.finding_id=f.id
LEFT JOIN xfinit_finding_picture_checks c ON c.picture_id=p.id AND `+reportPictureRule+`
WHERE f.task_id=$1`, taskID)
	return err
}

const pictureChecksArchiveTable = "xfinit_finding_picture_checks"

// The bytes are written as base64, half the size of the hex text of a bytea.
const pictureChecksArchiveQuery = `SELECT c.picture_id,c.version,c.state,c.edits,c.url,c.title,c.role,c.updated_by,c.updated_by_id,c.updated_at,c.original_sha256,c.copy_sha256,c.copy_mime,c.copy_width,c.copy_height,
encode(c.copy_data,'base64') AS copy_data,c.real_sha256,c.real_mime,encode(c.real_data,'base64') AS real_data,c.page,c.hidden,c.hidden_gap_known
FROM xfinit_finding_picture_checks c JOIN xfinit_finding_pictures p ON p.id=c.picture_id WHERE p.task_id=$1 ORDER BY c.picture_id`

type archivedPictureCheck struct {
	PictureCheck
	PictureID   int64           `json:"picture_id"`
	UpdatedByID int64           `json:"updated_by_id"`
	CopyData    []byte          `json:"copy_data"`
	RealSHA256  string          `json:"real_sha256"`
	RealMime    string          `json:"real_mime"`
	RealData    []byte          `json:"real_data"`
	Page        json.RawMessage `json:"page"`
	Hidden      []string        `json:"hidden"`
	Unsure      *bool           `json:"hidden_gap_known"`
}

// ExpireArchivedPictures changes an archive before it is restored: a picture whose
// original is due at now comes back as OriginalDeletedTx would have left it. It changes
// what is read from the package, not the package.
func ExpireArchivedPictures(snapshot *TaskArchiveSnapshot, now time.Time, rest PictureRestOf) error {
	pictures, checks := []archivedPicture{}, []archivedPictureCheck{}
	for table, to := range map[string]any{findingPicturesArchiveTable: &pictures, pictureChecksArchiveTable: &checks} {
		if raw := snapshot.Tables[table]; rawRowCount(raw) > 0 {
			if err := json.Unmarshal(raw, to); err != nil {
				return err
			}
		}
	}
	changed := false
	for i := range pictures {
		p := &pictures[i]
		j := slices.IndexFunc(checks, func(c archivedPictureCheck) bool { return c.PictureID == p.ID })
		if j < 0 {
			continue
		}
		c := &checks[j]
		copied := PictureCopy{Data: c.CopyData, SHA256: c.CopySHA256}
		due := p.OriginalUntil != nil && !p.OriginalUntil.After(now) && p.CheckedAt != nil && c.State == PictureChecked && c.OriginalSHA256 == p.SHA256 && copied.fits()
		if p.OriginalDeletedAt != nil || !due {
			continue
		}
		var words []PictureWord
		if len(c.Page) > 0 {
			if err := json.Unmarshal(c.Page, &words); err != nil {
				return err
			}
		}
		r := rest(c.PictureCheck, words, c.Hidden)
		p.OriginalDeletedAt, p.URL, p.Title, p.Role = &now, r.RecordedURL, r.Title, r.Role
		c.URL, c.Title, c.Role, c.Hidden = r.URL, r.Title, r.Role, r.Hidden
		c.RealData, c.RealSHA256, c.RealMime, c.Page = nil, "", "", nil
		changed = true
	}
	if !changed {
		return nil
	}
	for table, rows := range map[string]any{findingPicturesArchiveTable: pictures, pictureChecksArchiveTable: checks} {
		raw, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		snapshot.Tables[table] = raw
	}
	return nil
}

// restorePictureChecksTx runs after the pictures are back. A check whose copy does
// not fit its hash comes back as not checked.
func restorePictureChecksTx(tx *sql.Tx, snapshot *TaskArchiveSnapshot) error {
	raw := snapshot.Tables[pictureChecksArchiveTable]
	if rawRowCount(raw) > 0 {
		var rows []archivedPictureCheck
		if err := json.Unmarshal(raw, &rows); err != nil {
			return err
		}
		for _, r := range rows {
			copied, real := PictureCopy{Data: r.CopyData, SHA256: r.CopySHA256}, PictureCopy{Data: r.RealData, SHA256: r.RealSHA256}
			if !copied.fits() {
				if r.State == PictureChecked {
					r.State = PictureOpen
				}
				r.CopyData, r.CopySHA256, r.CopyMime, r.CopyWidth, r.CopyHeight = nil, "", "", 0, 0
				r.Hidden, r.Unsure = nil, nil
			}
			if !real.fits() {
				r.RealData, r.RealSHA256, r.RealMime = nil, "", ""
			}
			edits, err := json.Marshal(append([]PictureEdit{}, r.Edits...))
			if err != nil {
				return err
			}
			var page any
			if len(r.Page) > 0 && string(r.Page) != "null" {
				page = string(r.Page)
			}
			res, err := tx.Exec(`INSERT INTO xfinit_finding_picture_checks(picture_id,version,state,edits,url,title,role,updated_by,updated_by_id,updated_at,original_sha256,copy_sha256,copy_mime,copy_width,copy_height,copy_data,real_sha256,real_mime,real_data,page,hidden,hidden_gap_known)
SELECT p.id,$2,$3,$4::jsonb,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20::jsonb,$21::text[],$23 FROM xfinit_finding_pictures p WHERE p.id=$1 AND p.task_id=$22`,
				r.PictureID, r.Version, r.State, string(edits), r.URL, r.Title, r.Role, r.UpdatedBy, r.UpdatedByID, r.UpdatedAt, r.OriginalSHA256, r.CopySHA256, r.CopyMime, r.CopyWidth, r.CopyHeight,
				bytesOrNull(r.CopyData), r.RealSHA256, r.RealMime, bytesOrNull(r.RealData), page, r.Hidden, snapshot.TaskID, r.Unsure)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 0 {
				return fmt.Errorf("the check of picture %d has no picture in the archive", r.PictureID)
			}
		}
	}
	if _, err := tx.Exec(`UPDATE xfinit_finding_pictures p SET checked_at=NULL,original_until=NULL WHERE p.task_id=$1 AND p.checked_at IS NOT NULL
AND NOT EXISTS(SELECT 1 FROM xfinit_finding_picture_checks c WHERE c.picture_id=p.id AND c.state='checked')`, snapshot.TaskID); err != nil {
		return err
	}
	// The texts are back already, the steps perhaps shortened to the limits.
	var findings []byte
	if err := tx.QueryRow(`SELECT COALESCE(jsonb_agg(DISTINCT finding_id),'[]') FROM xfinit_finding_pictures WHERE task_id=$1 AND finding_id IS NOT NULL AND original_deleted_at IS NOT NULL`, snapshot.TaskID).Scan(&findings); err != nil {
		return err
	}
	var ids []int64
	if err := json.Unmarshal(findings, &ids); err != nil {
		return err
	}
	for _, id := range ids {
		if err := pruneHiddenTx(context.Background(), tx, id); err != nil {
			return err
		}
	}
	return nil
}
