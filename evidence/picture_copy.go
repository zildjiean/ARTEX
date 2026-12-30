package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The copy of a picture for reports, and the end of its original
// (docs/FINDING-PICTURES.md).

// maxCopyBytes is the size a copy should have; above it the copy becomes a JPEG.
const maxCopyBytes = 300 << 10

// pictureWork lets one picture at a time be unpacked: one of 25 million pixels
// needs up to 300 MB.
var pictureWork = make(chan struct{}, 1)

// renderPicture draws the edits on a new picture. With hide false the hide boxes
// are left out. Nothing of the old file but its pixels gets into the new one, and
// no pixel under a hide box.
func renderPicture(img image.Image, edits []db.PictureEdit, hide bool) (*db.PictureCopy, error) {
	b := img.Bounds()
	out := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(out, out.Bounds(), image.White, image.Point{}, draw.Src)
	draw.Draw(out, out.Bounds(), img, b.Min, draw.Over)
	if hide {
		for _, e := range edits {
			if e.Kind == db.EditHide {
				draw.Draw(out, image.Rect(e.X, e.Y, e.X+e.W, e.Y+e.H), image.Black, image.Point{}, draw.Src)
			}
		}
	}
	thick := max(3, float64(out.Rect.Dx())/400)
	for _, e := range edits {
		switch e.Kind {
		case db.EditFrame:
			drawFrame(out, e, int(math.Round(thick)))
		case db.EditArrow:
			drawArrow(out, e, thick)
		}
	}
	data, mime, err := encodeCopy(out)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	return &db.PictureCopy{Data: data, SHA256: hex.EncodeToString(sum[:]), Mime: mime, Width: b.Dx(), Height: b.Dy()}, nil
}

func encodeCopy(img image.Image) ([]byte, string, error) {
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, "", err
	}
	mime := "image/png"
	for _, quality := range []int{88, 75, 60, 40} {
		if out.Len() <= maxCopyBytes {
			break
		}
		var smaller bytes.Buffer
		if err := jpeg.Encode(&smaller, img, &jpeg.Options{Quality: quality}); err != nil {
			return nil, "", err
		}
		if smaller.Len() < out.Len() {
			out, mime = smaller, "image/jpeg"
		}
	}
	if out.Len() > db.MaxPictureBytes {
		return nil, "", fmt.Errorf("%w: the copy is larger than %d MB", db.ErrPictureLimit, db.MaxPictureBytes>>20)
	}
	return out.Bytes(), mime, nil
}

var markColor = color.RGBA{R: 0xe0, G: 0x24, B: 0x24, A: 0xff}

func drawFrame(img *image.RGBA, e db.PictureEdit, thick int) {
	r := image.Rect(e.X, e.Y, e.X+e.W, e.Y+e.H)
	c := image.NewUniform(markColor)
	for _, side := range []image.Rectangle{
		image.Rect(r.Min.X, r.Min.Y, r.Max.X, r.Min.Y+thick), image.Rect(r.Min.X, r.Max.Y-thick, r.Max.X, r.Max.Y),
		image.Rect(r.Min.X, r.Min.Y, r.Min.X+thick, r.Max.Y), image.Rect(r.Max.X-thick, r.Min.Y, r.Max.X, r.Max.Y),
	} {
		draw.Draw(img, side.Intersect(r), c, image.Point{}, draw.Src)
	}
}

// drawArrow fills every pixel of the shaft and of the triangle at its end.
func drawArrow(img *image.RGBA, e db.PictureEdit, thick float64) {
	x1, y1, x2, y2 := float64(e.X), float64(e.Y), float64(e.X+e.W), float64(e.Y+e.H)
	length := math.Hypot(x2-x1, y2-y1)
	ux, uy := (x2-x1)/length, (y2-y1)/length
	head := min(thick*5, length)
	pad := int(math.Ceil(thick * 3))
	area := image.Rect(int(min(x1, x2))-pad, int(min(y1, y2))-pad, int(max(x1, x2))+pad+1, int(max(y1, y2))+pad+1).Intersect(img.Rect)
	for y := area.Min.Y; y < area.Max.Y; y++ {
		for x := area.Min.X; x < area.Max.X; x++ {
			px, py := float64(x)+.5-x1, float64(y)+.5-y1
			along, across := px*ux+py*uy, math.Abs(px*uy-py*ux)
			shaft := along >= 0 && along <= length-head && across <= thick/2
			tip := along > length-head && along <= length && across <= (length-along)/2
			if shaft || tip {
				img.SetRGBA(x, y, markColor)
			}
		}
	}
}

// ReviewPicture saves what a signed-in person decided. For a checked picture it
// makes the copies from the original first. What is hidden in the picture is hidden in
// its texts too, also when the person left it there.
func (s *Store) ReviewPicture(ctx context.Context, findingID, id int64, by db.PictureReviewer, in db.PictureReview) error {
	in.Copy, in.Real, in.OriginalSHA256, in.Hidden = nil, nil, "", nil
	p, err := s.DB.GetFindingPicture(ctx, findingID, id)
	if err != nil {
		return err
	}
	var hidden *HiddenValues
	if p.OriginalDeletedAt == nil {
		_, words, err := s.DB.GetPictureCheck(ctx, id)
		if err != nil {
			return err
		}
		v := ValuesUnder(words, in.Edits)
		if in.URL, in.Title, in.Role = v.Hide(in.URL), v.Hide(in.Title), v.Hide(in.Role); words != nil {
			hidden = &v
		}
	}
	if in.State == db.PictureChecked && p.OriginalDeletedAt == nil {
		if err := db.CheckPictureEdits(in.Edits, p.Width, p.Height); err != nil {
			return err
		}
		if free, err := freeBytes(s.Dir); err == nil && free < minPictureFree {
			return ErrDiskLow
		}
		if in.Copy, in.Real, err = s.makeCopies(ctx, p, in.Edits); err != nil {
			return err
		}
		in.OriginalSHA256 = p.SHA256
		if hidden != nil {
			in.Hidden = hidden.List()
		}
	}
	return s.DB.SavePictureCheck(ctx, findingID, id, by, in)
}

func (s *Store) makeCopies(ctx context.Context, p *db.FindingPicture, edits []db.PictureEdit) (copied, real *db.PictureCopy, err error) {
	select {
	case pictureWork <- struct{}{}:
		defer func() { <-pictureWork }()
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	f, err := s.OpenPicture(p)
	if err != nil {
		return nil, nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, db.MaxPictureBytes+1))
	f.Close()
	if err != nil {
		return nil, nil, err
	}
	// The bytes that are drawn on are the bytes that were hashed.
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != p.SHA256 {
		return nil, nil, db.ErrPictureChanged
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width != p.Width || cfg.Height != p.Height || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > 20000 || cfg.Height > 20000 || cfg.Width*cfg.Height > maxPicturePixels {
		return nil, nil, errors.New("the picture is damaged or has too many pixels")
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, nil, errors.New("the picture is damaged")
	}
	if copied, err = renderPicture(img, edits, true); err != nil {
		return nil, nil, err
	}
	real, err = renderPicture(img, edits, false)
	return copied, real, err
}

// ReopenChangedPicture puts a picture back to not checked after OpenPicture found
// another file than the one that was taken.
func (s *Store) ReopenChangedPicture(ctx context.Context, id int64) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error { return db.ReopenPictureTx(ctx, tx, id) })
}

// expireOriginals deletes the originals whose time is over. Each picture is one
// step of its own, so stopping halfway leaves every picture whole. One that fails
// keeps its original and does not stop the others.
func (s *Store) expireOriginals(ctx context.Context, now time.Time) error {
	ids, err := s.DB.DuePictureOriginals(ctx, now)
	if err != nil {
		return err
	}
	for _, id := range ids {
		file, err := s.expireOriginal(ctx, id, now)
		if err == nil && file != "" {
			// Stopped before this, the hourly clean-up of files without a row does it.
			err = s.removePictureFile(ctx, file)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			slog.Error("[pictures] the original was kept", "picture", id, "err", err)
		}
	}
	return nil
}

func (s *Store) expireOriginal(ctx context.Context, id int64, now time.Time) (file string, err error) {
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		p, c, err := db.DuePictureTx(ctx, tx, id, now)
		if err != nil || p == nil {
			return err
		}
		if _, _, err := image.DecodeConfig(bytes.NewReader(c.Data)); err != nil {
			return errors.New("the copy cannot be read")
		}
		if f, err := s.OpenPicture(p); err == nil {
			f.Close()
		} else if errors.Is(err, db.ErrPictureChanged) {
			return db.ReopenPictureTx(ctx, tx, id)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if file, err = pictureName(p); err != nil {
			return err
		}
		return db.OriginalDeletedTx(ctx, tx, p, now, withoutOriginal)
	})
	if err != nil {
		return "", err
	}
	return file, nil
}

// withoutOriginal gives the texts that stay when an original goes. What the browser
// and the agent recorded goes with it: the picture gets the texts of its copy, which a
// person checked, and its address loses every value of the query.
func withoutOriginal(c db.PictureCheck, words []db.PictureWord, hidden []string) db.PictureRest {
	v := HiddenValues{Phrases: hidden}
	if words != nil {
		// By the rule of today: the list may be older.
		v = ValuesUnder(words, c.Edits)
		hidden = v.List()
	}
	out := db.PictureRest{URL: v.Hide(c.URL), Title: v.Hide(c.Title), Role: v.Hide(c.Role), Hidden: hidden}
	out.RecordedURL = SafeAddress(out.URL)
	return out
}

// ExpireArchived does to an archive that is restored what the clean-up would have done
// to its pictures meanwhile.
func ExpireArchived(snapshot *db.TaskArchiveSnapshot, now time.Time) error {
	return db.ExpireArchivedPictures(snapshot, now, withoutOriginal)
}
