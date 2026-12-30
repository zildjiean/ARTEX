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
	"image/jpeg"
	"image/png"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Pictures of findings. They have a folder of their own: Collect deletes every
// file in blobs that no traffic evidence refers to.

// minPictureFree is the free disk space below which no picture is taken.
const minPictureFree = 10 << 30

// ErrDiskLow is returned when the disk has too little space for pictures.
var ErrDiskLow = errors.New("less than 10 GB are free on the disk, so no picture was saved")

// freeBytes is a variable for the tests.
var freeBytes = diskFree

func pictureName(p *db.FindingPicture) (string, error) {
	if raw, err := hex.DecodeString(p.SHA256); err != nil || len(raw) != sha256.Size || strings.ToLower(p.SHA256) != p.SHA256 {
		return "", errors.New("invalid picture hash")
	}
	switch p.Mime {
	case "image/png":
		return p.SHA256 + ".png", nil
	case "image/jpeg":
		return p.SHA256 + ".jpg", nil
	}
	return "", errors.New("invalid picture type")
}

func (s *Store) pictureDir() string { return filepath.Join(s.Dir, "pictures") }

// PictureRoom reports early, before a picture is taken, that it could not be kept.
func (s *Store) PictureRoom(ctx context.Context, taskID, findingID *int64) error {
	if free, err := freeBytes(s.Dir); err == nil && free < minPictureFree {
		return ErrDiskLow
	}
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	return db.CheckPictureRoomTx(ctx, tx, findingID, taskID, 1)
}

// SavePicture stores the bytes and the row. Size, hash, type and dimensions come
// from the bytes, not from the caller.
func (s *Store) SavePicture(ctx context.Context, p db.FindingPicture, data []byte) (*db.FindingPicture, error) {
	return s.SavePictureWithPage(ctx, p, data, nil)
}

// SavePictureWithPage also keeps the words the page showed, for the picture window.
func (s *Store) SavePictureWithPage(ctx context.Context, p db.FindingPicture, data []byte, words []db.PictureWord) (out *db.FindingPicture, err error) {
	if len(data) > db.MaxPictureBytes {
		return nil, fmt.Errorf("%w: the picture is larger than %d MB", db.ErrPictureLimit, db.MaxPictureBytes>>20)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (format != "png" && format != "jpeg") {
		return nil, errors.New("the file is not a PNG or JPEG picture")
	}
	if free, err := freeBytes(s.Dir); err == nil && free < minPictureFree {
		return nil, ErrDiskLow
	}
	sum := sha256.Sum256(data)
	p.SHA256, p.Mime, p.Size, p.Width, p.Height = hex.EncodeToString(sum[:]), "image/"+format, int64(len(data)), cfg.Width, cfg.Height
	name, err := pictureName(&p)
	if err != nil {
		return nil, err
	}
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if out, err = db.InsertPictureTx(ctx, tx, p); err != nil {
			return err
		}
		if words != nil {
			if err := db.SetPicturePageTx(ctx, tx, out.ID, words); err != nil {
				return err
			}
		}
		return s.writePicture(name, p.SHA256, data)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// writePicture is durable before the row is committed. The folder and the file
// are readable by the user of ARTEX only.
func (s *Store) writePicture(name, hash string, data []byte) error {
	dir := s.pictureDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	target := filepath.Join(dir, name)
	if verifyFile(target, hash, int64(len(data))) == nil {
		return nil
	}
	f, err := os.CreateTemp(dir, ".new-*") // mode 0600
	if err != nil {
		return err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), target); err != nil {
		return err
	}
	return syncDir(dir)
}

// OpenPicture opens the original after its hash was checked.
func (s *Store) OpenPicture(p *db.FindingPicture) (*os.File, error) {
	if p.OriginalDeletedAt != nil {
		return nil, db.ErrPictureNotFound
	}
	name, err := pictureName(p)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(s.pictureDir(), name)
	if err := verifyFile(path, p.SHA256, p.Size); errors.Is(err, errBodyMismatch) {
		return nil, fmt.Errorf("%w (%w)", db.ErrPictureChanged, err)
	} else if err != nil {
		return nil, err
	}
	return os.Open(path)
}

// DeletePicture removes a picture of a finding, and its file at once.
func (s *Store) DeletePicture(ctx context.Context, findingID, id int64) error {
	var file string
	err := s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		p, last, err := db.DeletePictureTx(ctx, tx, findingID, id)
		if err != nil || !last {
			return err
		}
		file, err = pictureName(p)
		return err
	})
	if err != nil || file == "" {
		return err
	}
	return s.removePictureFile(ctx, file)
}

func (s *Store) removePictureFile(ctx context.Context, file string) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		// Someone may have added the same picture between the two steps.
		if refs, err := db.PictureFilesTx(ctx, tx); err != nil || refs[strings.TrimSuffix(file, filepath.Ext(file))] {
			return err
		}
		if err := os.Remove(filepath.Join(s.pictureDir(), file)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
}

// collectPictures removes pictures whose finding and task are gone, and files that
// no row names. A file younger than a day stays, like the bodies of traffic.
func (s *Store) collectPictures(ctx context.Context, tx *sql.Tx, now time.Time) error {
	refs, err := db.PictureFilesTx(ctx, tx)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(s.pictureDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || refs[strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))] || now.Sub(info.ModTime()) < 24*time.Hour {
			continue
		}
		if err := os.Remove(filepath.Join(s.pictureDir(), e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// CopyPictures puts the originals into a task archive (dest/pictures). A file that
// is gone does not stop the archive of the task: missing has the ids of its
// pictures. A file that was changed does.
func (s *Store) CopyPictures(pictures []db.FindingPicture, dest string) (missing []int64, err error) {
	for i := range pictures {
		err := copyPicture(s, &Store{Dir: dest}, &pictures[i])
		if errors.Is(err, fs.ErrNotExist) {
			// Without the folder the whole store is away, not one file of it.
			if _, err := os.Stat(s.pictureDir()); err != nil {
				return nil, err
			}
			missing = append(missing, pictures[i].ID)
			continue
		}
		if err != nil {
			return nil, err
		}
	}
	return missing, nil
}

// InstallPictures puts the originals of a task archive back, but for those it was
// made without. Call it inside WithInstalledSnapshots, so no clean-up runs before
// the rows are there.
func (s *Store) InstallPictures(pictures []db.FindingPicture, source string, missing []int64) error {
	for i := range pictures {
		if slices.Contains(missing, pictures[i].ID) {
			continue
		}
		if err := copyPicture(&Store{Dir: source}, s, &pictures[i]); err != nil {
			return err
		}
	}
	return nil
}

func copyPicture(from, to *Store, p *db.FindingPicture) error {
	if p.OriginalDeletedAt != nil {
		return nil
	}
	if p.Size > db.MaxPictureBytes {
		return fmt.Errorf("picture %d is too large", p.ID)
	}
	f, err := from.OpenPicture(p)
	if err != nil {
		return fmt.Errorf("picture %d: %w", p.ID, err)
	}
	data, err := io.ReadAll(io.LimitReader(f, db.MaxPictureBytes+1))
	f.Close()
	if err != nil {
		return err
	}
	name, err := pictureName(p)
	if err != nil {
		return err
	}
	// Named by its own error: a missing folder of the target is no missing picture.
	if err := to.writePicture(name, p.SHA256, data); err != nil {
		return fmt.Errorf("write picture %d: %v", p.ID, err)
	}
	return nil
}

// CleanUpload reads a picture that a person adds and writes it anew, which drops
// everything that is not picture: place, camera, comments, appended data.
func CleanUpload(ctx context.Context, data []byte) ([]byte, error) {
	// Before the turn, so that a file that is refused holds up nobody.
	_, format, err := checkPicture(data)
	if errors.Is(err, errPictureBroken) {
		return nil, errors.New("only PNG and JPEG pictures can be added")
	}
	if err != nil {
		return nil, err
	}
	done, err := pictureTurn(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	img, err := decodePicture(ctx, data)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if format == "png" {
		err = png.Encode(&out, img)
	} else {
		err = jpeg.Encode(&out, img, &jpeg.Options{Quality: 92})
	}
	return out.Bytes(), err
}
