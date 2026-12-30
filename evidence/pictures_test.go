package evidence

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func testPNG(t *testing.T, w, h int, shade uint8) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, w, h))
	for i := range img.Pix {
		img.Pix[i] = color.Gray{Y: shade}.Y
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestPictureFilesLifecycle(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := t.Context()
	f, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	data := testPNG(t, 40, 30, 7)
	save := func(p db.FindingPicture) *db.FindingPicture {
		t.Helper()
		p.Source = db.PictureByServer
		out, err := s.SavePicture(ctx, p, data)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	first := save(db.FindingPicture{FindingID: &f.FindingID, SHA256: "caller", Size: 1})
	if first.Width != 40 || first.Height != 30 || first.Mime != "image/png" || first.Size != int64(len(data)) {
		t.Fatalf("the values must come from the bytes: %+v", first)
	}
	path := filepath.Join(s.Dir, "pictures", first.SHA256+".png")
	for p, mode := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		if info, err := os.Stat(p); err != nil || info.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", p, info, err)
		}
	}
	// Another row with the same bytes keeps the file.
	second := save(db.FindingPicture{FindingID: &f.FindingID})
	if err := s.DeletePicture(ctx, f.FindingID, first.ID); err != nil {
		t.Fatal(err)
	}
	// The clean-up of traffic bodies must not take pictures.
	if err := s.Collect(ctx, time.Now().Add(72*time.Hour)); err != nil {
		t.Fatal(err)
	}
	file, err := s.OpenPicture(second)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()

	archive := t.TempDir()
	if missing, err := s.CopyPictures([]db.FindingPicture{*second}, archive); err != nil || len(missing) != 0 {
		t.Fatal(err)
	}
	if err := s.DeletePicture(ctx, f.FindingID, second.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the file must go with its last picture", err)
	}
	if err := s.DeletePicture(ctx, f.FindingID, second.ID); !errors.Is(err, db.ErrPictureNotFound) {
		t.Fatal(err)
	}
	if err := s.InstallPictures([]db.FindingPicture{*second}, archive, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archive, "pictures", second.SHA256+".png"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.InstallPictures([]db.FindingPicture{*second}, archive, nil); err == nil {
		t.Fatal("a changed picture was restored from an archive")
	}

	// Without a row the file goes after a day.
	if err := s.Collect(ctx, time.Now().Add(23*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("removed too early", err)
	}
	if err := s.Collect(ctx, time.Now().Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("not collected", err)
	}

	// A picture of a deleted finding goes too; one of the task alone goes with the task.
	gone := save(db.FindingPicture{FindingID: &f.FindingID})
	if _, err := s.DB.DeleteFinding(f.FindingID); err != nil {
		t.Fatal(err)
	}
	if pictures, err := s.DB.ListFindingPictures(ctx, f.FindingID); err != nil || len(pictures) != 0 {
		t.Fatal(pictures, err)
	}
	if err := s.Collect(ctx, time.Now().Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenPicture(gone); err == nil {
		t.Fatal("the file of a deleted finding stayed")
	}
	save(db.FindingPicture{TaskID: &in.TaskID})
	if err := s.DB.DeleteTask(in.TaskID); err != nil {
		t.Fatal(err)
	}
	if err := s.Collect(ctx, time.Now().Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the picture of a deleted task stayed", err)
	}
}

func TestPictureNeedsDiskSpaceAndAPicture(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	if _, err := s.SavePicture(t.Context(), db.FindingPicture{TaskID: &in.TaskID, Source: db.PictureByServer}, []byte("<html>")); err == nil {
		t.Fatal("a page was stored as a picture")
	}
	old := freeBytes
	freeBytes = func(string) (uint64, error) { return 9 << 30, nil }
	t.Cleanup(func() { freeBytes = old })
	if err := s.PictureRoom(t.Context(), &in.TaskID, nil); !errors.Is(err, ErrDiskLow) {
		t.Fatal(err)
	}
	if _, err := s.SavePicture(t.Context(), db.FindingPicture{TaskID: &in.TaskID, Source: db.PictureByServer}, testPNG(t, 2, 2, 1)); !errors.Is(err, ErrDiskLow) {
		t.Fatal(err)
	}
}

func TestCleanUploadDropsEverythingButThePicture(t *testing.T) {
	out, err := CleanUpload(t.Context(), append(testPNG(t, 5, 4, 9), "<script>secret place</script>"...))
	if err != nil || bytes.Contains(out, []byte("secret place")) {
		t.Fatalf("%q %v", out, err)
	}
	if cfg, format, err := image.DecodeConfig(bytes.NewReader(out)); err != nil || format != "png" || cfg.Width != 5 {
		t.Fatal(cfg, format, err)
	}
	for name, bad := range map[string][]byte{"text": []byte("hello"), "empty": nil, "cut": testPNG(t, 50, 50, 3)[:60], "svg": []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`), "too many pixels": testPNG(t, 6000, 5000, 0)} {
		if _, err := CleanUpload(t.Context(), bad); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
