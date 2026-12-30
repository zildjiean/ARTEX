package evidence

import (
	"bytes"
	"context"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// noisyPicture has another value in every pixel, so a trace of a hidden part can
// be found again.
func noisyPicture(t *testing.T, w, h int, seed uint32) ([]byte, *image.RGBA) {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := range img.Pix {
		seed = seed*1664525 + 1013904223
		img.Pix[i] = byte(seed >> 24)
		if i%4 == 3 {
			img.Pix[i] = 255
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes(), img
}

func decode(t *testing.T, data []byte) image.Image {
	t.Helper()
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func isBlack(c color.Color, tolerance uint32) bool {
	r, g, b, _ := c.RGBA()
	return r>>8 <= tolerance && g>>8 <= tolerance && b>>8 <= tolerance
}

// Two originals that differ only under the boxes give the same copy, byte for
// byte: nothing of the hidden part can be in it.
func TestCopyHasNothingOfTheHiddenPart(t *testing.T) {
	edits := []db.PictureEdit{{Kind: db.EditHide, X: 21, Y: 13, W: 90, H: 31}, {Kind: db.EditFrame, X: 10, Y: 5, W: 150, H: 60}, {Kind: db.EditArrow, X: 180, Y: 90, W: -60, H: -40}}
	hidden := image.Rect(21, 13, 111, 44)
	for name, size := range map[string][2]int{"png": {200, 100}, "jpeg": {700, 500}} { // the noise of the second is above 300 KB
		t.Run(name, func(t *testing.T) {
			_, one := noisyPicture(t, size[0], size[1], 1)
			_, two := noisyPicture(t, size[0], size[1], 1)
			for y := hidden.Min.Y; y < hidden.Max.Y; y++ {
				for x := hidden.Min.X; x < hidden.Max.X; x++ {
					two.SetRGBA(x, y, color.RGBA{R: 250, G: byte(x), B: byte(y), A: 255})
				}
			}
			a, err := renderPicture(one, edits, true)
			if err != nil {
				t.Fatal(err)
			}
			b, err := renderPicture(two, edits, true)
			if err != nil {
				t.Fatal(err)
			}
			if a.Mime != "image/"+name {
				t.Fatal(a.Mime)
			}
			if !bytes.Equal(a.Data, b.Data) {
				t.Fatal("the copy depends on what is under the box")
			}
			real, err := renderPicture(one, edits, false)
			if err != nil || bytes.Equal(real.Data, a.Data) {
				t.Fatal("the picture with real values has the boxes too", err)
			}
			img := decode(t, a.Data)
			if img.Bounds().Dx() != size[0] || img.Bounds().Dy() != size[1] {
				t.Fatal(img.Bounds())
			}
			// A JPEG mixes the pixels of one 16x16 block, so at the edge of the box the
			// picture around it can shine in. Blocks that are inside as a whole are black.
			for y := 16; y < 32; y++ {
				for x := 32; x < 96; x++ {
					if !isBlack(img.At(x, y), 12) {
						t.Fatalf("pixel %d,%d under the box is %v", x, y, img.At(x, y))
					}
				}
			}
			if name == "png" {
				for y := hidden.Min.Y; y < hidden.Max.Y; y++ {
					for x := hidden.Min.X; x < hidden.Max.X; x++ {
						if !isBlack(img.At(x, y), 0) {
							t.Fatalf("pixel %d,%d under the box is %v", x, y, img.At(x, y))
						}
					}
				}
				if img.At(20, 13) != one.At(20, 13) || img.At(12, 7) == one.At(12, 7) {
					t.Fatal("the box is wider than drawn, or the frame is missing")
				}
			}
		})
	}
}

func pngChunk(kind, body string) []byte {
	var b bytes.Buffer
	n := uint32(len(body))
	b.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
	b.WriteString(kind + body)
	c := crc32.ChecksumIEEE([]byte(kind + body))
	b.Write([]byte{byte(c >> 24), byte(c >> 16), byte(c >> 8), byte(c)})
	return b.Bytes()
}

func TestCopyHasNoMetadata(t *testing.T) {
	data, _ := noisyPicture(t, 40, 40, 3)
	const secret = "tester-a@example.com"
	// After the header chunk: 8 bytes of signature and 25 of IHDR.
	data = append(append(append([]byte{}, data[:33]...), append(pngChunk("tEXt", "Comment\x00"+secret), pngChunk("eXIf", secret)...)...), data[33:]...)
	data = append(data, secret...)
	img := decode(t, data)
	c, err := renderPicture(img, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(c.Data, []byte(secret)) {
		t.Fatal("data of the old file is in the copy")
	}
	for rest := c.Data[8:]; len(rest) > 0; {
		n := int(rest[0])<<24 | int(rest[1])<<16 | int(rest[2])<<8 | int(rest[3])
		if kind := string(rest[4:8]); kind != "IHDR" && kind != "IDAT" && kind != "IEND" {
			t.Fatalf("chunk %s in the copy", kind)
		}
		rest = rest[n+12:]
	}
}

func reviewFixture(t *testing.T) (*Store, int64) {
	t.Helper()
	s, in, _ := evidenceFixture(t)
	f, err := s.Record(t.Context(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, f.FindingID
}

var (
	reviewerA = db.PictureReviewer{ID: 1, Name: "operator-a"}
	reviewerB = db.PictureReviewer{ID: 2, Name: "operator-b"}
)

func TestReviewStates(t *testing.T) {
	s, finding := reviewFixture(t)
	ctx := t.Context()
	data, _ := noisyPicture(t, 200, 100, 9)
	words := []db.PictureWord{{Text: "tester-a@example.com", X: 20, Y: 10, W: 100, H: 20, Group: 1}}
	p, err := s.SavePictureWithPage(ctx, db.FindingPicture{FindingID: &finding, Source: db.PictureByServer, URL: "https://shop.example.com/?token=abc"}, data, words)
	if err != nil {
		t.Fatal(err)
	}
	get := func() (*db.FindingPicture, *db.PictureCheck) {
		t.Helper()
		p, err := s.DB.GetFindingPicture(ctx, finding, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		c, _, err := s.DB.GetPictureCheck(ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		return p, c
	}
	review := func(by db.PictureReviewer, version int64, state string, edits ...db.PictureEdit) error {
		return s.ReviewPicture(ctx, finding, p.ID, by, db.PictureReview{Version: version, State: state, Edits: edits, URL: "https://shop.example.com/", Title: "Order"})
	}
	reports := func(real bool) []db.ReportPicture {
		t.Helper()
		out, err := s.DB.ReportPictures(ctx, finding, real)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	hide := db.PictureEdit{Kind: db.EditHide, X: 20, Y: 10, W: 100, H: 20}
	if len(reports(false)) != 0 || len(reports(true)) != 0 {
		t.Fatal("an unchecked picture is in a report")
	}
	if err := review(db.PictureReviewer{Name: "nobody"}, 0, db.PictureChecked, hide); err == nil {
		t.Fatal("checked without a signed-in person")
	}
	if err := review(reviewerA, 0, "checked "); err == nil {
		t.Fatal("unknown state")
	}
	for _, bad := range []db.PictureEdit{{Kind: "blur", W: 5, H: 5}, {Kind: db.EditHide, X: 190, W: 20, H: 5}, {Kind: db.EditHide, X: 1, Y: 1}, {Kind: db.EditArrow, X: 5, Y: 5, W: -6, H: 1}, {Kind: db.EditHide, X: 1 << 62, W: 1 << 62, H: 5}} {
		if err := review(reviewerA, 0, db.PictureChecked, bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if err := review(reviewerA, 0, db.PictureChecked, hide); err != nil {
		t.Fatal(err)
	}
	pic, c := get()
	if c.State != db.PictureChecked || c.UpdatedBy != "operator-a" || c.OriginalSHA256 != pic.SHA256 || c.CopySHA256 == "" || c.CopySHA256 == pic.SHA256 || pic.CheckedAt == nil || pic.OriginalUntil == nil {
		t.Fatalf("%+v %+v", pic, c)
	}
	if days := pic.OriginalUntil.Sub(*pic.CheckedAt).Hours() / 24; days < 89.9 || days > 90.1 {
		t.Fatal(days)
	}
	masked, real := reports(false), reports(true)
	if len(masked) != 1 || len(real) != 1 || masked[0].Real || !real[0].Real || !isBlack(decode(t, masked[0].Data).At(50, 20), 0) || isBlack(decode(t, real[0].Data).At(50, 20), 0) {
		t.Fatalf("the rule for reports: %d %d", len(masked), len(real))
	}
	if masked[0].URL != "https://shop.example.com/" || real[0].URL != "https://shop.example.com/?token=abc" || masked[0].OriginalSHA256 != pic.SHA256 || masked[0].Marks != 1 {
		t.Fatalf("%+v", masked[0].URL)
	}

	// The second person has the old version and learns who was first.
	err = review(reviewerB, 0, db.PictureOpen)
	var conflict *db.PictureConflictError
	if !errors.As(err, &conflict) || conflict.Current.UpdatedBy != "operator-a" || conflict.Current.Version != c.Version {
		t.Fatalf("no conflict: %v", err)
	}
	if _, after := get(); after.State != db.PictureChecked || after.Version != c.Version || len(after.Edits) != 1 {
		t.Fatalf("a refused save changed something: %+v", after)
	}

	// Another box makes it unchecked and takes the copies away.
	if err := review(reviewerB, c.Version, db.PictureOpen, hide, db.PictureEdit{Kind: db.EditHide, X: 1, Y: 1, W: 5, H: 5}); err != nil {
		t.Fatal(err)
	}
	pic, c = get()
	if c.State != db.PictureOpen || c.CopySHA256 != "" || pic.CheckedAt != nil || pic.OriginalUntil != nil || len(reports(true)) != 0 {
		t.Fatalf("%+v %+v", pic, c)
	}
	if _, err := s.DB.GetPictureCopy(ctx, finding, p.ID); !errors.Is(err, db.ErrPictureNotFound) {
		t.Fatal(err)
	}
	if err := review(reviewerB, c.Version, db.PictureUnusable); err != nil {
		t.Fatal(err)
	}
	if pic, c = get(); c.State != db.PictureUnusable || pic.CheckedAt != nil || len(reports(false)) != 0 {
		t.Fatalf("%+v", c)
	}

	// A file that changed on the disk is not what was checked.
	if err := review(reviewerA, c.Version, db.PictureChecked, hide); err != nil {
		t.Fatal(err)
	}
	other, _ := noisyPicture(t, 200, 100, 10)
	if err := os.WriteFile(filepath.Join(s.Dir, "pictures", pic.SHA256+".png"), other, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenPicture(pic); !errors.Is(err, db.ErrPictureChanged) {
		t.Fatal(err)
	}
	if err := s.ReopenChangedPicture(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if pic, c = get(); c.State != db.PictureOpen || pic.CheckedAt != nil || len(reports(false)) != 0 {
		t.Fatalf("%+v", c)
	}
	if err := review(reviewerA, c.Version, db.PictureChecked, hide); !errors.Is(err, db.ErrPictureChanged) {
		t.Fatal(err)
	}
	// The table itself refuses a checked picture without a person and a copy.
	if _, err := s.DB.Exec(`UPDATE xfinit_finding_picture_checks SET state='checked' WHERE picture_id=$1`, p.ID); err == nil {
		t.Fatal("the table took a checked picture without a copy")
	}
}

func TestOriginalsGoAfterTheirTime(t *testing.T) {
	s, finding := reviewFixture(t)
	ctx := t.Context()
	hide := db.PictureEdit{Kind: db.EditHide, X: 2, Y: 2, W: 20, H: 10}
	add := func(seed uint32, state string) int64 {
		t.Helper()
		data, _ := noisyPicture(t, 60, 40, seed)
		p, err := s.SavePictureWithPage(ctx, db.FindingPicture{FindingID: &finding, Source: db.PictureByServer}, data, []db.PictureWord{{Text: "hidden", X: 2, Y: 2, W: 20, H: 10}})
		if err != nil {
			t.Fatal(err)
		}
		if state != "" {
			if err := s.ReviewPicture(ctx, finding, p.ID, reviewerA, db.PictureReview{State: state, Edits: []db.PictureEdit{hide}}); err != nil {
				t.Fatal(err)
			}
		}
		return p.ID
	}
	checked, stopped, damaged, open, unusable := add(1, db.PictureChecked), add(2, db.PictureChecked), add(3, db.PictureChecked), add(4, ""), add(5, db.PictureUnusable)
	type result struct {
		gone, file bool
	}
	look := func(id int64) result {
		t.Helper()
		p, err := s.DB.GetFindingPicture(ctx, finding, id)
		if err != nil {
			t.Fatal(err)
		}
		_, err = os.Stat(filepath.Join(s.Dir, "pictures", p.SHA256+".png"))
		return result{p.OriginalDeletedAt != nil, err == nil}
	}
	day := 24 * time.Hour
	if err := s.Collect(ctx, time.Now().Add(89*day)); err != nil {
		t.Fatal(err)
	}
	if got := look(checked); got.gone || !got.file {
		t.Fatalf("deleted too early: %+v", got)
	}
	if _, err := s.DB.Exec(`UPDATE xfinit_finding_picture_checks SET copy_data='\x00' WHERE picture_id=$1`, damaged); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(91 * day)

	// Stopped before anything is written: the row and the file are both there.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Collect(cancelled, later); err == nil {
		t.Fatal("a stopped clean-up reports nothing")
	}
	if got := look(stopped); got.gone || !got.file {
		t.Fatalf("%+v", got)
	}
	// Stopped between the row and the file.
	if file, err := s.expireOriginal(ctx, stopped, later); err != nil || file == "" {
		t.Fatal(file, err)
	}
	if got := look(stopped); !got.gone || !got.file {
		t.Fatalf("%+v", got)
	}
	// The next run, as after a restart, finishes both.
	restarted := &Store{Dir: s.Dir, DB: s.DB}
	if err := restarted.Collect(ctx, later); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		id   int64
		want result
	}{"checked": {checked, result{true, false}}, "stopped": {stopped, result{true, false}}, "damaged copy": {damaged, result{false, true}}, "not checked": {open, result{false, true}}, "not usable": {unusable, result{false, true}}} {
		if got := look(tc.id); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", name, got, tc.want)
		}
	}
	// What showed the hidden values went too; the copy and the hash stay.
	var realGone, pageGone bool
	if err := s.DB.QueryRow(`SELECT real_data IS NULL,page IS NULL FROM xfinit_finding_picture_checks WHERE picture_id=$1`, checked).Scan(&realGone, &pageGone); err != nil || !realGone || !pageGone {
		t.Fatal(realGone, pageGone, err)
	}
	list, err := s.DB.ReportPictures(ctx, finding, true)
	if err != nil || len(list) != 2 || list[0].Real || !isBlack(decode(t, list[0].Data).At(10, 6), 0) {
		t.Fatalf("a report with real values must show the copy now: %d %v", len(list), err)
	}
	// Without the original a person can only say whether the copy may be used.
	c, _, err := s.DB.GetPictureCheck(ctx, checked)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReviewPicture(ctx, finding, checked, reviewerB, db.PictureReview{Version: c.Version, State: db.PictureOpen}); !errors.Is(err, db.ErrPictureOriginalGone) {
		t.Fatal(err)
	}
	for i, state := range []string{db.PictureUnusable, db.PictureChecked} {
		if err := s.ReviewPicture(ctx, finding, checked, reviewerB, db.PictureReview{Version: c.Version + int64(i), State: state, Edits: c.Edits}); err != nil {
			t.Fatal(state, err)
		}
		if list, err := s.DB.ReportPictures(ctx, finding, false); err != nil || len(list) != 1+i {
			t.Fatal(state, len(list), err)
		}
	}
}

// Two pictures with the same bytes share a file: it stays until both are due.
func TestSharedOriginalStays(t *testing.T) {
	s, finding := reviewFixture(t)
	data, _ := noisyPicture(t, 60, 40, 1)
	var ids []int64
	for range 2 {
		p, err := s.SavePicture(t.Context(), db.FindingPicture{FindingID: &finding, Source: db.PictureByOperator}, data)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, p.ID)
	}
	if err := s.ReviewPicture(t.Context(), finding, ids[0], reviewerA, db.PictureReview{State: db.PictureChecked}); err != nil {
		t.Fatal(err)
	}
	if err := s.Collect(t.Context(), time.Now().Add(100*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	p, err := s.DB.GetFindingPicture(t.Context(), finding, ids[1])
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.OpenPicture(p)
	if err != nil {
		t.Fatal("the other picture lost its file", err)
	}
	f.Close()
}

// A file that says it is huge, or breaks off, is refused before it is unpacked.
func TestHostilePictures(t *testing.T) {
	good, _ := noisyPicture(t, 60, 40, 1)
	huge := append([]byte{}, good...)
	copy(huge[16:24], []byte{0, 1, 0x38, 0x80, 0, 1, 0x38, 0x80}) // 80000 x 80000
	sum := crc32.ChecksumIEEE(huge[12:29])
	copy(huge[29:33], []byte{byte(sum >> 24), byte(sum >> 16), byte(sum >> 8), byte(sum)})
	var jpg bytes.Buffer
	if err := jpeg.Encode(&jpg, decode(t, good), nil); err != nil {
		t.Fatal(err)
	}
	s, finding := reviewFixture(t)
	for name, data := range map[string][]byte{"huge": huge, "half a png": good[:len(good)/2], "half a jpeg": jpg.Bytes()[:jpg.Len()/2], "too many scans": scanJPEG(64, 48, maxPictureScans+1)} {
		if _, err := CleanUpload(t.Context(), data); err == nil {
			t.Errorf("%s: taken as an upload", name)
		}
		// The same file as an original, as if a browser had made it.
		p, err := s.SavePicture(t.Context(), db.FindingPicture{FindingID: &finding, Source: db.PictureByServer}, data)
		if err != nil {
			t.Fatal(name, err)
		}
		if err := s.ReviewPicture(t.Context(), finding, p.ID, reviewerA, db.PictureReview{State: db.PictureChecked}); err == nil || strings.Contains(err.Error(), "copies") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(pictureWork) > 0 {
		t.Fatal("a refused picture still holds the place of the next one")
	}
}

func TestReviewNeedsDiskSpace(t *testing.T) {
	s, finding := reviewFixture(t)
	data, _ := noisyPicture(t, 60, 40, 1)
	p, err := s.SavePicture(t.Context(), db.FindingPicture{FindingID: &finding, Source: db.PictureByServer}, data)
	if err != nil {
		t.Fatal(err)
	}
	old := freeBytes
	t.Cleanup(func() { freeBytes = old })
	freeBytes = func(string) (uint64, error) { return 1 << 30, nil }
	if err := s.ReviewPicture(t.Context(), finding, p.ID, reviewerA, db.PictureReview{State: db.PictureChecked}); !errors.Is(err, ErrDiskLow) {
		t.Fatal(err)
	}
}

// What the boxes hide is kept for the texts of a masked report; after the original
// only as long as it stands in a text of the finding, such as a step.
func TestHiddenWordsForAMaskedReport(t *testing.T) {
	s, finding := reviewFixture(t)
	ctx := t.Context()
	hide := []db.PictureEdit{{Kind: db.EditHide, X: 0, Y: 0, W: 60, H: 30}}
	data, _ := noisyPicture(t, 60, 40, 21)
	p, err := s.SavePictureWithPage(ctx, db.FindingPicture{FindingID: &finding, Source: db.PictureByServer}, data, []db.PictureWord{
		{Text: "Jane", X: 2, Y: 2, W: 10, H: 8, Group: 1}, {Text: "Sample", Space: true, X: 14, Y: 2, W: 16, H: 8, Group: 1},
		{Text: "Rotterdam", X: 2, Y: 15, W: 20, H: 8, Group: 2}, {Text: "Order", X: 2, Y: 31, W: 20, H: 8, Group: 3}})
	if err != nil {
		t.Fatal(err)
	}
	data, _ = noisyPicture(t, 60, 40, 22)
	byHand, err := s.SavePicture(ctx, db.FindingPicture{FindingID: &finding, Source: db.PictureByOperator}, data)
	if err != nil {
		t.Fatal(err)
	}
	version := int64(0)
	steps := func(texts ...string) {
		t.Helper()
		var list []db.FindingStep
		for _, text := range texts {
			list = append(list, db.FindingStep{Action: "Open it", URL: text})
		}
		if err := s.DB.SaveOperatorFindingSteps(ctx, finding, version, list); err != nil {
			t.Fatal(err)
		}
		version++
	}
	check := func(when, want string) {
		t.Helper()
		var got string
		if err := s.DB.QueryRow(`SELECT COALESCE(hidden::text,'unknown') FROM xfinit_report_pictures_masked WHERE id=$1`, p.ID).Scan(&got); err != nil || got != want {
			t.Errorf("%s: got %s, want %s: %v", when, got, want, err)
		}
		if err := s.DB.QueryRow(`SELECT COALESCE(hidden::text,'unknown') FROM xfinit_report_pictures_masked WHERE id=$1`, byHand.ID).Scan(&got); err != nil || got != "unknown" {
			t.Errorf("%s: the picture by hand has %s: %v", when, got, err)
		}
	}
	for _, id := range []int64{p.ID, byHand.ID} {
		if err := s.ReviewPicture(ctx, finding, id, reviewerA, db.PictureReview{State: db.PictureChecked, Edits: hide}); err != nil {
			t.Fatal(err)
		}
	}
	const all = `{"Jane Sample",Rotterdam,Sample,Jane}`
	check("checked", all)
	steps("https://shop.example.com/u/jane%20sample", "https://shop.example.com/u/2")
	check("steps while the original is there", all)

	// Put back to not checked, the words go; the next check brings them again.
	for i, tc := range []struct {
		state string
		known bool
	}{{db.PictureOpen, false}, {db.PictureChecked, true}} {
		if err := s.ReviewPicture(ctx, finding, p.ID, reviewerA, db.PictureReview{Version: int64(i + 1), State: tc.state, Edits: hide}); err != nil {
			t.Fatal(err)
		}
		var known bool
		if err := s.DB.QueryRow(`SELECT hidden IS NOT NULL FROM xfinit_finding_picture_checks WHERE picture_id=$1`, p.ID).Scan(&known); err != nil || known != tc.known {
			t.Fatal(tc.state, known, err)
		}
	}
	cleanUp := func(summary string) {
		t.Helper()
		if _, err := s.DB.Exec(`UPDATE findings SET summary=$2 WHERE id=$1`, finding, summary); err != nil {
			t.Fatal(err)
		}
		if err := s.Collect(ctx, time.Now().Add(91*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	cleanUp("The customer lives in Rotterdam.")
	check("original gone", all)
	cleanUp("The customer lives there.")
	check("summary changed", `{"Jane Sample",Sample,Jane}`)
	steps("https://shop.example.com/u/1", "https://shop.example.com/u/2?name=Jane")
	check("step edited", `{Jane}`)
	steps("https://shop.example.com/u/1")
	check("step deleted", `{}`)
	steps("https://shop.example.com/u/Jane")
	check("word written again", `{}`)
}

// The report portal cuts a tall page around the frame, so the numbers in the views
// must fit both images.
func TestFramesFitBothReportPictures(t *testing.T) {
	s, finding := reviewFixture(t)
	ctx := t.Context()
	var page bytes.Buffer
	if err := png.Encode(&page, image.NewGray(image.Rect(0, 0, 200, 900))); err != nil {
		t.Fatal(err)
	}
	p, err := s.SavePicture(ctx, db.FindingPicture{FindingID: &finding, Source: db.PictureByOperator}, page.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	frame := db.PictureEdit{Kind: db.EditFrame, X: 20, Y: 700, W: 100, H: 60}
	hide := db.PictureEdit{Kind: db.EditHide, X: 10, Y: 10, W: 50, H: 20}
	for i, tc := range []struct {
		edits []db.PictureEdit
		want  string
	}{
		{[]db.PictureEdit{hide}, `[]`},
		{nil, `[]`},
		{[]db.PictureEdit{hide, frame}, `[{"h": 60, "w": 100, "x": 20, "y": 700, "kind": "frame"}]`},
	} {
		if err := s.ReviewPicture(ctx, finding, p.ID, reviewerA, db.PictureReview{Version: int64(i), State: db.PictureChecked, Edits: tc.edits}); err != nil {
			t.Fatal(err)
		}
		for _, view := range []string{"xfinit_report_pictures_masked", "xfinit_report_pictures_real"} {
			var got string
			if err := s.DB.QueryRow(`SELECT frames::text FROM `+view+` WHERE id=$1`, p.ID).Scan(&got); err != nil || got != tc.want {
				t.Errorf("%s: got %s, want %s: %v", view, got, tc.want, err)
			}
		}
	}
	for _, real := range []bool{false, true} {
		list, err := s.DB.ReportPictures(ctx, finding, real)
		if err != nil || len(list) != 1 || list[0].Real != real {
			t.Fatal(len(list), err)
		}
		img := decode(t, list[0].Data)
		if img.Bounds().Dx() != 200 || img.Bounds().Dy() != 900 {
			t.Fatal(real, img.Bounds())
		}
		for _, at := range []image.Point{{X: frame.X + 1, Y: frame.Y + 1}, {X: frame.X + frame.W - 2, Y: frame.Y + frame.H - 2}} {
			if r, g, b, _ := img.At(at.X, at.Y).RGBA(); r>>8 < 180 || g>>8 > 90 || b>>8 > 90 {
				t.Errorf("real %v: no frame at %v but %d %d %d", real, at, r>>8, g>>8, b>>8)
			}
		}
	}
}
