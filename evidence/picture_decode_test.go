package evidence

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"image"
	"image/jpeg"
	"testing"
	"time"
)

// scanJPEG is a grey progressive JPEG of w x h with the given number of scans of a few
// bytes each: one block of code 0 for the first coefficient, over and over.
func scanJPEG(w, h, scans int) []byte {
	var b bytes.Buffer
	seg := func(marker byte, body ...byte) {
		b.Write([]byte{0xff, marker})
		_ = binary.Write(&b, binary.BigEndian, uint16(len(body)+2))
		b.Write(body)
	}
	b.Write([]byte{0xff, 0xd8})
	quant := make([]byte, 65)
	for i := range quant[1:] {
		quant[i+1] = 1
	}
	seg(0xdb, quant...)
	seg(0xc2, 8, byte(h>>8), byte(h), byte(w>>8), byte(w), 1, 1, 0x11, 0)
	// One code of one bit: difference 0. For the AC table it is a run of 2^14 empty blocks.
	table := func(class, value byte) []byte {
		return append(append([]byte{class << 4, 1}, make([]byte, 15)...), value)
	}
	seg(0xc4, table(0, 0)...)
	seg(0xc4, table(1, 0xe0)...)
	blocks := ((w + 7) / 8) * ((h + 7) / 8)
	seg(0xda, 1, 1, 0, 0, 0, 0)
	b.Write(make([]byte, blocks/8+1))
	for range scans - 1 {
		seg(0xda, 1, 1, 0, 1, 63, 0)
		b.Write(make([]byte, (blocks>>14+1)*2+2)) // 1 bit for the code, 14 for the length of the run
	}
	b.Write([]byte{0xff, 0xd9})
	return b.Bytes()
}

func TestHostilePicturesHoldUpNobody(t *testing.T) {
	good := testPNG(t, 40, 30, 5)
	// The fixture is a picture, and the count is that of the decoder.
	for _, scans := range []int{1, 10, maxPictureScans} {
		data := scanJPEG(64, 48, scans)
		if n := jpegScans(data); n != scans {
			t.Fatalf("%d scans counted as %d", scans, n)
		}
		if _, err := jpeg.Decode(bytes.NewReader(data)); err != nil {
			t.Fatal(scans, err)
		}
		if _, err := CleanUpload(t.Context(), data); err != nil {
			t.Fatal(scans, err)
		}
	}
	start := time.Now()
	hostile := scanJPEG(5000, 5000, 20000)
	if len(hostile) > 10<<20 {
		t.Fatal("the fixture is larger than an upload can be")
	}
	if _, err := CleanUpload(t.Context(), hostile); !errors.Is(err, errPictureScans) {
		t.Fatal(err)
	}
	// Bytes that look like a scan inside another segment do not count.
	normal := bytes.Buffer{}
	if err := jpeg.Encode(&normal, image.NewGray(image.Rect(0, 0, 40, 30)), nil); err != nil {
		t.Fatal(err)
	}
	comment := append([]byte{0xff, 0xfe, 0x20, 0x02}, bytes.Repeat([]byte{0xff, 0xda}, 0x1000)...)
	data := append(append(append([]byte{}, normal.Bytes()[:2]...), comment...), normal.Bytes()[2:]...)
	if n := jpegScans(data); n != 1 {
		t.Fatal(n)
	}
	if _, err := CleanUpload(t.Context(), data); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Fatal(took)
	}
	// One that takes too long is stopped, and then the next one has its turn.
	oldDecode, oldWait := pictureDecodeTime, pictureWaitTime
	t.Cleanup(func() { pictureDecodeTime, pictureWaitTime = oldDecode, oldWait })
	pictureDecodeTime = time.Millisecond
	if _, err := CleanUpload(t.Context(), scanJPEG(3000, 3000, maxPictureScans)); !errors.Is(err, errPictureSlow) {
		t.Fatal(err)
	}
	pictureDecodeTime = oldDecode
	if _, err := CleanUpload(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	// A person who leaves, or waits too long, does not wait for ever.
	done, err := pictureTurn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := CleanUpload(gone, good); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	pictureWaitTime = time.Millisecond
	if _, err := CleanUpload(t.Context(), good); !errors.Is(err, ErrPictureBusy) {
		t.Fatal(err)
	}
	done()
	if _, err := CleanUpload(t.Context(), good); err != nil {
		t.Fatal(err)
	}
}
