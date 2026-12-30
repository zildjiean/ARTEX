package evidence

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"time"
)

// Unpacking a picture. The file can come from anybody, and a small one can cost much:
// 25 million pixels need up to 300 MB, and every scan of a JPEG goes over all of them
// again. So the numbers in the file are checked first, one picture at a time is
// unpacked, and that ends after a time.

const (
	// maxPicturePixels bounds what a picture unpacks to.
	maxPicturePixels = 25_000_000
	// maxPictureScans is far more than any camera or program writes; about ten are usual.
	maxPictureScans = 64
)

// Variables for the tests.
var (
	pictureDecodeTime = 20 * time.Second
	pictureWaitTime   = 60 * time.Second
)

// ErrPictureBusy is returned when other pictures took too long.
var ErrPictureBusy = errors.New("other pictures are being worked on, try again in a minute")

var (
	errPicturePixels = errors.New("the picture has too many pixels")
	errPictureScans  = errors.New("the picture is packed in too many parts, save it anew and add that file")
	errPictureSlow   = errors.New("the picture takes too long to unpack, save it anew and add that file")
	errPictureBroken = errors.New("the picture is damaged")
)

var pictureWork = make(chan struct{}, 1)

// pictureTurn waits until no other picture is unpacked. The caller has to call done.
func pictureTurn(ctx context.Context) (done func(), err error) {
	wait := time.NewTimer(pictureWaitTime)
	defer wait.Stop()
	select {
	case pictureWork <- struct{}{}:
		return func() { <-pictureWork }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-wait.C:
		return nil, ErrPictureBusy
	}
}

// checkPicture reads the head of a PNG or JPEG file and refuses what costs too much.
func checkPicture(data []byte) (cfg image.Config, format string, err error) {
	cfg, format, err = image.DecodeConfig(bytes.NewReader(data))
	switch {
	case err != nil || (format != "png" && format != "jpeg"):
		return cfg, "", errPictureBroken
	case cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > 20000 || cfg.Height > 20000 || cfg.Width*cfg.Height > maxPicturePixels:
		return cfg, "", errPicturePixels
	case cfg.ColorModel == color.CMYKModel && cfg.Width*cfg.Height > maxPicturePixels/2: // twice the memory
		return cfg, "", errPicturePixels
	case format == "jpeg" && jpegScans(data) > maxPictureScans:
		return cfg, "", errPictureScans
	}
	return cfg, format, nil
}

// decodePicture unpacks a picture in the turn of the caller. It ends with ctx, or after
// pictureDecodeTime.
func decodePicture(ctx context.Context, data []byte) (image.Image, error) {
	if _, _, err := checkPicture(data); err != nil {
		return nil, err
	}
	limited, cancel := context.WithTimeout(ctx, pictureDecodeTime)
	defer cancel()
	img, _, err := image.Decode(&untilDone{limited, bytes.NewReader(data)})
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case limited.Err() != nil:
		return nil, errPictureSlow
	case err != nil:
		return nil, fmt.Errorf("%w: %w", errPictureBroken, err)
	}
	return img, nil
}

// untilDone gives small pieces, so that a decoder sees soon that it has to stop.
type untilDone struct {
	ctx context.Context
	r   *bytes.Reader
}

func (u *untilDone) Read(p []byte) (int, error) {
	if err := u.ctx.Err(); err != nil {
		return 0, err
	}
	return u.r.Read(p[:min(len(p), 512)])
}

// jpegScans counts the scans as the decoder meets them: it skips the segments by their
// length, and what is no marker.
func jpegScans(data []byte) (n int) {
	for i := 2; i+1 < len(data); {
		if data[i] != 0xff || data[i+1] == 0xff {
			i++
			continue
		}
		marker := data[i+1]
		i += 2
		switch {
		case marker == 0xd9: // the end; the decoder reads no further
			return n
		case marker == 0 || marker >= 0xd0 && marker <= 0xd7: // inside a scan
			continue
		case marker == 0xda:
			n++
		}
		if i+1 >= len(data) {
			return n
		}
		i += max(2, int(data[i])<<8|int(data[i+1]))
	}
	return n
}
