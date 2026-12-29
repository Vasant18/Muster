// Package brand checks the logo an MSP puts on a client's report. A logo is
// a PNG or a JPEG that is read as an image and written again: what a report
// embeds is bytes this package made, never the bytes of the file, so nothing
// else the file carries (text chunks, comments, a second document after the
// image) reaches a report. SVG is refused because it can carry script.
package brand

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"strconv"
	"strings"
)

// Limits of a logo. A report's page is small, so are these.
const (
	MaxFileBytes    = 256 << 10 // the file as the MSP supplied it
	MaxEncodedBytes = 512 << 10 // the image as the report embeds it
	MaxSide         = 1024      // pixels, width and height as the file declares them
)

// Reasons a logo is not used.
const (
	ReasonEmpty        = "empty"
	ReasonTooLarge     = "too-large"
	ReasonSVG          = "svg"
	ReasonNotAnImage   = "not-png-or-jpeg"
	ReasonMalformed    = "malformed"
	ReasonTrailingData = "trailing-data"
	ReasonTooBig       = "too-many-pixels"
	ReasonOutside      = "outside-tenant"
	ReasonLink         = "link"
	ReasonMissing      = "missing"
	ReasonUnreadable   = "unreadable"
)

// Refusal says why a logo was not used. It never carries file content.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return "logo refused: " + r.Reason }

func refuse(reason string) error { return &Refusal{reason} }

// Words is the sentence a report gives for a reason, in the report's own words.
func Words(reason string) string {
	switch reason {
	case ReasonEmpty:
		return "the logo file is empty"
	case ReasonTooLarge:
		return "the logo file is larger than " + strconv.Itoa(MaxFileBytes>>10) + " KiB"
	case ReasonSVG:
		return "SVG logos are not accepted, because they can carry script"
	case ReasonNotAnImage:
		return "the logo is not a PNG or JPEG image"
	case ReasonMalformed:
		return "the logo is not a well-formed image"
	case ReasonTrailingData:
		return "the logo file has extra data after the image"
	case ReasonTooBig:
		return "the logo is wider or taller than " + strconv.Itoa(MaxSide) + " pixels"
	case ReasonOutside:
		return "the logo path is outside the tenant folder"
	case ReasonLink:
		return "the logo path goes through a link"
	case ReasonMissing:
		return "the logo file was not found"
	}
	return "the logo file could not be used"
}

// Logo is a checked image. The zero value is no logo. Only Check makes one.
type Logo struct {
	mime string
	data []byte
	w, h int
}

// IsZero reports whether there is no logo.
func (l Logo) IsZero() bool { return len(l.data) == 0 }

// Size is the width and height in pixels.
func (l Logo) Size() (w, h int) { return l.w, l.h }

// DataURI is the image as a data: URI, made only of the characters of a MIME
// type and standard base64.
func (l Logo) DataURI() string {
	if l.IsZero() {
		return ""
	}
	return "data:" + l.mime + ";base64," + base64.StdEncoding.EncodeToString(l.data)
}

func (l Logo) bytes() []byte { return l.data }

var pngSignature = []byte("\x89PNG\r\n\x1a\n")

// Check reads a file as a PNG or a JPEG and returns the image written again.
// It looks at the declared size before it allocates any pixel.
func Check(data []byte) (Logo, error) {
	switch {
	case len(data) == 0:
		return Logo{}, refuse(ReasonEmpty)
	case len(data) > MaxFileBytes:
		return Logo{}, refuse(ReasonTooLarge)
	case bytes.HasPrefix(data, pngSignature):
		return checkPNG(data)
	case bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}):
		return checkJPEG(data)
	case looksLikeSVG(data):
		return Logo{}, refuse(ReasonSVG)
	}
	return Logo{}, refuse(ReasonNotAnImage)
}

func looksLikeSVG(b []byte) bool {
	return strings.Contains(strings.ToLower(string(b[:min(len(b), 2048)])), "<svg")
}

// pngSize walks the chunks: each checksum must hold, IHDR comes first and
// IEND last, and nothing follows IEND.
func pngSize(b []byte) (w, h int, err error) {
	b = b[len(pngSignature):]
	first := true
	for {
		if len(b) < 12 {
			return 0, 0, refuse(ReasonMalformed)
		}
		n := binary.BigEndian.Uint32(b)
		if uint64(n)+12 > uint64(len(b)) {
			return 0, 0, refuse(ReasonMalformed)
		}
		kind, body := b[4:8], b[8:8+n]
		if binary.BigEndian.Uint32(b[8+n:]) != crc32.ChecksumIEEE(b[4:8+n]) {
			return 0, 0, refuse(ReasonMalformed)
		}
		switch {
		case first && (string(kind) != "IHDR" || n != 13):
			return 0, 0, refuse(ReasonMalformed)
		case first:
			w, h = int(binary.BigEndian.Uint32(body)), int(binary.BigEndian.Uint32(body[4:]))
		case string(kind) == "IEND":
			if n != 0 {
				return 0, 0, refuse(ReasonMalformed)
			}
			if len(b) != 12 {
				return 0, 0, refuse(ReasonTrailingData)
			}
			return w, h, nil
		}
		first = false
		b = b[12+n:]
	}
}

func checkPNG(data []byte) (Logo, error) {
	w, h, err := pngSize(data)
	if err != nil {
		return Logo{}, err
	}
	if err := checkSide(w, h); err != nil {
		return Logo{}, err
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return Logo{}, refuse(ReasonMalformed)
	}
	var out bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&out, img); err != nil {
		return Logo{}, refuse(ReasonMalformed)
	}
	return finish("image/png", out.Bytes(), img)
}

func checkJPEG(data []byte) (Logo, error) {
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return Logo{}, refuse(ReasonMalformed)
	}
	if err := checkSide(cfg.Width, cfg.Height); err != nil {
		return Logo{}, err
	}
	if !bytes.HasSuffix(data, []byte{0xff, 0xd9}) {
		return Logo{}, refuse(ReasonTrailingData)
	}
	img, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		return Logo{}, refuse(ReasonMalformed)
	}
	var out bytes.Buffer
	if err := jpeg.Encode(&out, img, &jpeg.Options{Quality: 90}); err != nil {
		return Logo{}, refuse(ReasonMalformed)
	}
	return finish("image/jpeg", out.Bytes(), img)
}

func checkSide(w, h int) error {
	switch {
	case w <= 0 || h <= 0:
		return refuse(ReasonMalformed)
	case w > MaxSide || h > MaxSide:
		return refuse(ReasonTooBig)
	}
	return nil
}

func finish(mime string, data []byte, img image.Image) (Logo, error) {
	if len(data) > MaxEncodedBytes {
		return Logo{}, refuse(ReasonTooLarge)
	}
	b := img.Bounds()
	return Logo{mime: mime, data: data, w: b.Dx(), h: b.Dy()}, nil
}
