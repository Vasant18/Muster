package brand

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math/rand/v2"
	"strings"
	"testing"
)

func picture(w, h int) image.Image {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := range h {
		for x := range w {
			img.Set(x, y, color.NRGBA{uint8(x * 7), uint8(y * 5), 120, 255})
		}
	}
	return img
}

func pngBytes(t *testing.T, w, h int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, picture(w, h)); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func jpegBytes(t *testing.T, w, h int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := jpeg.Encode(&b, picture(w, h), nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func reason(t *testing.T, data []byte) string {
	t.Helper()
	l, err := Check(data)
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("not refused: %v", err)
	}
	if !l.IsZero() {
		t.Error("a refused logo carries data")
	}
	return r.Reason
}

// chunk writes one PNG chunk with a correct checksum.
func chunk(kind string, body []byte) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, uint32(len(body)))
	b.WriteString(kind)
	b.Write(body)
	binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(append([]byte(kind), body...)))
	return b.Bytes()
}

func TestValidPNG(t *testing.T) {
	l, err := Check(pngBytes(t, 40, 20))
	if err != nil {
		t.Fatal(err)
	}
	if w, h := l.Size(); w != 40 || h != 20 || l.IsZero() {
		t.Errorf("size %dx%d", w, h)
	}
	uri := l.DataURI()
	if !strings.HasPrefix(uri, "data:image/png;base64,") {
		t.Fatalf("uri %.30s", uri)
	}
	if strings.ContainsAny(uri[len("data:image/png;base64,"):], "\"'<> \n&") {
		t.Error("the data URI has characters that end an attribute")
	}
}

func TestValidJPEG(t *testing.T) {
	l, err := Check(jpegBytes(t, 64, 32))
	if err != nil {
		t.Fatal(err)
	}
	if w, h := l.Size(); w != 64 || h != 32 {
		t.Errorf("size %dx%d", w, h)
	}
	if !strings.HasPrefix(l.DataURI(), "data:image/jpeg;base64,") {
		t.Error("a JPEG logo is not a JPEG data URI")
	}
}

func TestSVGRefused(t *testing.T) {
	for name, s := range map[string]string{
		"plain":      `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`,
		"xml header": `<?xml version="1.0"?><svg onload="alert(1)"></svg>`,
		"bom":        "\xef\xbb\xbf  \n<svg></svg>",
		"upper case": `<SVG></SVG>`,
		"html":       `<html><body>hi</body></html>`,
	} {
		if got := reason(t, []byte(s)); got != ReasonSVG && got != ReasonNotAnImage {
			t.Errorf("%s: %s", name, got)
		}
	}
	if got := reason(t, []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)); got != ReasonSVG {
		t.Errorf("svg is refused as %s", got)
	}
}

func TestOtherFormatsRefused(t *testing.T) {
	for name, b := range map[string][]byte{
		"gif":   []byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"),
		"webp":  []byte("RIFF\x04\x00\x00\x00WEBPVP8 "),
		"text":  []byte("hello"),
		"pdf":   []byte("%PDF-1.7\n"),
		"short": {0x89, 'P', 'N'},
	} {
		if got := reason(t, b); got != ReasonNotAnImage {
			t.Errorf("%s: %s", name, got)
		}
	}
	if got := reason(t, nil); got != ReasonEmpty {
		t.Errorf("empty: %s", got)
	}
}

func TestPolyglotRefused(t *testing.T) {
	html := []byte("<html><script>alert(1)</script></html>")
	if got := reason(t, append(pngBytes(t, 8, 8), html...)); got != ReasonTrailingData {
		t.Errorf("png then html: %s", got)
	}
	if got := reason(t, append([]byte("\x89PNG\r\n\x1a\n"), html...)); got != ReasonMalformed {
		t.Errorf("png header then html: %s", got)
	}
	if got := reason(t, append(jpegBytes(t, 8, 8), html...)); got != ReasonTrailingData {
		t.Errorf("jpeg then html: %s", got)
	}
	if got := reason(t, append([]byte{0xff, 0xd8, 0xff, 0xe0}, html...)); got != ReasonMalformed && got != ReasonTrailingData {
		t.Errorf("jpeg header then html: %s", got)
	}
}

func TestNothingOfTheFileIsKept(t *testing.T) {
	// Text in a PNG chunk and a JPEG comment is carried by the file but not
	// by what the report embeds: the report writes its own bytes.
	marker := "<script>alert(7)</script>"
	p := pngBytes(t, 8, 8)
	end := len(p) - 12 // IEND is 12 bytes
	withText := append(append(append([]byte{}, p[:end]...), chunk("tEXt", []byte("Comment\x00"+marker))...), p[end:]...)
	l, err := Check(withText)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(decodeURI(t, l)), "script") {
		t.Error("a PNG text chunk survives")
	}
	j := jpegBytes(t, 8, 8)
	com := append([]byte{0xff, 0xfe, 0, byte(len(marker) + 2)}, marker...)
	withCom := append(append(append([]byte{}, j[:2]...), com...), j[2:]...)
	l, err = Check(withCom)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(decodeURI(t, l)), "script") {
		t.Error("a JPEG comment survives")
	}
}

func decodeURI(t *testing.T, l Logo) []byte {
	t.Helper()
	return l.bytes()
}

func TestOversizeRefused(t *testing.T) {
	b := pngBytes(t, 8, 8)
	big := append(b[:len(b)-12:len(b)-12], chunk("zTXt", bytes.Repeat([]byte{'a'}, MaxFileBytes))...)
	big = append(big, b[len(b)-12:]...)
	if got := reason(t, big); got != ReasonTooLarge {
		t.Errorf("oversize: %s", got)
	}
	if got := reason(t, append([]byte{0xff, 0xd8, 0xff}, make([]byte, MaxFileBytes)...)); got != ReasonTooLarge {
		t.Errorf("oversize jpeg: %s", got)
	}
}

func TestHugeDeclaredDimensionRefused(t *testing.T) {
	// A header that declares 60000 x 60000 pixels, with a correct checksum,
	// in a file of a few dozen bytes. It must be refused before any pixel
	// is allocated.
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:], 60000)
	binary.BigEndian.PutUint32(ihdr[4:], 60000)
	ihdr[8], ihdr[9] = 8, 6
	b := append([]byte("\x89PNG\r\n\x1a\n"), chunk("IHDR", ihdr)...)
	b = append(b, chunk("IDAT", []byte{0x78, 0x9c, 0x03, 0x00, 0, 0, 0, 1})...)
	b = append(b, chunk("IEND", nil)...)
	if got := reason(t, b); got != ReasonTooBig {
		t.Errorf("declared 60000x60000: %s", got)
	}
	if got := reason(t, pngBytes(t, MaxSide+1, 2)); got != ReasonTooBig {
		t.Errorf("one pixel too wide: %s", got)
	}
	if got := reason(t, pngBytes(t, 2, MaxSide+1)); got != ReasonTooBig {
		t.Errorf("one pixel too tall: %s", got)
	}
	if _, err := Check(pngBytes(t, MaxSide, 2)); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	// A JPEG whose frame header declares 65535 x 65535.
	j := jpegBytes(t, 16, 16)
	i := bytes.Index(j, []byte{0xff, 0xc0})
	if i < 0 {
		t.Fatal("no frame header")
	}
	binary.BigEndian.PutUint16(j[i+5:], 65535)
	binary.BigEndian.PutUint16(j[i+7:], 65535)
	if got := reason(t, j); got != ReasonTooBig {
		t.Errorf("declared jpeg 65535x65535: %s", got)
	}
}

func TestRecodedImageOverTheLimitRefused(t *testing.T) {
	// Noise at a low quality fits the file limit; written again at the
	// report's quality it does not fit the limit for what is embedded.
	img := image.NewNRGBA(image.Rect(0, 0, MaxSide, MaxSide))
	r := rand.New(rand.NewPCG(1, 2))
	for i := range img.Pix {
		img.Pix[i] = byte(r.Uint32())
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: 25}); err != nil {
		t.Fatal(err)
	}
	if b.Len() > MaxFileBytes {
		t.Fatalf("the test file is %d bytes, over the file limit already", b.Len())
	}
	if got := reason(t, b.Bytes()); got != ReasonTooLarge {
		t.Errorf("recoded image over the limit: %s", got)
	}
}

func TestBrokenImagesRefused(t *testing.T) {
	p := pngBytes(t, 8, 8)
	bad := bytes.Clone(p)
	bad[len(bad)-20] ^= 0xff // inside the last data chunk: the checksum fails
	if got := reason(t, bad); got != ReasonMalformed {
		t.Errorf("bad checksum: %s", got)
	}
	if got := reason(t, p[:len(p)-5]); got != ReasonMalformed {
		t.Errorf("cut short: %s", got)
	}
	noEnd := append([]byte{}, p[:len(p)-12]...)
	if got := reason(t, noEnd); got != ReasonMalformed {
		t.Errorf("no IEND: %s", got)
	}
	j := jpegBytes(t, 8, 8)
	if got := reason(t, j[:len(j)-9]); got != ReasonTrailingData && got != ReasonMalformed {
		t.Errorf("cut JPEG: %s", got)
	}
}

func TestZeroValueIsNoLogo(t *testing.T) {
	var l Logo
	if !l.IsZero() || l.DataURI() != "" {
		t.Error("the zero logo has data")
	}
	if w, h := l.Size(); w != 0 || h != 0 {
		t.Error("the zero logo has a size")
	}
}

func TestRefusalMessageNamesOnlyTheReason(t *testing.T) {
	_, err := Check([]byte("<svg>secret-looking-text</svg>"))
	if strings.Contains(err.Error(), "secret-looking-text") {
		t.Error("the refusal quotes the file")
	}
}
