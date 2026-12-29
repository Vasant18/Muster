package safeout

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/model"
)

// CELString is a CEL string literal, quotes included. Only printable ASCII
// is written as it is; every other rune becomes \uXXXX or \UXXXXXXXX and
// invalid UTF-8 becomes \uFFFD (what decoding it gives), so the literal reads back as data and a
// reviewer sees look-alike letters for what they are.
func CELString(t model.Text) string {
	s := t.Raw()
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r >= 0x20 && r < 0x7f:
			b.WriteRune(r)
		case r > 0xFFFF:
			b.WriteString(`\U`)
			b.WriteString(pad(strconv.FormatInt(int64(r), 16), 8))
		default:
			b.WriteString(`\u`)
			b.WriteString(pad(strconv.FormatInt(int64(r), 16), 4))
		}
		i += size
	}
	b.WriteByte('"')
	return b.String()
}

// MaxCELName is the longest server name a policy will carry.
const MaxCELName = 256

// CELName is CELString for a server name. ok is false for a name that is
// empty, longer than MaxCELName bytes, or holds a NUL or invalid UTF-8: that
// is not a name a server has, and the caller leaves it out and counts it.
func CELName(t model.Text) (lit string, ok bool) {
	s := t.Raw()
	if s == "" || len(s) > MaxCELName || !utf8.ValidString(s) || strings.IndexByte(s, 0) >= 0 {
		return "", false
	}
	return CELString(t), true
}
